"""Parsing and trust evaluation of ``Authentication-Results`` (RFC 8601) and ``Received-SPF`` (RFC 7208 s9.1).

PayCheck computes SPF, DKIM and DMARC itself. Authentication-Results fields are only *corroboration*,
and only when they were demonstrably written inside our trust boundary: RFC 8601 s5 requires border MTAs
to delete fields bearing their own authserv-id that did not come from a trusted MTA, but an uploaded
``.eml`` may never have passed through a conforming MTA, so we enforce the rule ourselves. A field is
*trusted* iff

1. its authserv-id is in ``settings.trusted_authserv_ids`` (case-insensitive, RFC 8601 s2.5), and
2. it sits **above** the trusted boundary ``Received`` field (see :mod:`paycheck.provenance.received`),
   i.e. it was prepended after our MTA accepted the message.

Every other field is ignored and counted; one that claims ``pass`` for any method is the signature of an
injection attempt aimed at naive downstream consumers and is reported as a header anomaly. Ignored fields
are never fully parsed - the "claims pass" test is a single linear-time regular expression - so a flood of
forged fields cannot be used to exhaust CPU (at most 16 fields inside the boundary are parsed).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from paycheck.provenance.message import HeaderField

MAX_RESINFO = 32
MAX_TRUSTED_FIELDS = 16
_CLAIMS_PASS_RE = re.compile(r"=\s*pass\b", re.IGNORECASE)  # no leading repetition: linear time


@dataclass(frozen=True, slots=True)
class MethodResult:
    method: str  # e.g. "spf", "dkim", "dmarc" (lower case, version stripped)
    result: str  # e.g. "pass", "fail" (lower case)
    properties: tuple[tuple[str, str], ...] = ()  # ("smtp.mailfrom", "x@y"), ("header.d", "y")


@dataclass(frozen=True, slots=True)
class AuthResultsField:
    index: int
    authserv_id: str
    results: tuple[MethodResult, ...]
    trusted: bool = False
    pass_claimed: bool = False

    @property
    def claims_pass(self) -> bool:
        return self.pass_claimed or any(r.result == "pass" for r in self.results)

    def first(self, method: str) -> MethodResult | None:
        return next((r for r in self.results if r.method == method), None)


def strip_comments(text: str, max_depth: int = 16) -> str:
    """Remove RFC 5322 comments (nested, escaped) outside quoted strings; bounded and total."""
    if "(" not in text and '"' not in text and "\\" not in text:
        return text  # fast path (C-level scans): nothing to strip
    out: list[str] = []
    depth = 0
    quoted = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            if depth == 0:
                out.append(text[i : i + 2])
            i += 2
            continue
        if quoted:
            out.append(ch)
            if ch == '"':
                quoted = False
        elif ch == '"' and depth == 0:
            quoted = True
            out.append(ch)
        elif ch == "(":
            depth += 1
            if depth > max_depth:
                break
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                out.append(" ")
        elif depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


def _split_semicolons(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _unquote(token: str) -> str:
    token = token.strip()
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token[1:-1]
    return token


def authserv_id(value: str) -> str:
    """The authserv-id of an Authentication-Results value (RFC 8601 s2.5), from a bounded prefix."""
    head = strip_comments(value[:512]).split(";", 1)[0].split()
    return _unquote(head[0]).lower().rstrip(".")[:255] if head else ""


def parse_authentication_results(field: HeaderField) -> AuthResultsField:
    """Parse one Authentication-Results field (RFC 8601 s2.2); never raises."""
    text = strip_comments(field.value[:8192])
    segments = _split_semicolons(text)
    results: list[MethodResult] = []
    for segment in segments[1 : 1 + MAX_RESINFO]:
        # normalise "method = result" spacing, then split into whitespace tokens
        compact = " ".join(segment.replace(" =", "=").replace("= ", "=").split())
        tokens = compact.split(" ")
        if not tokens or "=" not in tokens[0]:
            continue
        method, _, result = tokens[0].partition("=")
        method = method.split("/", 1)[0].strip().lower()
        result = result.strip().lower()
        if not method or not result or method == "none":
            continue
        props = []
        for token in tokens[1:16]:
            key, sep, value = token.partition("=")
            if sep and "." in key:
                props.append((key.lower(), _unquote(value)[:320]))
        results.append(MethodResult(method=method[:32], result=result[:32], properties=tuple(props)))
    return AuthResultsField(index=field.index, authserv_id=authserv_id(field.value), results=tuple(results))


def evaluate_trust(
    headers: Sequence[HeaderField], trusted_ids: Iterable[str], trusted_index: int | None
) -> tuple[tuple[AuthResultsField, ...], tuple[AuthResultsField, ...]]:
    """Return (trusted, ignored) Authentication-Results fields per the module-level trust rule."""
    ids = {i.strip().lower().rstrip(".") for i in trusted_ids if i.strip()}
    trusted: list[AuthResultsField] = []
    ignored: list[AuthResultsField] = []
    for header in headers:
        if header.lname != "authentication-results":
            continue
        server = authserv_id(header.value)
        inside = trusted_index is not None and header.index < trusted_index
        if inside and server in ids and len(trusted) < MAX_TRUSTED_FIELDS:
            parsed = parse_authentication_results(header)
            trusted.append(AuthResultsField(parsed.index, parsed.authserv_id, parsed.results, trusted=True))
            continue
        claimed = _CLAIMS_PASS_RE.search(header.value[:8192]) is not None
        ignored.append(AuthResultsField(index=header.index, authserv_id=server, results=(), pass_claimed=claimed))
    return tuple(trusted), tuple(ignored)


def received_spf_envelope(headers: Sequence[HeaderField], trusted_index: int | None) -> str | None:
    """``envelope-from`` of the topmost Received-SPF field above the boundary (RFC 7208 s9.1), if any."""
    if trusted_index is None:
        return None
    for header in headers:
        if header.index >= trusted_index:
            break
        if header.lname != "received-spf":
            continue
        text = strip_comments(header.value[:4096])
        for part in _split_semicolons(text):
            for token in part.split():
                key, sep, value = token.partition("=")
                if sep and key.lower() == "envelope-from":
                    return _unquote(value)[:320]
        return None
    return None
