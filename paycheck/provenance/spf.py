"""Sender Policy Framework evaluation - ``check_host()`` of RFC 7208, against :class:`DnsResolver`.

Coverage (section numbers are RFC 7208):

* record selection s4.5 (``v=spf1`` terminated by SP or end; zero records -> ``none``, several ->
  ``permerror``); the whole record is syntax-checked before evaluation (s4.6) - any error -> ``permerror``;
* mechanisms s5: ``all``, ``include`` (result table s5.2), ``a`` / ``mx`` with dual CIDR lengths,
  ``ip4`` / ``ip6``, ``exists``; IPv4-mapped IPv6 clients are evaluated as IPv4 (s5);
* ``ptr`` (s5.5, "do not use"): never queried and treated as non-matching. Because a non-matching
  ``-ptr`` (or ``ptr`` inside ``-include``) can turn a true ``fail`` into ``pass``, a top-level ``pass``
  that depended on such a term - or on the ``%{p}`` macro - is downgraded to ``neutral`` (fail closed);
* modifiers s6: ``redirect`` (ignored when ``all`` is present; target without a record -> ``permerror``),
  ``exp`` (computed on ``fail`` only; sender-controlled text is kept out of the persisted report),
  unknown modifiers ignored but syntax-checked; duplicate ``redirect``/``exp`` -> ``permerror``;
* macros s7: letters ``s l o d i p h v`` everywhere and ``c r t`` in explanations only, the ``r``
  reversal and digit transformers (0 is a syntax error), custom delimiters, URL-escaping of upper-case
  letters, ``%% %_ %-``, and left-truncation of expansions longer than 253 octets (s7.3);
* limits s4.6.4: at most 10 DNS-querying terms across the whole evaluation (``include``, ``a``, ``mx``,
  ``ptr``, ``exists``, ``redirect``), at most 2 void lookups, at most 10 MX names per ``mx`` term -
  exceeding any is ``permerror``; DNS errors (RCODE other than 0/3, timeouts, an exhausted per-message
  budget) are ``temperror`` (s4.4, s5).

Implementation choice (s4.8 leaves it open): a target name that is malformed *after* macro expansion makes
``a``/``mx``/``exists`` return ``permerror`` rather than "not match", because "not match" could fall
through to a later ``+all`` and produce ``pass``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import quote

from paycheck.contracts import AuthResult, SpfOutcome
from paycheck.interfaces import DnsAnswer, DnsResolver
from paycheck.provenance.domains import normalise_dns_name, normalise_domain

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

MAX_DNS_TERMS = 10
MAX_VOID_LOOKUPS = 2
MAX_MX_NAMES = 10
MAX_RECORD_CHARS = 8192
MAX_TERMS = 512
MAX_DEPTH = 12  # recursion guard; the 10-term limit binds first
MAX_EXPLANATION_CHARS = 256

_QUALIFIERS = {"+": AuthResult.PASS, "-": AuthResult.FAIL, "~": AuthResult.SOFTFAIL, "?": AuthResult.NEUTRAL}
_MECHANISMS = frozenset({"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"})
_MODIFIER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9\-_.]*)=(.*)\Z", re.S)
_MECH_RE = re.compile(r"^([+\-~?]?)([A-Za-z][A-Za-z0-9\-_.]*)(.*)\Z", re.S)
_DUAL_CIDR_RE = re.compile(r"(?:/(0|[1-9]\d{0,2}))?(?://(0|[1-9]\d{0,2}))?\Z")
_MACRO_RE = re.compile(r"%(?:\{([slodiphcrtvSLODIPHCRTV])(\d*)(r?)([.\-+,/_=]*)\}|%|_|-)")
_EXP_ONLY = frozenset("crt")
_UNRESERVED = "-._~"


class _SpfAbort(Exception):
    """Unwinds check_host() with a terminal ``temperror``/``permerror`` result."""

    def __init__(self, result: AuthResult, reason: str) -> None:
        super().__init__(reason)
        self.result = result
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Directive:
    qualifier: str
    name: str
    domain_spec: str | None = None
    cidr4: int | None = None
    cidr6: int | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    text: str = ""


@dataclass(frozen=True, slots=True)
class _Record:
    directives: tuple[_Directive, ...]
    redirect: str | None
    exp: str | None
    has_all: bool


@dataclass
class _State:
    ip: IPAddress
    sender: str
    local: str
    sender_domain: str
    helo: str | None
    receiver: str
    now: datetime
    resolver: DnsResolver
    lookups: int = 0
    voids: int = 0
    nonmonotone_ptr: bool = False
    p_macro: bool = False
    matched: str = ""
    sender_explanation: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class SpfEvaluation:
    """Full evaluation result; :meth:`outcome` gives the persisted, PII-free contract object."""

    result: AuthResult
    domain: str | None
    client_ip: str | None
    dns_lookups: int = 0
    void_lookups: int = 0
    explanation: str = ""
    sender_explanation: str | None = None  # exp= text: sender-controlled, never persisted

    def outcome(self) -> SpfOutcome:
        return SpfOutcome(
            result=self.result,
            domain=self.domain,
            client_ip=self.client_ip,
            dns_lookups=self.dns_lookups,
            void_lookups=self.void_lookups,
            explanation=self.explanation[:512],
        )


# ---------------------------------------------------------------------------------------------------
# Parsing (s4.6, s12)
# ---------------------------------------------------------------------------------------------------


def _printable(text: str, limit: int = 80) -> str:
    return "".join(ch if 0x20 < ord(ch) < 0x7F else "?" for ch in text)[:limit]


def _check_macro_string(text: str, *, exp: bool = False) -> None:
    """Validate macro-string syntax (s7.1); raises permerror on any error."""
    pos = 0
    while pos < len(text):
        ch = text[pos]
        if ch == "%":
            match = _MACRO_RE.match(text, pos)
            if match is None:
                raise _SpfAbort(AuthResult.PERMERROR, "invalid macro syntax (s7.3)")
            letter = match.group(1)
            if letter and letter.lower() in _EXP_ONLY and not exp:
                raise _SpfAbort(AuthResult.PERMERROR, "macro letter allowed only in exp text (s7.2)")
            if match.group(2) and int(match.group(2)) == 0:
                raise _SpfAbort(AuthResult.PERMERROR, "macro digit transformer must be non-zero (s7.3)")
            pos = match.end()
            continue
        if not (0x21 <= ord(ch) <= 0x7E) and not (exp and ch == " "):
            raise _SpfAbort(AuthResult.PERMERROR, "invalid character in macro-string (s7.1)")
        pos += 1


def _check_domain_spec(spec: str) -> None:
    if not spec:
        raise _SpfAbort(AuthResult.PERMERROR, "empty domain-spec")
    _check_macro_string(spec)
    if spec.endswith("}"):
        return  # domain-end = macro-expand
    body = spec[:-1] if spec.endswith(".") else spec
    if "." not in body:
        raise _SpfAbort(AuthResult.PERMERROR, "domain-spec lacks a top label (s7.1 domain-end)")
    toplabel = body.rsplit(".", 1)[1]
    if not re.fullmatch(r"(?:[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9\-]*[A-Za-z0-9])", toplabel):
        raise _SpfAbort(AuthResult.PERMERROR, "invalid top label in domain-spec (s7.1)")


def _parse_cidr(text: str, *, allow4: bool = True, allow6: bool = True) -> tuple[str, int | None, int | None]:
    match = _DUAL_CIDR_RE.search(text)
    if match is None or match.start() == match.end():
        return text, None, None
    v4 = int(match.group(1)) if match.group(1) is not None else None
    v6 = int(match.group(2)) if match.group(2) is not None else None
    if (v4 is not None and (not allow4 or v4 > 32)) or (v6 is not None and (not allow6 or v6 > 128)):
        raise _SpfAbort(AuthResult.PERMERROR, "invalid CIDR length (s5.6)")
    return text[: match.start()], v4, v6


def parse_record(record: str) -> _Record:
    """Syntax-check and parse a selected ``v=spf1`` record (s4.6); raises permerror on error."""
    if len(record) > MAX_RECORD_CHARS:
        raise _SpfAbort(AuthResult.PERMERROR, "record too long")
    terms = [t for t in record[6:].split(" ") if t]
    if len(terms) > MAX_TERMS:
        raise _SpfAbort(AuthResult.PERMERROR, "record has too many terms")
    directives: list[_Directive] = []
    redirect: str | None = None
    exp: str | None = None
    for term in terms:
        if not term.isascii() or any(ord(c) < 0x21 or ord(c) > 0x7E for c in term):
            raise _SpfAbort(AuthResult.PERMERROR, "non-printable character in record")
        modifier = _MODIFIER_RE.match(term)  # s4.6.1: "=" directly after the name, before any ":" or "/"
        if modifier:
            name, value = modifier.group(1).lower(), modifier.group(2)
            if name == "redirect":
                if redirect is not None:
                    raise _SpfAbort(AuthResult.PERMERROR, "duplicate redirect modifier (s6)")
                _check_domain_spec(value)
                redirect = value
            elif name == "exp":
                if exp is not None:
                    raise _SpfAbort(AuthResult.PERMERROR, "duplicate exp modifier (s6)")
                _check_domain_spec(value)
                exp = value
            else:
                _check_macro_string(value)  # unknown modifiers are ignored but must be well-formed
            continue
        mech = _MECH_RE.match(term)
        if mech is None:
            raise _SpfAbort(AuthResult.PERMERROR, "unparseable term")
        qualifier = mech.group(1) or "+"
        name = mech.group(2).lower()
        rest = mech.group(3)
        if name not in _MECHANISMS:
            raise _SpfAbort(AuthResult.PERMERROR, "unknown mechanism (s5)")
        text = _printable(term)
        if name == "all":
            if rest:
                raise _SpfAbort(AuthResult.PERMERROR, "all takes no arguments")
            directives.append(_Directive(qualifier, name, text=text))
        elif name in ("include", "exists"):
            if not rest.startswith(":"):
                raise _SpfAbort(AuthResult.PERMERROR, f"{name} requires a domain-spec")
            _check_domain_spec(rest[1:])
            directives.append(_Directive(qualifier, name, domain_spec=rest[1:], text=text))
        elif name in ("a", "mx"):
            spec_part, v4, v6 = _parse_cidr(rest)
            spec: str | None = None
            if spec_part.startswith(":"):
                spec = spec_part[1:]
                _check_domain_spec(spec)
            elif spec_part:
                raise _SpfAbort(AuthResult.PERMERROR, f"malformed {name} mechanism")
            directives.append(_Directive(qualifier, name, domain_spec=spec, cidr4=v4, cidr6=v6, text=text))
        elif name == "ptr":
            spec = None
            if rest.startswith(":"):
                spec = rest[1:]
                _check_domain_spec(spec)
            elif rest:
                raise _SpfAbort(AuthResult.PERMERROR, "malformed ptr mechanism")
            directives.append(_Directive(qualifier, name, domain_spec=spec, text=text))
        else:  # ip4 / ip6
            if not rest.startswith(":"):
                raise _SpfAbort(AuthResult.PERMERROR, f"{name} requires a network")
            body = rest[1:]
            prefix: int | None = None
            if "/" in body:
                body, _, cidr = body.rpartition("/")
                if not re.fullmatch(r"0|[1-9]\d{0,2}", cidr):
                    raise _SpfAbort(AuthResult.PERMERROR, "invalid CIDR length (s5.6)")
                prefix = int(cidr)
            try:
                if name == "ip4":
                    address: IPAddress = ipaddress.IPv4Address(body)
                    network = ipaddress.ip_network(f"{address}/{32 if prefix is None else prefix}", strict=False)
                else:
                    address = ipaddress.IPv6Address(body)
                    network = ipaddress.ip_network(f"{address}/{128 if prefix is None else prefix}", strict=False)
            except ValueError as exc:
                raise _SpfAbort(AuthResult.PERMERROR, f"invalid {name} network (s5.6)") from exc
            directives.append(_Directive(qualifier, name, network=network, text=text))
    return _Record(directives=tuple(directives), redirect=redirect, exp=exp, has_all=any(d.name == "all" for d in directives))


# ---------------------------------------------------------------------------------------------------
# Macro expansion (s7)
# ---------------------------------------------------------------------------------------------------


def _ip_dot_format(ip: IPAddress) -> str:
    if ip.version == 4:
        return str(ip)
    return ".".join(ip.exploded.replace(":", ""))


def expand_macros(text: str, state: _State, domain: str, *, exp: bool = False) -> str:
    """Expand an SPF macro-string (s7.3). Syntax is assumed validated; raises permerror defensively."""
    out: list[str] = []
    pos = 0
    while pos < len(text):
        ch = text[pos]
        if ch != "%":
            out.append(ch)
            pos += 1
            continue
        match = _MACRO_RE.match(text, pos)
        if match is None:
            raise _SpfAbort(AuthResult.PERMERROR, "invalid macro syntax (s7.3)")
        pos = match.end()
        literal = match.group(0)
        if literal == "%%":
            out.append("%")
            continue
        if literal == "%_":
            out.append(" ")
            continue
        if literal == "%-":
            out.append("%20")
            continue
        letter, digits, reverse, delimiters = match.groups()
        lower = letter.lower()
        if lower in _EXP_ONLY and not exp:
            raise _SpfAbort(AuthResult.PERMERROR, "macro letter allowed only in exp text (s7.2)")
        if lower == "s":
            value = state.sender
        elif lower == "l":
            value = state.local
        elif lower == "o":
            value = state.sender_domain
        elif lower == "d":
            value = domain
        elif lower == "i":
            value = _ip_dot_format(state.ip)
        elif lower == "p":
            state.p_macro = True  # PTR validation is never performed (s5.5): "unknown" per s7.3
            value = "unknown"
        elif lower == "v":
            value = "in-addr" if state.ip.version == 4 else "ip6"
        elif lower == "h":
            value = state.helo or "unknown"
        elif lower == "c":
            value = str(state.ip)  # IPv6 in RFC 5952 compressed form
        elif lower == "r":
            value = state.receiver or "unknown"
        else:  # "t"
            now = state.now if state.now.tzinfo else state.now.replace(tzinfo=UTC)
            value = str(int(now.timestamp()))
        if digits or reverse or delimiters:
            splitter = "[" + re.escape(delimiters or ".") + "]"
            parts = re.split(splitter, value)
            if reverse:
                parts.reverse()
            if digits:
                count = int(digits)
                if count == 0:
                    raise _SpfAbort(AuthResult.PERMERROR, "macro digit transformer must be non-zero (s7.3)")
                parts = parts[-count:]
            value = ".".join(parts)
        if letter.isupper():
            value = quote(value, safe=_UNRESERVED)
        out.append(value)
        if sum(len(o) for o in out) > 4096:
            raise _SpfAbort(AuthResult.PERMERROR, "macro expansion too long")
    return "".join(out)


def _target_name(spec: str, state: _State, domain: str) -> str:
    expanded = expand_macros(spec, state, domain)
    if expanded.endswith("."):
        expanded = expanded[:-1]
    while len(expanded) > 253 and "." in expanded:  # s7.3: truncate from the left, label by label
        expanded = expanded.split(".", 1)[1]
    name = normalise_dns_name(expanded)
    if name is None or "." not in name:
        raise _SpfAbort(AuthResult.PERMERROR, "malformed target name after expansion (s4.8)")
    return name


# ---------------------------------------------------------------------------------------------------
# Evaluation (s4, s5, s6)
# ---------------------------------------------------------------------------------------------------


def _count_term(state: _State) -> None:
    state.lookups += 1
    if state.lookups > MAX_DNS_TERMS:
        raise _SpfAbort(AuthResult.PERMERROR, "more than 10 DNS-querying terms (s4.6.4)")


def _void(state: _State) -> None:
    state.voids += 1
    if state.voids > MAX_VOID_LOOKUPS:
        raise _SpfAbort(AuthResult.PERMERROR, "more than 2 void lookups (s4.6.4)")


def _query(state: _State, name: str, rdtype: str) -> DnsAnswer:
    answer = state.resolver.query(name, rdtype)  # type: ignore[arg-type]
    if answer.status == "servfail":
        raise _SpfAbort(AuthResult.TEMPERROR, "DNS lookup failed (s4.4, s5)")
    return answer


def _addresses(answer: DnsAnswer) -> list[IPAddress]:
    out: list[IPAddress] = []
    for record in answer.records:
        try:
            out.append(ipaddress.ip_address(record.strip()))
        except ValueError:
            continue
    return out


def _ip_matches(ip: IPAddress, address: IPAddress, cidr4: int | None, cidr6: int | None) -> bool:
    if ip.version != address.version:
        return False
    prefix = (32 if cidr4 is None else cidr4) if ip.version == 4 else (128 if cidr6 is None else cidr6)
    return ip in ipaddress.ip_network(f"{address}/{prefix}", strict=False)


def _host_rdtype(state: _State) -> str:
    return "A" if state.ip.version == 4 else "AAAA"


def _evaluate_mechanism(d: _Directive, state: _State, domain: str, depth: int, monotone: bool) -> bool:
    if d.name == "all":
        return True
    if d.name in ("ip4", "ip6"):
        return d.network is not None and state.ip.version == d.network.version and state.ip in d.network
    if d.name == "include":
        _count_term(state)
        target = _target_name(d.domain_spec or "", state, domain)
        result = _check_host(state, target, depth + 1, monotone and d.qualifier == "+", top=False)
        if result is AuthResult.PASS:
            return True
        if result in (AuthResult.FAIL, AuthResult.SOFTFAIL, AuthResult.NEUTRAL):
            return False
        if result is AuthResult.TEMPERROR:
            raise _SpfAbort(AuthResult.TEMPERROR, "include: temporary error")
        raise _SpfAbort(AuthResult.PERMERROR, "include target returned none or permerror (s5.2)")
    if d.name == "ptr":
        _count_term(state)
        if not (monotone and d.qualifier == "+"):
            state.nonmonotone_ptr = True
        if "ptr" not in state.notes:
            state.notes.append("ptr")
        return False
    if d.name == "exists":
        _count_term(state)
        answer = _query(state, _target_name(d.domain_spec or "", state, domain), "A")  # A even for IPv6 (s5.7)
        if answer.status != "ok" or not answer.records:
            _void(state)
            return False
        return True
    # a / mx
    _count_term(state)
    target = _target_name(d.domain_spec, state, domain) if d.domain_spec else domain
    if d.name == "a":
        answer = _query(state, target, _host_rdtype(state))
        if answer.status != "ok" or not answer.records:
            _void(state)
            return False
        return any(_ip_matches(state.ip, addr, d.cidr4, d.cidr6) for addr in _addresses(answer))
    answer = _query(state, target, "MX")
    if answer.status != "ok" or not answer.records:
        _void(state)
        return False
    if len(answer.records) > MAX_MX_NAMES:
        raise _SpfAbort(AuthResult.PERMERROR, "more than 10 MX names (s4.6.4)")
    for record in answer.records:
        host = record.split()[-1] if record.split() else ""
        host_name = normalise_dns_name(host)
        if host_name is None or host_name == "":  # null MX (RFC 7505) or garbage
            continue
        addresses = _query(state, host_name, _host_rdtype(state))
        if any(_ip_matches(state.ip, addr, d.cidr4, d.cidr6) for addr in _addresses(addresses)):
            return True
    return False


def _explanation(record: _Record, state: _State, domain: str) -> None:
    """s6.2: compute the sender's explanation; any problem means "no explanation"."""
    if record.exp is None:
        return
    try:
        target = _target_name(record.exp, state, domain)
        answer = state.resolver.query(target, "TXT")
        if answer.status != "ok" or len(answer.records) != 1:
            return
        text = answer.records[0]
        if not text.isascii():
            return
        _check_macro_string(text, exp=True)
        expanded = expand_macros(text, state, domain, exp=True)
        # s6.2: US-ASCII only; bounded. Sender-controlled, so it is never copied into the report.
        state.sender_explanation = "".join(c for c in expanded if 0x20 <= ord(c) < 0x7F)[:MAX_EXPLANATION_CHARS]
    except _SpfAbort:
        return


def _select_record(state: _State, domain: str) -> str | None:
    answer = _query(state, domain, "TXT")
    if answer.status in ("nxdomain", "nodata"):
        return None
    records = [r for r in answer.records if r[:6].lower() == "v=spf1" and (len(r) == 6 or r[6] == " ")]
    if len(records) > 1:
        raise _SpfAbort(AuthResult.PERMERROR, "multiple SPF records (s4.5)")
    return records[0] if records else None


def _check_host(state: _State, domain: str, depth: int, monotone: bool, *, top: bool) -> AuthResult:
    if depth > MAX_DEPTH:
        raise _SpfAbort(AuthResult.PERMERROR, "recursion limit")
    name = normalise_dns_name(domain)
    if name is None or "." not in name:
        return AuthResult.NONE  # s4.3: malformed or single-label domain
    record_text = _select_record(state, name)
    if record_text is None:
        return AuthResult.NONE
    record = parse_record(record_text)
    for directive in record.directives:
        if _evaluate_mechanism(directive, state, name, depth, monotone):
            result = _QUALIFIERS[directive.qualifier]
            if top or depth == 0:
                state.matched = directive.text
            if result is AuthResult.FAIL:
                _explanation(record, state, name)
            return result
    if record.redirect is not None and not record.has_all:
        _count_term(state)
        target = expand_macros(record.redirect, state, name)
        target = target[:-1] if target.endswith(".") else target
        while len(target) > 253 and "." in target:
            target = target.split(".", 1)[1]
        redirected = _check_host(state, target, depth + 1, monotone, top=top)
        if redirected is AuthResult.NONE:
            raise _SpfAbort(AuthResult.PERMERROR, "redirect target has no SPF record (s6.1)")
        return redirected
    return AuthResult.NEUTRAL  # s4.7 default result


def check_spf(
    ip: IPAddress | None,
    mail_from: str | None,
    helo: str | None,
    resolver: DnsResolver,
    *,
    now: datetime,
    receiver: str = "unknown",
) -> SpfEvaluation:
    """Evaluate SPF for the MAIL FROM identity, or the HELO identity when MAIL FROM is null (s2.4).

    ``mail_from`` is the envelope sender from a *trusted* source; ``None`` means it is unknown (no
    trustworthy Return-Path), ``""`` the null reverse-path. ``ip`` must come from the trusted boundary
    Received field. Unknown inputs yield ``none`` - not authenticated.
    """
    if ip is not None and isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    client = str(ip) if ip is not None else None
    if mail_from is None:
        return SpfEvaluation(AuthResult.NONE, None, client, explanation="envelope sender unknown (no trusted Return-Path)")
    if mail_from == "":
        if helo is None:
            return SpfEvaluation(AuthResult.NONE, None, client, explanation="null reverse-path and no usable HELO identity")
        local, sender_domain = "postmaster", helo  # s2.4
    else:
        local, at, domain_part = mail_from.strip().rpartition("@")
        if not at:
            local, domain_part = "", mail_from.strip()
        sender_domain = normalise_domain(domain_part) or ""
        local = local or "postmaster"  # s4.3
        if not sender_domain:
            return SpfEvaluation(AuthResult.NONE, None, client, explanation="malformed envelope sender domain (s4.3)")
    if ip is None:
        return SpfEvaluation(
            AuthResult.NONE, sender_domain, None, explanation="SMTP client address unknown (no trusted Received)"
        )
    state = _State(
        ip=ip,
        sender=f"{local}@{sender_domain}",
        local=local,
        sender_domain=sender_domain,
        helo=helo,
        receiver=receiver,
        now=now,
        resolver=resolver,
    )
    try:
        result = _check_host(state, sender_domain, 0, True, top=True)
        explanation = (
            f"matched {state.matched}"
            if state.matched
            else ("no SPF record" if result is AuthResult.NONE else "default result (s4.7)")
        )
        if result is AuthResult.PASS and (state.nonmonotone_ptr or state.p_macro):
            result = AuthResult.NEUTRAL
            explanation = "pass depended on an unevaluated ptr mechanism or %{p} macro (RFC 7208 s5.5); downgraded to neutral"
    except _SpfAbort as abort:
        result, explanation = abort.result, f"{abort.result.value}: {abort.reason}"
    if "ptr" in state.notes and "ptr" not in explanation:
        explanation += "; ptr mechanism not evaluated (RFC 7208 s5.5)"
    return SpfEvaluation(
        result=result,
        domain=sender_domain,
        client_ip=client,
        dns_lookups=state.lookups,
        void_lookups=state.voids,
        explanation=explanation,
        sender_explanation=state.sender_explanation,
    )
