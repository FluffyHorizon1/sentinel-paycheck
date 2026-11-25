"""Trace-header analysis: locate the trusted boundary ``Received`` header (RFC 5321 s4.4, RFC 5322 s3.6.7).

Trust model
-----------
Each MTA *prepends* its ``Received`` field, so the only fields we can trust are those added by our own
infrastructure, which sit **above** the first field our boundary MTA wrote when it accepted the message
from the Internet. Everything below that point - including any ``Received`` field that merely *claims*
``by mx.harbourside-accounts.example`` - was supplied by the sender and is attacker-controlled.

:func:`find_boundary` therefore walks the ``Received`` fields **from the top** and trusts nothing it has not
positively recognised as ours:

1. fields whose ``by`` host is in ``settings.internal_mta_hosts`` (our own final-delivery, filtering or relay
   hosts *behind* the boundary; default empty) are skipped;
2. the first other field must be ``by`` a host in ``settings.boundary_mta_hosts`` - that field is the boundary.
   Otherwise the boundary is **absent** and :attr:`Boundary.anomaly` says why (a header anomaly). An unlisted
   host on top - a backup MX, a renamed MX, a cloud front-end - is indistinguishable from mail that never
   crossed our boundary, and skipping it would hand trust to whatever field lies below: the attacker's own forged
   ``by mx...`` field, which then supplies an SPF-authorised client address (review finding B4). **Every MX and
   every internet-facing front-end must therefore be listed in ``boundary_mta_hosts``, and every host that
   writes a field above them in ``internal_mta_hosts``** (a host in both lists counts as a boundary host);
3. if the boundary field records an *internal* client (loopback / RFC 1918 / link-local / ULA - e.g. a content
   filter re-injecting the message on 127.0.0.1) the field immediately below it is necessarily ours as well, so
   the walk continues downwards while every hop is ``by`` a boundary host, up to 5 hops. This is safe because only
   a client already inside our network can produce an internal address in a field our MTA wrote. Python's
   ``ipaddress.is_private`` is deliberately *not* used: it is ``True`` for the RFC 5737 / RFC 3849 documentation
   ranges, which the corpus uses for external senders, and would let the walk descend into attacker-written
   headers.

A message without any ``Received`` field (never delivered by SMTP, or exported without its trace) has no boundary
but no anomaly either. Only the topmost 25 ``Received`` fields are examined: our infrastructure *prepends* its
fields, so a boundary field buried deeper can only have been written by the sender, and parsing a flood of trace
fields would be a CPU-exhaustion vector.

Client address extraction
-------------------------
The SMTP client's HELO/EHLO argument is attacker-chosen and is embedded verbatim by the boundary MTA, so
the address must come from the MTA's own TCP-information comment, never from the HELO token:

* Postfix / Sendmail / Gmail / Exchange Online: ``from HELO (RDNS [IP])`` - IP from the first comment;
  the HELO is the whitespace-delimited token after ``from`` (read as one token even if it contains
  parentheses, so ``EHLO x(unknown[192.0.2.10])`` cannot inject a fake comment);
* on-premises Exchange: ``from HELO (IP)`` - a bare address in the first comment;
* Exim: ``from RDNS ([IP]:port helo=HELO)`` or ``from [IP] (port=N helo=HELO)`` - the address is the
  bracketed literal *before* ``helo=``, or the ``from`` token itself when it is an address literal;
* qmail: ``from RDNS (HELO helo) (IP)``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from paycheck.provenance.domains import normalise_domain
from paycheck.provenance.message import HeaderField, parse_date

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

MAX_INTERNAL_HOPS = 5
MAX_RECEIVED_SCANNED = 25  # our fields are prepended, so the boundary is always near the top
MAX_RECEIVED_CHARS = 4096
_KEYWORDS = frozenset({"from", "by", "via", "with", "id", "for"})
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    )
)
_BRACKET_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{2,45})\]", re.I)
_BARE_IP_RE = re.compile(
    r"(?<![\w.:\[])((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:(?:\d{1,3}\.){3}\d{1,3})?)(?![\w.:\]])"
)
_HELO_EQ_RE = re.compile(r"\bhelo=([^\s)]+)", re.I)
_QMAIL_HELO_RE = re.compile(r"^\s*HELO\s+(\S+)\s*$", re.I)
_ENVELOPE_RE = re.compile(r"\benvelope-(?:from|sender)\s+<?([^\s<>()]{1,320})>?", re.I)


@dataclass(frozen=True, slots=True)
class ReceivedHop:
    index: int  # header index (0 = topmost field of the message)
    by_host: str | None
    from_token: str | None
    helo: str | None
    client_ip: IPAddress | None
    timestamp: datetime | None
    envelope_from: str | None
    style: str  # "postfix" | "exim" | "qmail" | "none"


@dataclass(frozen=True, slots=True)
class Boundary:
    """Result of the trust-boundary search.

    ``trusted_index`` is the header index of the lowest field written by our infrastructure: fields with
    a *smaller* index were added inside our trust boundary. ``hop`` is that field, describing the
    external SMTP client. Both are ``None`` when no boundary field exists (then nothing is trusted).
    ``anomaly`` explains an absent boundary although ``Received`` fields exist (fixed text plus the normalised,
    LDH-only ``by`` host; no message content); ``skipped_internal`` counts the ``internal_mta_hosts`` fields above.
    """

    hop: ReceivedHop | None
    trusted_index: int | None
    internal_hops: int
    received_count: int
    anomaly: str | None = None
    skipped_internal: int = 0


def is_internal(ip: IPAddress | None) -> bool:
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in _INTERNAL_NETWORKS)


def _parse_ip(text: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _tokenise(text: str) -> list[tuple[str, str]]:
    """Split into ("word", w) and ("comment", c) tokens. A comment starts only at a token boundary."""
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            depth, j = 1, i + 1
            while j < n and depth:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "(":
                    depth += 1
                    if depth > 16:
                        j = n
                        break
                elif text[j] == ")":
                    depth -= 1
                j += 1
            tokens.append(("comment", text[i + 1 : max(i + 1, j - 1)]))
            i = j
            continue
        j = i
        while j < n and not text[j].isspace():
            j += 1
        tokens.append(("word", text[i:j]))
        i = j
        if len(tokens) > 256:
            break
    return tokens


def _split_date(value: str) -> tuple[str, str]:
    depth = 0
    cut = -1
    for pos, ch in enumerate(value):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif ch == ";" and depth == 0:
            cut = pos
    if cut < 0:
        return value, ""
    return value[:cut], value[cut + 1 :]


def parse_received(field: HeaderField) -> ReceivedHop:
    """Parse one Received field value; never raises."""
    value = field.value[:MAX_RECEIVED_CHARS]
    clauses_text, date_text = _split_date(value)
    tokens = _tokenise(clauses_text)
    clauses: dict[str, tuple[str | None, list[str]]] = {}
    i = 0
    while i < len(tokens):
        kind, text = tokens[i]
        keyword = text.lower() if kind == "word" else ""
        if keyword in _KEYWORDS and keyword not in clauses:
            word: str | None = None
            comments: list[str] = []
            j = i + 1
            if j < len(tokens) and tokens[j][0] == "word":
                word = tokens[j][1]  # taken verbatim even if it looks like a keyword (attacker HELO)
                j += 1
            while j < len(tokens) and not (tokens[j][0] == "word" and tokens[j][1].lower() in _KEYWORDS):
                if tokens[j][0] == "comment":
                    comments.append(tokens[j][1])
                j += 1
            clauses[keyword] = (word, comments)
            i = j
            continue
        i += 1

    by_word = clauses.get("by", (None, []))[0]
    by_host = normalise_domain(by_word, require_multi_label=False) if by_word else None
    from_word, from_comments = clauses.get("from", (None, []))
    helo: str | None = None
    ip: IPAddress | None = None
    style = "none"
    if from_word is not None:
        joined = " ".join(from_comments)
        helo_match = _HELO_EQ_RE.search(joined)
        literal = _BRACKET_IP_RE.fullmatch(from_word)
        if helo_match:  # Exim
            style = "exim"
            helo = helo_match.group(1)
            if literal:
                ip = _parse_ip(literal.group(1))
            else:
                before = joined[: helo_match.start()]
                found = _BRACKET_IP_RE.search(before)
                ip = _parse_ip(found.group(1)) if found else None
        elif from_comments and _QMAIL_HELO_RE.match(from_comments[0]):  # qmail
            style = "qmail"
            helo = _QMAIL_HELO_RE.match(from_comments[0]).group(1)  # type: ignore[union-attr]
            for comment in from_comments[1:2]:
                candidate = comment.rsplit("@", 1)[-1]
                ip = _parse_ip(candidate)
        elif from_comments:  # Postfix / Sendmail / Gmail / Exchange: IP from the first comment only
            style = "postfix"
            helo = from_word
            first = from_comments[0]
            found = _BRACKET_IP_RE.search(first)
            if found:
                ip = _parse_ip(found.group(1))
            else:
                bare = _BARE_IP_RE.search(first)
                ip = _parse_ip(bare.group(1)) if bare else None
        elif literal:  # Exim without TCP-info comment: "from [IP]"
            style = "exim"
            ip = _parse_ip(literal.group(1))
    if helo is not None and (helo.lower() == "unknown" or helo.startswith("[")):
        helo_norm = None  # address literal or missing HELO: no domain identity (RFC 7208 s2.3)
    else:
        helo_norm = normalise_domain(helo) if helo else None
    envelope = _ENVELOPE_RE.search(value)
    return ReceivedHop(
        index=field.index,
        by_host=by_host,
        from_token=from_word[:255] if from_word else None,
        helo=helo_norm,
        client_ip=ip,
        timestamp=parse_date(date_text) if date_text.strip() else None,
        envelope_from=envelope.group(1) if envelope else None,
        style=style,
    )


def _host_set(hosts: Iterable[str]) -> frozenset[str]:
    return frozenset(h for h in (normalise_domain(b, require_multi_label=False) for b in hosts) if h)


def find_boundary(
    headers: Sequence[HeaderField], boundary_hosts: Iterable[str], internal_hosts: Iterable[str] = ()
) -> Boundary:
    """Locate the trusted boundary Received field (see module docstring). Never raises; bounded work."""
    hosts = _host_set(boundary_hosts)
    internal_set = _host_set(internal_hosts) - hosts  # a boundary host is never skipped as internal
    received = [h for h in headers if h.lname == "received"]
    count = len(received)
    position = 0
    for position, header in enumerate(received[:MAX_RECEIVED_SCANNED]):
        hop = parse_received(header)
        if hop.by_host is not None and hop.by_host in hosts:
            break
        if hop.by_host is None or hop.by_host not in internal_set:
            where = "topmost Received field" if position == 0 else f"Received field {position + 1} from the top"
            written_by = f"is by {hop.by_host}" if hop.by_host else "has no 'by' host"
            return Boundary(
                hop=None,
                trusted_index=None,
                internal_hops=0,
                received_count=count,
                anomaly=f"{where} {written_by}, which is in neither boundary_mta_hosts nor internal_mta_hosts",
                skipped_internal=position,
            )
    else:
        if count == 0:
            return Boundary(hop=None, trusted_index=None, internal_hops=0, received_count=0)
        scanned = min(count, MAX_RECEIVED_SCANNED)
        return Boundary(
            hop=None,
            trusted_index=None,
            internal_hops=0,
            received_count=count,
            anomaly=f"no boundary MTA Received field below {scanned} internal_mta_hosts field(s)",
            skipped_internal=scanned,
        )
    skipped = position
    internal = 0
    while is_internal(hop.client_ip) and internal < MAX_INTERNAL_HOPS and position + 1 < count:
        below = parse_received(received[position + 1])
        if below.by_host is None or below.by_host not in hosts:
            break
        hop, position, internal = below, position + 1, internal + 1
    return Boundary(
        hop=hop, trusted_index=hop.index, internal_hops=internal, received_count=count, skipped_internal=skipped
    )
