"""Hardened parsing of untrusted ``.eml`` messages (RFC 5322, RFC 2045-2047, RFC 6532).

Every byte of the message is attacker-controlled, so the parser is written for *bounded, total* behaviour:

* the only exception it raises is :class:`~paycheck.errors.PayloadTooLarge` (size checked before parsing);
* header fields are capped (500 fields, 998-octet physical lines flagged per RFC 5322 s2.1.1, unfolded
  fields truncated at 16 KiB), MIME nesting is capped at depth 10 and 100 parts, and at most 256 KiB of
  decoded text is kept for language analysis. Hitting a limit is recorded as a structural anomaly;
* the MIME walk is iterative (an explicit stack), so hostile nesting cannot exhaust the interpreter stack
  (``email.feedparser`` and ``email.headerregistry`` both recurse; the latter raises ``RecursionError``
  on deeply nested comments - verified empirically);
* charsets are allow-listed: ``punycode``, ``idna`` and ``utf-7`` are "text encodings" to Python but have
  quadratic decoders or a history of filter-evasion abuse, so unknown charsets decode as UTF-8 with
  replacement characters.

Address parsing follows what a *mail user agent* displays rather than strict RFC 5322 grammar: in
``"x" <a@b>`` the mailbox is the angle-addr and everything before it is display text. The standard
library parser is run as a differential cross-check on the From field; when the two disagree (e.g. for
``accounts@acme.example <attacker@evil.example>``, where ``email.headerregistry`` returns the display
text as the address) the union of mailboxes is kept, which surfaces the ambiguity as "multiple From
mailboxes" and makes DMARC fail closed instead of silently trusting either interpretation.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import contextlib
import email.header
import email.policy
import email.utils
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import TYPE_CHECKING

from paycheck.errors import PayloadTooLarge
from paycheck.provenance.domains import normalise_domain, to_unicode

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings

MAX_HEADER_FIELDS = 500
MAX_LINE_OCTETS = 998  # RFC 5322 s2.1.1
MAX_FIELD_CHARS = 16 * 1024
MAX_ADDRESS_FIELD_CHARS = 4096
MAX_MIME_DEPTH = 10
MAX_MIME_PARTS = 100
MAX_TEXT_CHARS = 256 * 1024
MAX_COMMENT_DEPTH = 16
MAX_MAILBOXES = 32
MAX_ADDRESS_FIELDS = 8  # From/Reply-To fields parsed; more is already an anomaly
MAX_HTML_CHARS = 128 * 1024
MAX_DISPLAY_NAME_CHARS = 256
MAX_LOCAL_PART_CHARS = 64  # RFC 5321 s4.5.3.1.1

_FIELD_RE = re.compile(rb"^([\x21-\x39\x3b-\x7e]+)([ \t]*):(.*)\Z", re.S)
_HEADER_END_RE = re.compile(rb"\r?\n\r?\n")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_WSP_RE = re.compile(r"\s+")
_ENCODED_WORD_RE = re.compile(r"=\?[^?\s]{1,40}\?[bBqQ]\?[^?\s]{0,1000}\?=")

_ALLOWED_CHARSETS = frozenset(
    {
        "utf-8", "ascii", "utf-16", "utf-16-le", "utf-16-be", "utf-32",
        *(f"iso8859-{n}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16)),
        *(f"cp{n}" for n in (437, 850, 852, 866, 874, 932, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258)),
        "koi8-r", "koi8-u", "gb2312", "gbk", "gb18030", "big5", "big5hkscs", "shift_jis", "euc_jp",
        "iso2022_jp", "euc_kr", "mac-roman", "tis-620",
    }
)  # fmt: skip


class Anomaly:
    """Stable identifiers for structural parsing anomalies (PII-free; safe to persist and log)."""

    HEADER_LIMIT = "header_limit_exceeded"
    OVERLONG_LINE = "overlong_header_line"
    OVERLONG_FIELD = "overlong_header_field"
    MALFORMED_LINE = "malformed_header_line"
    OBSOLETE_SYNTAX = "obsolete_header_syntax"
    CONTROL_CHARS = "control_characters_in_header"
    NO_SEPARATOR = "no_header_body_separator"
    NO_HEADERS = "no_headers"
    MIME_DEPTH = "mime_depth_exceeded"
    MIME_PARTS = "mime_parts_exceeded"
    MIME_BOUNDARY = "mime_boundary_invalid"
    TEXT_TRUNCATED = "text_truncated"
    ADDRESS_DEFECT = "address_syntax_defect"
    ADDRESS_DIFFERENTIAL = "address_parser_differential"
    ENCODED_WORD_IN_ADDRESS = "encoded_word_in_address"
    COMMENT_NESTING = "comment_nesting_exceeded"
    DATE_INVALID = "date_invalid"
    MESSAGE_ID_INVALID = "message_id_invalid"

    # Anomalies that indicate a deliberately hostile structure (counted towards HEADER_ANOMALY).
    SEVERE: frozenset[str] = frozenset({HEADER_LIMIT, MIME_DEPTH, MIME_PARTS})


@dataclass(frozen=True, slots=True)
class HeaderField:
    """One unfolded header field. ``index`` 0 is the topmost (most recently added) field."""

    index: int
    name: str
    lname: str
    value: str


@dataclass(frozen=True, slots=True)
class Mailbox:
    display_name: str  # RFC 2047-decoded, control characters removed, bounded
    local_part: str
    domain: str  # normalised A-label, lower case
    domain_unicode: str

    @property
    def address(self) -> str:
        return f"{self.local_part}@{self.domain}"

    @property
    def key(self) -> str:
        """Comparison key: local-part case is preserved by RFC 5321 but compared case-insensitively here."""
        return f"{self.local_part.lower()}@{self.domain}"


@dataclass(frozen=True, slots=True)
class AddressList:
    mailboxes: tuple[Mailbox, ...] = ()
    defects: frozenset[str] = frozenset()
    null_path: bool = False  # "<>" (null reverse-path, RFC 5321 s4.5.5)


@dataclass(frozen=True)
class ParsedMessage:
    headers: tuple[HeaderField, ...]
    body: bytes
    anomalies: frozenset[str]
    from_header_count: int
    from_mailboxes: tuple[Mailbox, ...]  # union over all From fields and both parsers, de-duplicated
    from_defects: frozenset[str]
    date: datetime | None  # aware (UTC when the zone is unknown / "-0000")
    date_present: bool
    message_id_present: bool
    message_id_domain: str | None
    subject: str
    text: str  # bounded decoded text (Subject excluded) for language analysis only
    mime_parts: int = 0
    mime_depth: int = 0
    dkim_signature_count: int = 0
    _by_name: dict[str, tuple[HeaderField, ...]] = field(default_factory=dict, repr=False)

    def fields(self, lname: str) -> tuple[HeaderField, ...]:
        return self._by_name.get(lname, ())

    def first(self, lname: str) -> HeaderField | None:
        found = self._by_name.get(lname)
        return found[0] if found else None


# ---------------------------------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------------------------------


def sanitise(text: str, limit: int) -> str:
    """Remove control characters, collapse whitespace and bound length (for values that leave the parser)."""
    cleaned = _CONTROL_RE.sub(" ", text)
    cleaned = _WSP_RE.sub(" ", cleaned).strip()
    return cleaned[:limit]


def decode_rfc2047(text: str) -> str:
    """Decode RFC 2047 encoded-words leniently (as MUAs do); never raises."""
    if "=?" not in text:
        return text
    try:
        parts = email.header.decode_header(text)
        out: list[str] = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                out.append(_decode_bytes(chunk, charset or "ascii"))
            else:
                out.append(chunk)
        return "".join(out)
    except Exception:  # malformed encoded-words: keep the raw text
        return text


def _decode_bytes(data: bytes, charset: str | None) -> str:
    name = "utf-8"
    if charset:
        try:
            looked_up = codecs.lookup(charset.strip().strip('"').lower()).name
        except (LookupError, ValueError):
            looked_up = "utf-8"
        if looked_up in _ALLOWED_CHARSETS:
            name = looked_up
    try:
        return data.decode(name, errors="replace")
    except Exception:  # some CJK codecs raise on pathological input even with errors="replace"
        return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------------------------------
# Address parsing (MUA semantics, bounded)
# ---------------------------------------------------------------------------------------------------


@dataclass
class _Element:
    phrase: list[str] = field(default_factory=list)  # display text segments (quoted strings unquoted)
    raw: list[str] = field(default_factory=list)  # addr-spec reconstruction (quotes kept)
    comments: list[str] = field(default_factory=list)
    angles: list[tuple[str, str]] = field(default_factory=list)  # (display text before, angle content)


def _unquote_local(local: str) -> str:
    local = local.strip()
    if len(local) >= 2 and local[0] == '"' and local[-1] == '"':
        inner = local[1:-1]
        return re.sub(r"\\(.)", r"\1", inner)
    return local


def _split_elements(value: str, defects: set[str]) -> list[_Element]:
    elements: list[_Element] = [_Element()]
    pending_phrase: list[str] = []
    pending_special = False  # an unquoted "@" in display text is not RFC 5322 phrase syntax
    i, n = 0, len(value)
    steps = 0
    while i < n:
        steps += 1
        if steps > n + 16:  # every branch consumes >= 1 character; this is a second, independent guard
            defects.add(Anomaly.ADDRESS_DEFECT)
            break
        ch = value[i]
        cur = elements[-1]
        if ch == '"':
            j, buf = i + 1, []
            while j < n and value[j] != '"':
                if value[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(value[j])
                j += 1
            if j >= n:
                defects.add(Anomaly.ADDRESS_DEFECT)
            text = "".join(buf)
            pending_phrase.append(text)
            cur.raw.append('"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"')
            i = j + 1
        elif ch == "(":
            depth, j, buf = 1, i + 1, []
            while j < n and depth:
                c = value[j]
                if c == "\\" and j + 1 < n:
                    buf.append(value[j + 1])
                    j += 2
                    continue
                if c == "(":
                    depth += 1
                    if depth > MAX_COMMENT_DEPTH:
                        defects.add(Anomaly.COMMENT_NESTING)
                        j = n  # treat the remainder as comment text
                        break
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                buf.append(c)
                j += 1
            if j >= n and depth:
                defects.add(Anomaly.ADDRESS_DEFECT)
            cur.comments.append("".join(buf))
            i = j + 1
        elif ch == "<":
            j = value.find(">", i + 1)
            if j < 0:
                defects.add(Anomaly.ADDRESS_DEFECT)
                j = n
            content = value[i + 1 : j]
            if pending_special:
                defects.add(Anomaly.ADDRESS_DEFECT)
            cur.angles.append((" ".join(pending_phrase), content))
            pending_phrase, pending_special = [], False
            i = j + 1
        elif ch == ",":
            cur.phrase.extend(pending_phrase)
            pending_phrase, pending_special = [], False
            elements.append(_Element())
            i += 1
        elif ch == ":" and not cur.angles:
            # RFC 5322 group syntax "name: a@b, c@d;" - the group name is not a mailbox
            pending_phrase = []
            cur.raw.clear()
            i += 1
        elif ch == ";":
            pending_phrase = []
            elements.append(_Element())
            i += 1
        else:
            # Always consume at least one character: a ":" after an angle-addr is plain text here, and a
            # zero-length chunk would loop forever (found by fuzzing: "<a@b.example>\rX: <>").
            j = i + 1
            while j < n and value[j] not in '"(<,:;':
                j += 1
            chunk = value[i:j]
            pending_special = pending_special or "@" in chunk
            pending_phrase.append(chunk)
            cur.raw.append(chunk)
            i = j
        if len(elements) > MAX_MAILBOXES * 2:
            defects.add(Anomaly.ADDRESS_DEFECT)
            break
    if pending_phrase:
        elements[-1].phrase.extend(pending_phrase)
    return elements


def _make_mailbox(addr: str, display: str, defects: set[str]) -> Mailbox | None:
    addr = addr.strip()
    if addr.startswith("@") and ":" in addr:  # obsolete source route <@a,@b:user@host> (RFC 5322 s4.4)
        addr = addr.split(":", 1)[1].strip()
    if "@" not in addr:
        if addr:
            defects.add(Anomaly.ADDRESS_DEFECT)
        return None
    local_raw, _, domain_raw = addr.rpartition("@")
    local_raw, domain_raw = local_raw.strip(), "".join(domain_raw.split())
    if local_raw.startswith('"') and local_raw.endswith('"') and len(local_raw) >= 2:
        local = _unquote_local(local_raw)
    else:
        local = "".join(local_raw.split())  # CFWS inside an unquoted local-part is obsolete syntax
        if local != local_raw:
            defects.add(Anomaly.ADDRESS_DEFECT)
    if "=?" in local or "=?" in domain_raw:
        defects.add(Anomaly.ENCODED_WORD_IN_ADDRESS)  # RFC 2047 s5(3): never valid in an addr-spec
    if not local or len(local) > MAX_LOCAL_PART_CHARS or _CONTROL_RE.search(local):
        defects.add(Anomaly.ADDRESS_DEFECT)
        if not local or _CONTROL_RE.search(local):
            return None
        local = local[:MAX_LOCAL_PART_CHARS]
    domain = normalise_domain(domain_raw)
    if domain is None:
        defects.add(Anomaly.ADDRESS_DEFECT)
        return None
    name = sanitise(decode_rfc2047(display), MAX_DISPLAY_NAME_CHARS)
    return Mailbox(display_name=name, local_part=local, domain=domain, domain_unicode=to_unicode(domain))


def parse_address_list(value: str) -> AddressList:
    """Parse a mailbox-list / address-list field value with MUA semantics; never raises."""
    defects: set[str] = set()
    if len(value) > MAX_ADDRESS_FIELD_CHARS:
        defects.add(Anomaly.ADDRESS_DEFECT)
        value = value[:MAX_ADDRESS_FIELD_CHARS]
    stripped = "".join(value.split())
    if stripped == "<>":
        return AddressList(null_path=True)
    mailboxes: list[Mailbox] = []
    for element in _split_elements(value, defects):
        if element.angles:
            if len(element.angles) > 1:
                defects.add(Anomaly.ADDRESS_DEFECT)
            for display, content in element.angles:
                mb = _make_mailbox(content, display or " ".join(element.comments), defects)
                if mb is not None:
                    mailboxes.append(mb)
            if "".join(element.phrase).strip():  # text after an angle-addr is not RFC 5322 name-addr syntax
                defects.add(Anomaly.ADDRESS_DEFECT)
        else:
            raw = "".join(element.raw).strip()
            if raw:
                mb = _make_mailbox(raw, " ".join(element.comments), defects)
                if mb is not None:
                    mailboxes.append(mb)
        if len(mailboxes) >= MAX_MAILBOXES:
            defects.add(Anomaly.ADDRESS_DEFECT)
            break
    return AddressList(mailboxes=_dedupe(mailboxes), defects=frozenset(defects))


def _dedupe(mailboxes: list[Mailbox]) -> tuple[Mailbox, ...]:
    seen: dict[str, Mailbox] = {}
    for mb in mailboxes:
        seen.setdefault(mb.key, mb)
    return tuple(seen.values())


def stdlib_addresses(value: str) -> tuple[set[str], bool]:
    """Addresses as parsed by ``email.headerregistry`` (differential oracle). Returns (keys, parsed_ok)."""
    if len(value) > MAX_ADDRESS_FIELD_CHARS or value.count("(") > MAX_COMMENT_DEPTH:
        return set(), False
    try:
        header = email.policy.default.header_factory("from", value)
        keys = set()
        for addr in header.addresses:  # type: ignore[attr-defined]
            if not addr.username or not addr.domain:
                continue
            domain = normalise_domain(addr.domain)
            if domain is not None:
                keys.add(f"{addr.username.lower()}@{domain}")
        return keys, True
    except Exception:  # includes RecursionError on hostile nesting
        return set(), False


_ATEXT = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-")


def find_embedded_addresses(text: str, limit: int = 8) -> list[str]:
    """Addresses (``local@domain`` keys) written inside free text such as a display name.

    Scans outwards from each ``@`` with bounded windows (64 octets left, 253 right) instead of using a
    regular expression, so a long run of local-part characters cannot cause super-linear backtracking.
    """
    found: list[str] = []
    start = 0
    allowed_local = _ATEXT
    while len(found) < limit:
        at = text.find("@", start)
        if at < 0:
            break
        start = at + 1
        left = at
        while left > 0 and at - left < MAX_LOCAL_PART_CHARS and text[left - 1] in allowed_local:
            left -= 1
        right = at + 1
        while right < len(text) and right - at <= 253 and (text[right].isalnum() or text[right] in ".-"):
            right += 1
        local = text[left:at].strip(".")
        domain = normalise_domain(text[at + 1 : right].strip(".-"))
        if local and domain:
            key = f"{local.lower()}@{domain}"
            if key not in found:
                found.append(key)
    return found


# ---------------------------------------------------------------------------------------------------
# Header block
# ---------------------------------------------------------------------------------------------------


def _split_header_block(raw: bytes) -> tuple[bytes, bytes, bool]:
    if raw.startswith(b"\r\n") or raw.startswith(b"\n"):
        return b"", raw.split(b"\n", 1)[1] if b"\n" in raw else b"", True
    match = _HEADER_END_RE.search(raw)
    if match is None:
        return raw, b"", False
    return raw[: match.start()], raw[match.end() :], True


def parse_headers(block: bytes, anomalies: set[str], *, limit: int = MAX_HEADER_FIELDS) -> list[HeaderField]:
    """Unfold and decode header fields (RFC 5322 s2.2.3); bounded and total."""
    fields: list[HeaderField] = []
    current_name: str | None = None
    current_parts: list[bytes] = []

    def flush() -> None:
        nonlocal current_name, current_parts
        if current_name is None:
            return
        if len(fields) >= limit:
            anomalies.add(Anomaly.HEADER_LIMIT)
        else:
            joined = b"".join(current_parts)
            if len(joined) > MAX_FIELD_CHARS * 4:
                joined = joined[: MAX_FIELD_CHARS * 4]
            text = joined.decode("utf-8", errors="replace")
            if len(text) > MAX_FIELD_CHARS:
                anomalies.add(Anomaly.OVERLONG_FIELD)
                text = text[:MAX_FIELD_CHARS]
            if _CONTROL_RE.search(text.replace("\t", " ")):
                anomalies.add(Anomaly.CONTROL_CHARS)
            fields.append(HeaderField(index=len(fields), name=current_name, lname=current_name.lower(), value=text.strip()))
        current_name, current_parts = None, []

    lines = block.split(b"\n")
    for number, line in enumerate(lines):
        if line.endswith(b"\r"):
            line = line[:-1]
        if len(line) > MAX_LINE_OCTETS:
            anomalies.add(Anomaly.OVERLONG_LINE)
        if line[:1] in (b" ", b"\t"):
            if current_name is None:
                anomalies.add(Anomaly.MALFORMED_LINE)
            else:
                current_parts.append(line)  # unfolding: the CRLF is removed, the WSP kept
            continue
        flush()
        if len(fields) >= limit:
            anomalies.add(Anomaly.HEADER_LIMIT)
            break
        match = _FIELD_RE.match(line)
        if match is None:
            if number == 0 and line.startswith(b"From "):
                continue  # mbox "From " separator line
            if line:
                anomalies.add(Anomaly.MALFORMED_LINE)
            continue
        if match.group(2):
            anomalies.add(Anomaly.OBSOLETE_SYNTAX)  # WSP before the colon (RFC 5322 s4.5)
        current_name = match.group(1).decode("ascii")
        current_parts = [match.group(3)]
    flush()
    return fields


# ---------------------------------------------------------------------------------------------------
# MIME text extraction (iterative, bounded)
# ---------------------------------------------------------------------------------------------------


def _parse_params(value: str) -> tuple[str, dict[str, str]]:
    parts: list[str] = []
    buf: list[str] = []
    quoted = False
    for ch in value[:4096]:
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    main = parts[0].strip().lower()
    params: dict[str, str] = {}
    for item in parts[1:33]:
        key, sep, val = item.partition("=")
        if not sep:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1].replace('\\"', '"')
        params.setdefault(key.strip().lower(), val)
    return main, params


class _HtmlText(HTMLParser):
    _SKIP = frozenset({"script", "style", "head", "title", "template"})
    _BREAK = frozenset({"br", "p", "div", "tr", "li", "td", "th", "h1", "h2", "h3", "h4", "table"})

    def __init__(self, limit: int) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.size = 0
        self.limit = limit
        self.skip = 0

    def handle_starttag(self, tag: str, attrs: object) -> None:
        if tag in self._SKIP:
            self.skip += 1
        elif tag in self._BREAK:
            self.out.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self.skip:
            self.skip -= 1
        elif tag in self._BREAK:
            self.out.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.skip and self.size < self.limit:
            self.out.append(data)
            self.size += len(data)


def _html_to_text(html: str, limit: int) -> str:
    parser = _HtmlText(limit)
    with contextlib.suppress(Exception):  # HTMLParser is lenient; a markup quirk must never abort analysis
        parser.feed(html)
        parser.close()
    return "".join(parser.out)[:limit]


def _decode_transfer(data: bytes, cte: str) -> bytes:
    if cte == "base64":
        cleaned = re.sub(rb"[^A-Za-z0-9+/]", b"", data)
        cleaned = cleaned[: len(cleaned) - len(cleaned) % 4]
        try:
            return base64.b64decode(cleaned)
        except (binascii.Error, ValueError):
            return b""
    if cte == "quoted-printable":
        try:
            return binascii.a2b_qp(data)
        except (binascii.Error, ValueError):
            return data
    return data


def _split_multipart(body: bytes, boundary: str) -> list[bytes] | None:
    if not 1 <= len(boundary) <= 70 or not boundary.isascii():  # RFC 2046 s5.1.1
        return None
    delim = re.compile(rb"(?:\A|\r?\n)--" + re.escape(boundary.encode("ascii")) + rb"(--)?[ \t]*(?=\r?\n|\Z)")
    parts: list[bytes] = []
    last_end: int | None = None
    for match in delim.finditer(body):
        if last_end is not None:
            parts.append(body[last_end : match.start()])
            if len(parts) > MAX_MIME_PARTS:
                break
        if match.group(1):  # close-delimiter
            last_end = None
            break
        last_end = match.end()
    if last_end is not None:  # missing close-delimiter: keep the trailing part
        parts.append(body[last_end:])
    return parts


def _entity(data: bytes) -> tuple[list[HeaderField], bytes]:
    data = data[2:] if data.startswith(b"\r\n") else data[1:] if data.startswith(b"\n") else data
    if data.startswith(b"\r\n") or data.startswith(b"\n"):
        return [], data.split(b"\n", 1)[1] if b"\n" in data else b""
    block, body, _ = _split_header_block(data)
    local: set[str] = set()
    headers = parse_headers(block, local, limit=64)
    return headers, body


def extract_text(headers: list[HeaderField], body: bytes, anomalies: set[str]) -> tuple[str, int, int]:
    """Walk the MIME tree iteratively and return (text, parts_seen, max_depth). Bounded and total."""
    chunks: list[str] = []
    budget = MAX_TEXT_CHARS
    parts_seen = 0
    max_depth = 0
    stack: list[tuple[list[HeaderField], bytes, int]] = [(headers, body, 0)]
    while stack:
        part_headers, part_body, depth = stack.pop()
        parts_seen += 1
        max_depth = max(max_depth, depth)
        if parts_seen > MAX_MIME_PARTS:
            anomalies.add(Anomaly.MIME_PARTS)
            break
        values = {h.lname: h.value for h in reversed(part_headers)}  # first occurrence wins
        ctype, params = _parse_params(values.get("content-type", "text/plain"))
        cte = values.get("content-transfer-encoding", "7bit").strip().lower()
        disposition, _ = _parse_params(values.get("content-disposition", "inline"))
        if ctype.startswith("multipart/"):
            if depth >= MAX_MIME_DEPTH:
                anomalies.add(Anomaly.MIME_DEPTH)
                continue
            pieces = _split_multipart(part_body, params.get("boundary", ""))
            if pieces is None:
                anomalies.add(Anomaly.MIME_BOUNDARY)
                continue
            for piece in reversed(pieces[:MAX_MIME_PARTS]):
                sub_headers, sub_body = _entity(piece)
                stack.append((sub_headers, sub_body, depth + 1))
            continue
        if ctype == "message/rfc822":
            if depth >= MAX_MIME_DEPTH:
                anomalies.add(Anomaly.MIME_DEPTH)
                continue
            inner_block, inner_body, _ = _split_header_block(part_body)
            local: set[str] = set()
            inner_headers = parse_headers(inner_block, local, limit=64)
            stack.append((inner_headers, inner_body, depth + 1))
            continue
        if disposition == "attachment" or budget <= 0:
            continue
        if ctype not in ("text/plain", "text/html", ""):
            continue
        raw = _decode_transfer(part_body[: budget * 4 + 1024], cte)
        text = _decode_bytes(raw, params.get("charset", "utf-8"))
        if ctype == "text/html":  # tag-dense markup is costly to parse: cap the markup, not just the text
            text = _html_to_text(text[:MAX_HTML_CHARS], budget)
        if len(text) > budget:
            anomalies.add(Anomaly.TEXT_TRUNCATED)
            text = text[:budget]
        chunks.append(text)
        budget -= len(text)
    return "\n".join(chunks), parts_seen, max_depth


# ---------------------------------------------------------------------------------------------------
# Whole message
# ---------------------------------------------------------------------------------------------------


def parse_date(value: str) -> datetime | None:
    """RFC 5322 s3.3 date-time -> aware datetime (UTC if the zone is "-0000"/unknown); None if invalid."""
    try:
        parsed = email.utils.parsedate_to_datetime(value.strip()[:256])
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def message_id_domain(value: str) -> str | None:
    """Right-hand side of a msg-id (RFC 5322 s3.6.4) as a normalised domain, or None if not a domain."""
    text = value.strip()
    start, end = text.find("<"), text.rfind(">")
    if start >= 0 and end > start:
        text = text[start + 1 : end]
    _, at, right = text.rpartition("@")
    if not at:
        return None
    return normalise_domain(right)


def check_size(raw: bytes, settings: Settings) -> None:
    if len(raw) > settings.max_eml_bytes:
        raise PayloadTooLarge(detail="email exceeds max_eml_bytes")


def parse_message(raw: bytes, settings: Settings) -> ParsedMessage:
    """Parse an untrusted message. Raises only :class:`PayloadTooLarge`; everything else is an anomaly."""
    check_size(raw, settings)
    anomalies: set[str] = set()
    block, body, separated = _split_header_block(raw)
    if not separated:
        anomalies.add(Anomaly.NO_SEPARATOR)
    headers = parse_headers(block, anomalies)
    if not headers:
        anomalies.add(Anomaly.NO_HEADERS)
    by_name: dict[str, list[HeaderField]] = {}
    for h in headers:
        by_name.setdefault(h.lname, []).append(h)

    from_fields = by_name.get("from", [])
    from_defects: set[str] = set()
    mailboxes: list[Mailbox] = []
    for f in from_fields[:MAX_ADDRESS_FIELDS]:
        parsed = parse_address_list(f.value)
        from_defects |= parsed.defects
        mailboxes.extend(parsed.mailboxes)
        ours = {mb.key for mb in parsed.mailboxes}
        theirs, ok = stdlib_addresses(f.value)
        extra = theirs - ours
        if ok and extra:
            from_defects.add(Anomaly.ADDRESS_DIFFERENTIAL)
            for key in sorted(extra):
                local, _, domain = key.rpartition("@")
                mailboxes.append(Mailbox(display_name="", local_part=local, domain=domain, domain_unicode=to_unicode(domain)))

    date_field = by_name.get("date", [None])[0]
    date = parse_date(date_field.value) if date_field else None
    if date_field is not None and date is None:
        anomalies.add(Anomaly.DATE_INVALID)
    mid_field = by_name.get("message-id", [None])[0]
    mid_domain = message_id_domain(mid_field.value) if mid_field else None
    if mid_field is not None and mid_domain is None:
        anomalies.add(Anomaly.MESSAGE_ID_INVALID)
    subject_field = by_name.get("subject", [None])[0]
    subject = sanitise(decode_rfc2047(subject_field.value), 998) if subject_field else ""

    top_headers = [h for h in headers if h.lname.startswith("content-") or h.lname == "mime-version"]
    text, parts, depth = extract_text(top_headers, body, anomalies)
    return ParsedMessage(
        headers=tuple(headers),
        body=body,
        anomalies=frozenset(anomalies),
        from_header_count=len(from_fields),
        from_mailboxes=_dedupe(mailboxes),
        from_defects=frozenset(from_defects),
        date=date,
        date_present=date_field is not None,
        message_id_present=mid_field is not None,
        message_id_domain=mid_domain,
        subject=subject,
        text=text,
        mime_parts=parts,
        mime_depth=depth,
        dkim_signature_count=len(by_name.get("dkim-signature", [])),
        _by_name={k: tuple(v) for k, v in by_name.items()},
    )
