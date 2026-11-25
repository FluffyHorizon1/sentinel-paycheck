"""pdfid-style static triage of PDF bytes (runs inside the sandbox).

Two complementary passes populate :class:`~paycheck.contracts.PdfTriage`:

1. **Raw byte scan** (after Didier Stevens' *pdfid*): counts name tokens such as ``/JavaScript`` and the
   structural keywords ``obj``/``stream``/``xref``/``startxref``/``%%EOF``. Name tokens are normalised for
   ``#xx`` hexadecimal escapes first (ISO 32000-1 s7.3.5: ``/J#61vaScript`` *is* ``/JavaScript``), and any
   keyword that only appears escaped is reported as ``name-obfuscation`` - legitimate producers never need to
   escape those letters, so the escape exists only to evade naive scanners.
2. **Bounded object walk** with pypdf: visits at most :data:`~paycheck.document.limits.TRIAGE_MAX_OBJECTS`
   indirect objects (including those inside object streams, which a raw scan cannot see because they are
   Flate-compressed - ISO 32000-1 s7.5.7), iteratively (no recursion) with depth/node budgets, and measures
   every FlateDecode stream's decompressed size with an incremental decompressor capped per stream and in total.
   A stream that exceeds the cap is a decompression bomb (CWE-409): triage raises :class:`DecompressionBomb` and
   the worker refuses the document *before* pdfminer or PDFium (which inflate streams fully) ever touch it.

Revision counting (``incremental_updates``): each revision of a PDF ends with ``startxref <offset> %%EOF``
(ISO 32000-1 s7.5.5, s7.5.6). The number of revisions after the first is ``revisions - 1``; a linearized file
(Annex F) legitimately carries one extra ``%%EOF`` for its first-page section, which is discounted.

What triage does **not** do: execute or emulate JavaScript, decode images, or prove a PDF benign. Its
output is evidence for the risk engine (``PDF_ACTIVE_CONTENT``, ``PDF_INCREMENTAL_UPDATE``,
``PDF_PRODUCER_CHANGED``, ``PDF_METADATA_ANOMALY``), not a verdict.
"""

from __future__ import annotations

import io
import re
import time
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Final

from paycheck.document.limits import (
    MAX_KEYWORD_COUNTS,
    TRIAGE_MAX_DEPTH,
    TRIAGE_MAX_INFO_CHARS,
    TRIAGE_MAX_NODES,
    TRIAGE_MAX_OBJECTS,
    TRIAGE_MAX_STREAM_DECOMPRESSED,
    TRIAGE_MAX_TOTAL_DECOMPRESSED,
)

KEYWORDS: Final[tuple[str, ...]] = (
    "/JS", "/JavaScript", "/AA", "/OpenAction", "/AcroForm", "/XFA", "/JBIG2Decode", "/RichMedia", "/Launch",
    "/EmbeddedFile", "/EmbeddedFiles", "/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ImportData", "/Encrypt",
    "/ObjStm", "/XRef", "/Page", "/Annot", "/Annots", "/FreeText", "/Stamp", "/Movie", "/Sound", "/Rendition",
    "/Linearized", "/Metadata", "/Names",
)
_KEYWORD_BYTES: Final = frozenset(k[1:].encode("ascii") for k in KEYWORDS)
_NAME: Final = re.compile(rb"/([^\x00\t\n\x0c\r ()<>\[\]{}/%]{1,127})")
_HEX_ESCAPE: Final = re.compile(rb"#([0-9A-Fa-f]{2})")
_STRUCTURE: Final[dict[str, re.Pattern[bytes]]] = {
    "obj": re.compile(rb"(?<![A-Za-z])obj(?![A-Za-z])"),
    "endobj": re.compile(rb"endobj(?![A-Za-z])"),
    "stream": re.compile(rb"(?<![A-Za-z])stream(?![A-Za-z])"),
    "endstream": re.compile(rb"endstream(?![A-Za-z])"),
    "xref": re.compile(rb"(?<![A-Za-z])xref(?![A-Za-z])"),
    "trailer": re.compile(rb"(?<![A-Za-z])trailer(?![A-Za-z])"),
    "startxref": re.compile(rb"startxref(?![A-Za-z])"),
    "%%EOF": re.compile(rb"%%EOF"),
}
_REVISION_END: Final = re.compile(rb"startxref\s+\d{1,12}\s*%%EOF")
_HEADER: Final = re.compile(rb"%PDF-([12]\.[0-9])")
_HTML: Final = re.compile(rb"<(?:!doctype|html|head|body|script|iframe|svg)\b", re.IGNORECASE)
_ZIP_EOCD: Final = b"PK\x05\x06"
_ACTIVE_FLAGS: Final[dict[str, tuple[str, ...]]] = {
    "javascript": ("/JS", "/JavaScript"),
    "open-action": ("/OpenAction",),
    "additional-actions": ("/AA",),
    "launch-action": ("/Launch",),
    "embedded-file": ("/EmbeddedFile", "/EmbeddedFiles"),
    "xfa-form": ("/XFA",),
    "acroform": ("/AcroForm",),
    "rich-media": ("/RichMedia", "/Movie", "/Sound", "/Rendition"),
    "submit-form": ("/SubmitForm",),
    "remote-goto": ("/GoToR", "/GoToE"),
    "import-data": ("/ImportData",),
    "jbig2": ("/JBIG2Decode",),
}


class DecompressionBomb(Exception):
    """A FlateDecode stream (or all of them together) inflates beyond the triage caps."""


# ---------------------------------------------------------------------------------------------------------------
# PDF date strings (ISO 32000-1 s7.9.4)
# ---------------------------------------------------------------------------------------------------------------

_PDF_DATE: Final = re.compile(
    r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
    r"(?:(Z)(?:00'?(?:00'?)?)?|([+\-])(\d{2})(?:'?(\d{2})'?)?)?\s*$"
)


def parse_pdf_date(raw: str | None) -> datetime | None:
    """Parse ``D:YYYYMMDDHHmmSSOHH'mm'`` (all fields after the year optional) into an aware datetime.

    The offset ``O`` is ``+``, ``-`` or ``Z``; the apostrophes are optional (PDF 2.0 dropped the trailing one).
    When no offset is present ISO 32000-1 says the relationship to UT is unknown; this parser then assumes UTC
    so that downstream comparisons never mix naive and aware datetimes. Returns ``None`` for malformed or
    out-of-range values (month 13, hour 24, offset > 14 h, ...).
    """
    if raw is None:
        return None
    text = raw.strip()[:40]
    match = _PDF_DATE.match(text)
    if match is None:
        return None
    defaults = (0, 1, 1, 0, 0, 0)
    year, month, day, hour, minute, second = (int(g) if g else d for g, d in zip(match.groups()[:6], defaults, strict=True))
    tz: timezone = UTC
    if match.group(8):
        hours = int(match.group(9))
        minutes = int(match.group(10) or 0)
        if hours > 14 or minutes > 59:
            return None
        offset = timedelta(hours=hours, minutes=minutes)
        tz = timezone(-offset if match.group(8) == "-" else offset)
    try:
        return datetime(year, month, day, hour, minute, min(second, 59), tzinfo=tz)
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------------------------
# Raw scan
# ---------------------------------------------------------------------------------------------------------------


@dataclass(slots=True)
class RawScan:
    names: Counter[str] = field(default_factory=Counter)
    obfuscated: Counter[str] = field(default_factory=Counter)
    structure: Counter[str] = field(default_factory=Counter)
    revisions: int = 0
    linearized: bool = False
    header_version: str | None = None
    trailing_data: bool = False
    zip_signature: bool = False
    html_markup: bool = False


def raw_scan(data: bytes) -> RawScan:
    scan = RawScan()
    for match in _NAME.finditer(data):
        token = match.group(1)
        if b"#" in token:
            decoded = _HEX_ESCAPE.sub(lambda m: bytes((int(m.group(1), 16),)), token)
            if decoded in _KEYWORD_BYTES:
                name = "/" + decoded.decode("latin-1")
                scan.names[name] += 1
                scan.obfuscated[name] += 1
        elif token in _KEYWORD_BYTES:
            scan.names["/" + token.decode("latin-1")] += 1
    for key, pattern in _STRUCTURE.items():
        scan.structure[key] = sum(1 for _ in pattern.finditer(data))
    scan.revisions = sum(1 for _ in _REVISION_END.finditer(data))
    header = _HEADER.match(data)
    scan.header_version = header.group(1).decode("ascii") if header else None
    scan.linearized = b"/Linearized" in data[:1024]
    last_eof = data.rfind(b"%%EOF")
    if last_eof >= 0:
        scan.trailing_data = bool(data[last_eof + 5 :].strip(b"\r\n\t \x00\x0c"))
    scan.zip_signature = _ZIP_EOCD in data[-(65535 + 22) :]
    scan.html_markup = _HTML.search(data[:1024]) is not None
    return scan


# ---------------------------------------------------------------------------------------------------------------
# Bounded object walk
# ---------------------------------------------------------------------------------------------------------------


@dataclass(slots=True)
class WalkStats:
    names: Counter[str] = field(default_factory=Counter)
    actions: Counter[str] = field(default_factory=Counter)  # values of /S in action dictionaries
    annotation_subtypes: Counter[str] = field(default_factory=Counter)
    objects_visited: int = 0
    nodes: int = 0
    errors: int = 0
    incomplete: bool = False
    too_deep: bool = False
    object_limit: bool = False
    decompressed_total: int = 0
    encrypted: bool = False
    password_required: bool = False
    catalog_version: str | None = None
    info: dict[str, str] = field(default_factory=dict)
    xmp_producer: str | None = None
    recovered_xref: bool = False


_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean_text(value: object) -> str | None:
    text = _CONTROL.sub(" ", str(value))[:TRIAGE_MAX_INFO_CHARS].strip()
    return text or None


def _measure_flate(raw: bytes, stats: WalkStats) -> None:
    decompressor = zlib.decompressobj()
    produced = 0
    buf = raw
    try:
        while buf:
            out = decompressor.decompress(buf, 1 << 20)
            produced += len(out)
            stats.decompressed_total += len(out)
            if produced > TRIAGE_MAX_STREAM_DECOMPRESSED or stats.decompressed_total > TRIAGE_MAX_TOTAL_DECOMPRESSED:
                raise DecompressionBomb(f"stream inflates beyond {TRIAGE_MAX_STREAM_DECOMPRESSED} bytes")
            if decompressor.eof:
                break
            next_buf = decompressor.unconsumed_tail
            if not out and next_buf == buf:
                break  # no progress: truncated/corrupt stream
            buf = next_buf
    except zlib.error:
        stats.errors += 1


def _is_flate(filters: Any) -> bool:
    from pypdf.generic import ArrayObject, NameObject

    if isinstance(filters, NameObject):
        return str(filters) in ("/FlateDecode", "/Fl")
    if isinstance(filters, ArrayObject) and len(filters) >= 1:
        first = filters[0]
        return isinstance(first, NameObject) and str(first) in ("/FlateDecode", "/Fl")
    return False


def _visit(root: Any, stats: WalkStats, deadline: float) -> None:
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, StreamObject

    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        stats.nodes += 1
        if stats.nodes > TRIAGE_MAX_NODES or time.monotonic() > deadline:
            stats.incomplete = True
            return
        if depth > TRIAGE_MAX_DEPTH:
            stats.too_deep = True
            continue
        if isinstance(node, DictionaryObject):
            subtype = None
            for key, value in dict.items(node):
                k = str(key)
                stats.names[k] += 1
                if isinstance(value, NameObject):
                    v = str(value)
                    stats.names[v] += 1
                    if k == "/S":
                        stats.actions[v] += 1
                    elif k == "/Subtype":
                        subtype = v
                elif isinstance(value, (DictionaryObject, ArrayObject)):
                    stack.append((value, depth + 1))
            if subtype is not None and dict.get(node, "/Rect") is not None:
                stats.annotation_subtypes[subtype] += 1
            if isinstance(node, StreamObject):
                filters = dict.get(node, "/Filter")
                if isinstance(filters, IndirectObject):
                    try:
                        filters = filters.get_object()
                    except Exception:  # hostile input: any parser error is just "unknown"
                        filters = None
                raw = getattr(node, "_data", b"")
                if _is_flate(filters) and isinstance(raw, bytes | bytearray):
                    _measure_flate(bytes(raw), stats)
        elif isinstance(node, ArrayObject):
            for item in list.__iter__(node):
                if isinstance(item, NameObject):
                    stats.names[str(item)] += 1
                elif isinstance(item, (DictionaryObject, ArrayObject)):
                    stack.append((item, depth + 1))


def object_walk(data: bytes, *, deadline: float) -> WalkStats:
    """Visit up to TRIAGE_MAX_OBJECTS objects; never raises except :class:`DecompressionBomb`."""
    stats = WalkStats()
    try:
        from pypdf import PdfReader
        from pypdf.generic import IndirectObject

        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            stats.encrypted = True
            try:
                if not reader.decrypt(""):
                    stats.password_required = True
            except Exception:
                stats.password_required = True
        ids: set[tuple[int, int]] = set()
        for generation, table in reader.xref.items():
            for number in table:
                ids.add((int(number), int(generation)))
        for number in reader.xref_objStm:
            ids.add((int(number), 0))
        ordered = sorted(ids)
        if len(ordered) > TRIAGE_MAX_OBJECTS:
            stats.object_limit = True
            ordered = ordered[:TRIAGE_MAX_OBJECTS]
        _visit(reader.trailer, stats, deadline)
        for number, generation in ordered:
            if time.monotonic() > deadline:
                stats.incomplete = True
                break
            if number == 0:
                continue
            try:
                obj = reader.get_object(IndirectObject(number, generation, reader))
            except DecompressionBomb:
                raise
            except RecursionError:
                stats.too_deep = True
                stats.errors += 1
                continue
            except Exception:  # hostile input: count and continue
                stats.errors += 1
                continue
            stats.objects_visited += 1
            if obj is not None:
                _visit(obj, stats, deadline)
            if stats.incomplete:
                break
        if not stats.password_required:
            _read_metadata(reader, stats)
    except DecompressionBomb:
        raise
    except RecursionError:
        stats.too_deep = True
        stats.incomplete = True
    except Exception:  # pypdf can raise anything on hostile input; the walk is best effort
        stats.incomplete = True
    return stats


def _read_metadata(reader: Any, stats: WalkStats) -> None:
    try:
        info = reader.trailer.get("/Info")
        info = info.get_object() if info is not None else None
        if info is not None and hasattr(info, "items"):
            for key in ("/Producer", "/Creator", "/CreationDate", "/ModDate"):
                value = dict.get(info, key)
                if value is not None:
                    value = value.get_object()
                    text = _clean_text(value)
                    if text:
                        stats.info[key] = text
    except Exception:
        stats.errors += 1
    try:
        root = reader.trailer.get("/Root")
        root = root.get_object() if root is not None else None
        if root is not None:
            version = dict.get(root, "/Version")
            if version is not None and re.fullmatch(r"/?[12]\.[0-9]", str(version)):
                stats.catalog_version = str(version).lstrip("/")
            metadata = dict.get(root, "/Metadata")
            if metadata is not None:
                stream = metadata.get_object()
                blob = stream.get_data()[: 1 << 20]
                match = re.search(rb"<pdf:Producer>([^<]{1,256})</pdf:Producer>|pdf:Producer=\"([^\"]{1,256})\"", blob)
                if match:
                    stats.xmp_producer = _clean_text((match.group(1) or match.group(2)).decode("utf-8", "replace"))
    except Exception:
        stats.errors += 1


# ---------------------------------------------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TriageReport:
    """Everything :class:`~paycheck.contracts.PdfTriage` needs, plus worker-internal facts."""

    fields: dict[str, Any]
    password_required: bool


def triage(data: bytes, *, deadline: float) -> TriageReport:
    """Raw scan + bounded walk -> keyword arguments for :class:`PdfTriage` (page_count added by the caller)."""
    scan = raw_scan(data)
    walk = object_walk(data, deadline=deadline)
    names: Counter[str] = Counter()
    for key in KEYWORDS:
        names[key] = max(scan.names.get(key, 0), walk.names.get(key, 0))

    def present(*keys: str) -> bool:
        return any(names[k] > 0 for k in keys)

    flags: list[str] = [flag for flag, keys in _ACTIVE_FLAGS.items() if present(*keys)]
    uri_actions = max(walk.actions.get("/URI", 0), scan.names.get("/URI", 0) // 2)
    if uri_actions:
        flags.append("uri-actions")
    if walk.actions.get("/JavaScript") and "javascript" not in flags:
        flags.append("javascript")
    revisions = scan.revisions or scan.structure.get("%%EOF", 0)
    incremental = max(0, revisions - 1 - (1 if scan.linearized and revisions >= 2 else 0))
    if incremental:
        flags.append("incremental-update")
    encrypted = walk.encrypted or scan.names.get("/Encrypt", 0) > 0
    if encrypted:
        flags.append("encrypted")
    if scan.obfuscated:
        flags.append("name-obfuscation")
    if scan.trailing_data:
        flags.append("trailing-data-after-eof")
    if scan.zip_signature:
        flags.append("zip-signature")
    if scan.html_markup:
        flags.append("html-markup")
    markup = {s: n for s, n in walk.annotation_subtypes.items() if s in ("/FreeText", "/Stamp", "/Square", "/Ink", "/Redact")}
    if markup or present("/FreeText", "/Stamp"):
        flags.append("markup-annotations")
    if walk.incomplete or walk.errors:
        flags.append("object-walk-incomplete")
    if walk.too_deep:
        flags.append("deep-nesting")
    if walk.object_limit:
        flags.append("object-limit-reached")

    producer = walk.info.get("/Producer")
    creation = parse_pdf_date(walk.info.get("/CreationDate"))
    modified = parse_pdf_date(walk.info.get("/ModDate"))
    if ("/CreationDate" in walk.info and creation is None) or ("/ModDate" in walk.info and modified is None):
        flags.append("unparseable-date")
    if creation and modified and modified < creation:
        flags.append("moddate-before-creationdate")
    if walk.xmp_producer and producer and walk.xmp_producer.strip() != producer.strip():
        flags.append("xmp-producer-mismatch")

    keyword_counts = {k: v for k, v in names.items() if v > 0}
    for key in ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref", "%%EOF"):
        keyword_counts[key] = scan.structure.get(key, 0)
    for key, value in scan.obfuscated.items():
        keyword_counts[f"{key}#obfuscated"] = value
    keyword_counts = dict(sorted(keyword_counts.items())[:MAX_KEYWORD_COUNTS])

    # A catalog /Version (ISO 32000-1 s7.7.2) overrides the header when it is later.
    version = scan.header_version
    if walk.catalog_version and (version or "") < walk.catalog_version:
        version = walk.catalog_version
    fields: dict[str, Any] = {
        "pdf_version": version,
        "encrypted": encrypted,
        "has_javascript": present("/JS", "/JavaScript") or bool(walk.actions.get("/JavaScript")),
        "has_open_action": present("/OpenAction"),
        "has_additional_actions": present("/AA"),
        "has_launch": present("/Launch") or bool(walk.actions.get("/Launch")),
        "has_embedded_files": present("/EmbeddedFile", "/EmbeddedFiles"),
        "has_xfa": present("/XFA"),
        "has_acroform": present("/AcroForm"),
        "has_rich_media": present("/RichMedia"),
        "uri_action_count": uri_actions,
        "incremental_updates": incremental,
        "xref_sections": scan.structure.get("xref", 0) + names["/XRef"],
        "object_streams": names["/ObjStm"],
        "uses_jbig2": present("/JBIG2Decode"),
        "producer": producer,
        "creator": walk.info.get("/Creator"),
        "creation_date": creation,
        "mod_date": modified,
        "keyword_counts": keyword_counts,
        "risk_flags": tuple(dict.fromkeys(flags)),
    }
    return TriageReport(fields=fields, password_required=walk.password_required)
