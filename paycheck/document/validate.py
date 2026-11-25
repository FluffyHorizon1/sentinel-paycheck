"""Parent-side validation of sandbox output: the worker is treated as compromised until proven otherwise.

A worker that parsed a hostile document may be under attacker control, so its stdout is just more untrusted
input (CWE-20 improper input validation; CWE-502-style trust in serialised data is avoided by never using a
format that can carry code). Validation is layered and fails closed - any violation raises
:class:`~paycheck.document.protocol.DocumentSandboxFailure` without echoing a byte of worker output:

1. **Size and encoding** - at most :data:`~paycheck.document.limits.MAX_WORKER_OUTPUT_BYTES`, pure ASCII (the
   worker emits ``ensure_ascii`` JSON; anything else is a protocol violation, which rules out BOM/UTF-16 tricks).
2. **Syntax** - ``json.loads`` with duplicate keys rejected (RFC 8259 s4 leaves duplicates undefined; parsers
   disagree on which wins - a classic interpretation-conflict vector, CWE-436) and ``NaN``/``Infinity`` rejected.
3. **Schema** - pydantic **strict** JSON validation against the shared contracts, all ``extra="forbid"``.
4. **Identity** - the SHA-256 the worker reports must equal the parent's own hash of the bytes it sent (so a
   result cannot be replayed onto another document), and media type, size, parser version and page count
   (<= ``Settings.max_pages``) must match what the parent knows.
5. **Semantics** - every normalised value must be in canonical form for its field and, when marked ``valid``,
   must re-validate with the shared validators (``paycheck.banking``, ``paycheck.phone``); free text may not
   contain control characters; boxes lie in 0..1; warnings and risk flags must belong to the shared vocabularies
   (``paycheck.contracts.DOCUMENT_WARNINGS`` / ``DOCUMENT_RISK_FLAGS``); ``visual_check`` must be consistent with
   the field (money fields only; ``override`` implies an OCR source and the ``text-layer-visual-mismatch`` flag).
   Sensitive regions (redaction, control C32): at most ``MAX_SENSITIVE_REGIONS``, each on a page of the document
   with a finite, non-empty box inside the unit square, and every located confidential field (``ENCRYPTED_FIELDS``)
   inside some region on its page - downstream redaction may rely on the regions alone. (A compromised worker can
   still *omit* a region; validation bounds the damage to what it could do anyway: misreport the document.)
6. **Previews** - each PNG is structurally walked without decompressing pixels (signature, chunk lengths and
   CRC-32s, IHDR first with sane dimensions, an allow-list of chunk types - no text chunks, no trailing bytes
   after IEND). Pixel decoding is left to the browser's sandboxed image decoder: the parent never decodes an
   image (control C44). The **redacted previews** (painted inside the sandbox, :mod:`paycheck.document.redact`) get
   the same walk, one per page, with exactly the IHDR width and height of the page's preview; each set and both
   together are bounded. That the boxes really are black cannot be checked without decoding - a compromised worker
   could emit an unredacted image here as it could misreport any value, which the isolation layers contain.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import math
import re
import struct
import zlib
from datetime import date
from typing import Annotated, Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from paycheck.banking import gb_vat_checksum_valid, normalise_iban
from paycheck.contracts import (
    DOCUMENT_RISK_FLAGS,
    DOCUMENT_WARNINGS,
    ENCRYPTED_FIELDS,
    ExtractionResult,
    FieldName,
    MediaType,
)
from paycheck.document.limits import (
    HARD_MAX_PAGES,
    IMAGES_TOTAL_MAX_BYTES,
    MAX_CHARS_PER_PAGE,
    MAX_KEYWORD_COUNTS,
    MAX_PHONE_NUMBERS,
    MAX_RISK_FLAGS,
    MAX_SENSITIVE_REGIONS,
    MAX_WARNINGS,
    MAX_WORKER_OUTPUT_BYTES,
    PREVIEW_MAX_BYTES,
    PREVIEW_MAX_DIMENSION,
    PREVIEW_TOTAL_MAX_BYTES,
)
from paycheck.document.protocol import OUTPUT_PROTOCOL, PARSER_VERSION, DocumentSandboxFailure, FailureReason
from paycheck.interfaces import DocumentAnalysis
from paycheck.phone import normalise_phone

F = FieldName
_B64_MAX: Final = (PREVIEW_MAX_BYTES + 2) // 3 * 4
_PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
_PNG_ALLOWED: Final = frozenset({b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs", b"IDAT", b"IEND"})
_PNG_DEPTHS: Final[dict[int, frozenset[int]]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
_CHUNK: Final = struct.Struct(">I4s")

_CANONICAL: Final[dict[FieldName, re.Pattern[str]]] = {
    F.SORT_CODE: re.compile(r"\d{6}"),
    F.ACCOUNT_NUMBER: re.compile(r"\d{8}"),
    F.IBAN: re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}"),
    F.VAT_NUMBER: re.compile(r"GB(?:\d{9}|GD\d{3}|HA\d{3})"),
    F.INVOICE_DATE: re.compile(r"\d{4}-\d{2}-\d{2}"),
    F.DUE_DATE: re.compile(r"\d{4}-\d{2}-\d{2}"),
    F.TOTAL_AMOUNT: re.compile(r"[0-9]{1,15}"),
    F.CURRENCY: re.compile(r"[A-Z]{3}"),
    F.PHONE: re.compile(r"\+[1-9]\d{6,14}"),
    F.EMAIL: re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[a-z0-9\-.]{1,253}"),
    F.COMPANY_NUMBER: re.compile(r"[A-Z]{2}\d{6}|\d{8}"),
    F.INVOICE_NUMBER: re.compile(r"[A-Za-z0-9][A-Za-z0-9\-/_.]{0,39}"),
    F.ACCOUNT_NAME: re.compile(r"[A-Za-z0-9 &'.,\-()/+]{2,140}"),
    F.SUPPLIER_NAME: re.compile(r"[A-Za-z0-9 &'.,\-()/+]{2,140}"),
}
_WARNING_PREFIXES: Final = tuple(w for w in DOCUMENT_WARNINGS if w.endswith(":"))
_FIELD_VALUES: Final = frozenset(f.value for f in FieldName)
_VISUAL_FIELDS: Final = frozenset({F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT})


def known_warning(token: str) -> bool:
    if token in DOCUMENT_WARNINGS and not token.endswith(":"):
        return True
    return any(token.startswith(prefix) and token[len(prefix) :] in _FIELD_VALUES for prefix in _WARNING_PREFIXES)
_DETAIL: Final = re.compile(r"[a-z0-9 ;:\-_.]{1,200}")
_KEYWORD: Final = re.compile(r"/[A-Za-z0-9]{1,32}(?:#obfuscated)?|obj|endobj|stream|endstream|xref|trailer|startxref|%%EOF")
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

B64Image = Annotated[str, StringConstraints(min_length=8, max_length=_B64_MAX)]


class WorkerOutput(BaseModel):
    """The complete worker stdout document (contracts are nested, all ``extra="forbid"``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol: Literal[1]
    extraction: ExtractionResult
    page_images: tuple[B64Image, ...] = Field(max_length=HARD_MAX_PAGES)
    redacted_page_images: tuple[B64Image, ...] = Field(max_length=HARD_MAX_PAGES)  # required: no unredacted fallback


def _fail(reason: FailureReason, detail: str) -> DocumentSandboxFailure:
    return DocumentSandboxFailure(reason, detail=detail)


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey("duplicate key")
        out[key] = value
    return out


def _no_constants(token: str) -> Any:
    raise ValueError("non-finite number")


# ---------------------------------------------------------------------------------------------------------------
# PNG structure
# ---------------------------------------------------------------------------------------------------------------


def check_png(blob: bytes, *, max_dimension: int = PREVIEW_MAX_DIMENSION, max_bytes: int = PREVIEW_MAX_BYTES) -> tuple[int, int]:
    """Walk a PNG's chunk structure (ISO/IEC 15948) without inflating it; return ``(width, height)``."""
    if len(blob) > max_bytes or len(blob) < 8 + 25 + 12 or blob[:8] != _PNG_SIGNATURE:
        raise ValueError("not a bounded PNG")
    pos = 8
    width = height = 0
    seen_idat = False
    first = True
    while True:
        if pos + 12 > len(blob):
            raise ValueError("truncated chunk")
        length, ctype = _CHUNK.unpack_from(blob, pos)
        if length > 0x7FFFFFFF:
            raise ValueError("chunk length out of range")
        end = pos + 12 + length
        if end > len(blob):
            raise ValueError("chunk overruns file")
        body = blob[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack_from(">I", blob, pos + 8 + length)
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            raise ValueError("bad chunk CRC")
        if ctype not in _PNG_ALLOWED:
            raise ValueError("disallowed chunk type")
        if first:
            if ctype != b"IHDR" or length != 13:
                raise ValueError("IHDR must come first")
            width, height, depth, colour, compression, filtering, interlace = struct.unpack(">IIBBBBB", body)
            if not (1 <= width <= max_dimension and 1 <= height <= max_dimension):
                raise ValueError("image dimensions out of bounds")
            if depth not in _PNG_DEPTHS.get(colour, frozenset()) or compression or filtering or interlace not in (0, 1):
                raise ValueError("invalid IHDR")
            first = False
        elif ctype == b"IHDR":
            raise ValueError("repeated IHDR")
        if ctype == b"IDAT":
            seen_idat = True
        if ctype == b"IEND":
            if length or end != len(blob) or not seen_idat:
                raise ValueError("bad IEND / trailing data")
            return width, height
        pos = end


def _decode_preview(text: str, what: str = "preview") -> tuple[bytes, tuple[int, int]]:
    try:
        blob = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _fail(FailureReason.BAD_PREVIEW, f"{what} is not canonical base64") from exc
    try:
        size = check_png(blob)
    except ValueError as exc:
        raise _fail(FailureReason.BAD_PREVIEW, f"{what} rejected: {exc}") from exc
    return blob, size


def _decode_images(output: WorkerOutput, page_count: int) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
    """Both PNG sets, walked structurally; the redacted page must match its preview's IHDR size exactly."""
    if len(output.page_images) != page_count:
        raise _fail(FailureReason.BAD_PREVIEW, "one preview per page is required")
    if len(output.redacted_page_images) != page_count:
        raise _fail(FailureReason.BAD_PREVIEW, "one redacted preview per page is required")
    previews = [_decode_preview(text) for text in output.page_images]
    redacted = [_decode_preview(text, "redacted preview") for text in output.redacted_page_images]
    for (_, size), (_, redacted_size) in zip(previews, redacted, strict=True):
        if size != redacted_size:
            raise _fail(FailureReason.BAD_PREVIEW, "redacted preview dimensions differ from the preview")
    preview_bytes, redacted_bytes = sum(len(b) for b, _ in previews), sum(len(b) for b, _ in redacted)
    if preview_bytes > PREVIEW_TOTAL_MAX_BYTES or redacted_bytes > PREVIEW_TOTAL_MAX_BYTES:
        raise _fail(FailureReason.BAD_PREVIEW, "previews exceed the total bound")
    if preview_bytes + redacted_bytes > IMAGES_TOTAL_MAX_BYTES:
        raise _fail(FailureReason.BAD_PREVIEW, "previews and redacted previews exceed the joint bound")
    return tuple(b for b, _ in previews), tuple(b for b, _ in redacted)


# ---------------------------------------------------------------------------------------------------------------
# Semantic checks
# ---------------------------------------------------------------------------------------------------------------


def _check_text(value: str | None, what: str, max_len: int = 512) -> None:
    if value is not None and (len(value) > max_len or _CONTROL.search(value)):
        raise _fail(FailureReason.SCHEMA_VIOLATION, f"{what} contains control characters or is too long")


def _deep_valid(name: FieldName, value: str) -> bool:
    if name is F.IBAN:
        return normalise_iban(value) == value
    if name is F.VAT_NUMBER:
        return gb_vat_checksum_valid(value)
    if name in (F.INVOICE_DATE, F.DUE_DATE):
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return True
    if name is F.PHONE:
        return normalise_phone(value) == value
    if name is F.TOTAL_AMOUNT:
        return int(value) > 0
    return True


def _check_fields(extraction: ExtractionResult) -> None:
    for key, item in extraction.fields.items():
        if item.name is not key:
            raise _fail(FailureReason.SCHEMA_VIOLATION, "field key does not match field name")
        pattern = _CANONICAL.get(key)
        if pattern is None or not pattern.fullmatch(item.value):
            raise _fail(FailureReason.SCHEMA_VIOLATION, f"non-canonical value for {key.value}")
        if item.validation == "valid" and not _deep_valid(key, item.value):
            raise _fail(FailureReason.SCHEMA_VIOLATION, f"value for {key.value} does not re-validate")
        _check_text(item.raw, "raw")
        if item.validation_detail is not None and not _DETAIL.fullmatch(item.validation_detail):
            raise _fail(FailureReason.SCHEMA_VIOLATION, "validation detail outside vocabulary")
        if item.page is not None and item.page >= extraction.page_count:
            raise _fail(FailureReason.SCHEMA_VIOLATION, "field page out of range")
        if item.bbox is not None:
            x0, y0, x1, y1 = item.bbox
            if not (0.0 <= x0 <= x1 <= 1.0 and 0.0 <= y0 <= y1 <= 1.0):
                raise _fail(FailureReason.SCHEMA_VIOLATION, "bbox outside the unit square")
        _check_visual(extraction, key, item.visual_check, item.source)


def _check_visual(extraction: ExtractionResult, key: FieldName, outcome: str, source: str) -> None:
    if outcome == "not-applicable":
        return
    flags = extraction.triage.risk_flags if extraction.triage is not None else ()
    if key not in _VISUAL_FIELDS or extraction.triage is None:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "visual check reported for a field that is never checked")
    if (outcome == "override") != (source == "ocr"):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "visual override must be (only) an OCR-sourced value")
    if outcome == "override" and "text-layer-visual-mismatch" not in flags:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "visual override without its risk flag")
    if outcome == "hidden-candidate" and "hidden-text" not in flags:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "hidden candidate without its risk flag")


def _inside(inner: tuple[float, float, float, float], outer: tuple[float, float, float, float]) -> bool:
    eps = 1e-9
    return (outer[0] <= inner[0] + eps and outer[1] <= inner[1] + eps and inner[2] <= outer[2] + eps
            and inner[3] <= outer[3] + eps)


def _check_regions(extraction: ExtractionResult) -> None:
    regions = extraction.sensitive_regions
    if len(regions) > MAX_SENSITIVE_REGIONS:  # also the contract's max_length: checked here independently
        raise _fail(FailureReason.SCHEMA_VIOLATION, "too many sensitive regions")
    for region in regions:
        if not 0 <= region.page < extraction.page_count:
            raise _fail(FailureReason.SCHEMA_VIOLATION, "sensitive region page out of range")
        x0, y0, x1, y1 = region.bbox
        # strict JSON parsing admits 1e999 (inf) for floats: finiteness is checked explicitly
        if not all(math.isfinite(v) for v in region.bbox) or not (0.0 <= x0 < x1 <= 1.0 and 0.0 <= y0 < y1 <= 1.0):
            raise _fail(FailureReason.SCHEMA_VIOLATION, "sensitive region empty or outside the unit square")
    for key, item in extraction.fields.items():
        if key not in ENCRYPTED_FIELDS or item.page is None or item.bbox is None:
            continue
        if not any(region.page == item.page and _inside(item.bbox, region.bbox) for region in regions):
            raise _fail(FailureReason.SCHEMA_VIOLATION, f"located {key.value} outside every sensitive region")


def _check_lists(extraction: ExtractionResult) -> None:
    if len(extraction.phone_numbers) > MAX_PHONE_NUMBERS or len(set(extraction.phone_numbers)) != len(extraction.phone_numbers):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "phone list too long or repeated")
    for number in extraction.phone_numbers:
        if not _CANONICAL[F.PHONE].fullmatch(number) or normalise_phone(number) != number:
            raise _fail(FailureReason.SCHEMA_VIOLATION, "phone number not E.164")
    if len(extraction.warnings) > MAX_WARNINGS or not all(known_warning(w) for w in extraction.warnings):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "warnings outside vocabulary")
    if not 0 <= extraction.text_chars <= HARD_MAX_PAGES * MAX_CHARS_PER_PAGE:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "text_chars out of range")
    if extraction.ocr_mean_confidence is not None and not 0.0 <= extraction.ocr_mean_confidence <= 1.0:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "ocr confidence out of range")
    triage = extraction.triage
    if triage is None:
        return
    if len(triage.risk_flags) > MAX_RISK_FLAGS or not set(triage.risk_flags) <= DOCUMENT_RISK_FLAGS:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "risk flags outside vocabulary")
    if len(triage.keyword_counts) > MAX_KEYWORD_COUNTS:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "too many keyword counts")
    for key, count in triage.keyword_counts.items():
        if not _KEYWORD.fullmatch(key) or not 0 <= count <= 10_000_000:
            raise _fail(FailureReason.SCHEMA_VIOLATION, "keyword count outside vocabulary")
    for value, what in ((triage.producer, "producer"), (triage.creator, "creator"), (triage.pdf_version, "pdf_version")):
        _check_text(value, what, 256)
    if triage.pdf_version is not None and not re.fullmatch(r"[12]\.[0-9]", triage.pdf_version):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "pdf version malformed")
    counters = (triage.uri_action_count, triage.incremental_updates, triage.xref_sections, triage.object_streams)
    if any(not 0 <= c <= 10_000_000 for c in counters):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "triage counter out of range")
    if triage.page_count != extraction.page_count:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "triage page count disagrees")


# ---------------------------------------------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------------------------------------------


def validate_worker_output(
    raw: bytes, *, expected_sha256: str, media_type: MediaType, size_bytes: int, max_pages: int
) -> DocumentAnalysis:
    """Validate raw worker stdout; return the trusted :class:`~paycheck.interfaces.DocumentAnalysis`."""
    if len(raw) > MAX_WORKER_OUTPUT_BYTES:
        raise _fail(FailureReason.OUTPUT_TOO_LARGE, f"{len(raw)} bytes")
    if not raw or not raw.isascii():
        raise _fail(FailureReason.INVALID_JSON, "empty or non-ASCII output")
    try:
        json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, RecursionError) as exc:
        raise _fail(FailureReason.INVALID_JSON, type(exc).__name__) from exc
    try:
        output = WorkerOutput.model_validate_json(raw, strict=True)
    except ValidationError as exc:
        raise _fail(FailureReason.SCHEMA_VIOLATION, f"{exc.error_count()} schema errors") from exc
    extraction = output.extraction
    if output.protocol != OUTPUT_PROTOCOL or extraction.parser_version != PARSER_VERSION:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "protocol/parser version mismatch")
    if not hmac.compare_digest(extraction.file_sha256.encode("ascii"), expected_sha256.encode("ascii")):
        raise _fail(FailureReason.HASH_MISMATCH, "worker reported a different document hash")
    if extraction.media_type is not media_type or extraction.size_bytes != size_bytes:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "media type or size disagrees with the parent")
    if extraction.page_count > max_pages:
        raise _fail(FailureReason.TOO_MANY_PAGES, f"{extraction.page_count} > {max_pages}")
    if extraction.page_count < 1:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "no pages")
    if (extraction.triage is None) != (media_type is not MediaType.PDF):
        raise _fail(FailureReason.SCHEMA_VIOLATION, "triage presence disagrees with media type")
    if media_type is not MediaType.PDF and extraction.page_count != 1:
        raise _fail(FailureReason.SCHEMA_VIOLATION, "raster image with several pages")
    _check_fields(extraction)
    _check_lists(extraction)
    _check_regions(extraction)
    images, redacted = _decode_images(output, extraction.page_count)
    return DocumentAnalysis(extraction=extraction, page_images=images, redacted_page_images=redacted)
