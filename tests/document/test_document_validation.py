"""Parent-side validation of worker output: a compromised worker must not get anything past the parent."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import zlib
from typing import Any

import pytest
from PIL import Image

from paycheck.contracts import ExtractedField, ExtractionResult, FieldName, MediaType, PdfTriage
from paycheck.document.limits import MAX_WORKER_OUTPUT_BYTES, PREVIEW_MAX_DIMENSION
from paycheck.document.protocol import PARSER_VERSION, DocumentSandboxFailure, FailureReason
from paycheck.document.validate import check_png, validate_worker_output
from paycheck.errors import SandboxFailure

pytestmark = pytest.mark.security

DOCUMENT = b"%PDF-1.7 the bytes the parent actually sent"
SHA = hashlib.sha256(DOCUMENT).hexdigest()


def _png(width: int = 40, height: int = 56) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (width, height), "white").save(out, format="PNG")
    return out.getvalue()


def _output(**extraction_overrides: Any) -> dict[str, Any]:
    field = ExtractedField(name=FieldName.SORT_CODE, value="601613", raw="60-16-13", confidence=0.97, source="text-layer",
                           validation="valid", validation_detail="format; visual-verified", page=0, bbox=(0.1, 0.5, 0.3, 0.52))
    iban = ExtractedField(name=FieldName.IBAN, value="GB29NWBK60161331926819", raw="GB29 NWBK 6016 1331 9268 19",
                          confidence=1.0, source="text-layer", validation="valid", validation_detail="mod97", page=0)
    result = ExtractionResult(
        file_sha256=SHA, media_type=MediaType.PDF, size_bytes=len(DOCUMENT), page_count=1,
        triage=PdfTriage(pdf_version="1.7", page_count=1, keyword_counts={"/Page": 1, "%%EOF": 1}, risk_flags=()),
        fields={FieldName.SORT_CODE: field, FieldName.IBAN: iban}, phone_numbers=("+441632960123",),
        text_chars=1200, parser_version=PARSER_VERSION, warnings=("deskewed",),
    )
    data = {"protocol": 1, "extraction": result.model_dump(mode="json"), "page_images": [base64.b64encode(_png()).decode()]}
    data["extraction"].update(extraction_overrides)
    return data


def _validate(obj: dict[str, Any] | bytes, **kwargs: Any):
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    params = {"expected_sha256": SHA, "media_type": MediaType.PDF, "size_bytes": len(DOCUMENT), "max_pages": 20}
    params.update(kwargs)
    return validate_worker_output(raw, **params)


def _reason(obj: dict[str, Any] | bytes, **kwargs: Any) -> FailureReason:
    with pytest.raises(DocumentSandboxFailure) as info:
        _validate(obj, **kwargs)
    assert isinstance(info.value, SandboxFailure)
    assert info.value.public_message  # fixed text chosen by the parent
    assert "<" not in info.value.public_message
    return info.value.reason


def test_valid_output_is_accepted() -> None:
    analysis = _validate(_output())
    assert analysis.extraction.fields[FieldName.SORT_CODE].value == "601613"
    assert analysis.page_images[0].startswith(b"\x89PNG")


def test_schema_violation() -> None:
    bad = _output()
    bad["extraction"]["fields"]["sort_code"]["confidence"] = 1.5
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


@pytest.mark.parametrize("where", ["top", "extraction", "field", "triage"])
def test_extra_keys_are_rejected(where: str) -> None:
    bad = _output()
    target = {"top": bad, "extraction": bad["extraction"], "field": bad["extraction"]["fields"]["sort_code"],
              "triage": bad["extraction"]["triage"]}[where]
    target["callback_number"] = "+447700900000"  # e.g. a smuggled "verified" phone number
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


def test_lax_coercion_is_not_allowed() -> None:
    bad = _output()
    bad["extraction"]["size_bytes"] = str(len(DOCUMENT))  # strict mode: "123" is not an int
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


def test_wrong_sha256_is_rejected() -> None:
    assert _reason(_output(file_sha256=hashlib.sha256(b"another document").hexdigest())) is FailureReason.HASH_MISMATCH


def test_media_type_and_size_must_match_the_parent() -> None:
    assert _reason(_output(size_bytes=len(DOCUMENT) + 1)) is FailureReason.SCHEMA_VIOLATION
    assert _reason(_output(media_type="image/png", triage=None)) is FailureReason.SCHEMA_VIOLATION


def test_oversize_output_is_rejected_before_parsing() -> None:
    assert _reason(b"{" + b" " * MAX_WORKER_OUTPUT_BYTES + b"}") is FailureReason.OUTPUT_TOO_LARGE


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b'{"protocol": 1, "protocol": 1}',  # duplicate keys: parsers disagree on which one wins
        json.dumps({"a": float("nan")}).encode(),  # NaN is not JSON
        "{\"x\": \"\u00e9\"}".encode(),  # non-ASCII output (the worker always emits ASCII)
        b"[" * 100_000 + b"]" * 100_000,  # recursion bomb
    ],
)
def test_malformed_json(raw: bytes) -> None:
    assert _reason(raw) is FailureReason.INVALID_JSON


def test_duplicate_keys_nested() -> None:
    raw = json.dumps(_output()).encode().replace(b'"protocol": 1', b'"protocol": 1, "protocol": 1', 1)
    assert _reason(raw) is FailureReason.INVALID_JSON


def test_page_count_bound() -> None:
    assert _reason(_output(), max_pages=0) is FailureReason.TOO_MANY_PAGES


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("sort_code", {"value": "60-16-13"}),  # not canonical
        ("sort_code", {"name": "iban"}),  # key/name disagreement
        ("sort_code", {"page": 3}),  # page beyond page_count
        ("sort_code", {"bbox": [0.5, 0.5, 0.2, 0.6]}),  # x1 < x0
        ("sort_code", {"bbox": [0.0, 0.0, 1.5, 1.0]}),  # outside the unit square
        ("sort_code", {"raw": "60-16-13\u202e"}),  # bidi override smuggled into raw text
        ("sort_code", {"validation_detail": "<img src=x onerror=alert(1)>"}),
        ("iban", {"value": "GB28NWBK60161331926819"}),  # claims "valid" but fails MOD 97-10
    ],
)
def test_semantic_checks(field: str, change: dict[str, Any]) -> None:
    bad = _output()
    bad["extraction"]["fields"][field].update(change)
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


def test_vocabulary_lists_are_checked() -> None:
    assert _reason(_output(warnings=["<script>"])) is FailureReason.SCHEMA_VIOLATION
    assert _reason(_output(phone_numbers=["01632 960123"])) is FailureReason.SCHEMA_VIOLATION
    assert _reason(_output(phone_numbers=["+441632960123", "+441632960123"])) is FailureReason.SCHEMA_VIOLATION
    bad = _output()
    bad["extraction"]["triage"]["keyword_counts"] = {"<b>": 1}
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION
    bad = _output()
    bad["extraction"]["triage"]["producer"] = "Evil\x00Producer"
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


# ---------------------------------------------------------------------------------------------------------------
# Previews
# ---------------------------------------------------------------------------------------------------------------


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def _with_preview(blob: bytes | str) -> dict[str, Any]:
    out = _output()
    out["page_images"] = [blob if isinstance(blob, str) else base64.b64encode(blob).decode()]
    return out


def test_bad_png_variants_are_rejected() -> None:
    good = _png()
    ihdr_end = 8 + 25
    cases = {
        "not a png": b"GIF89a" + good[6:],
        "bad crc": good[:29] + bytes([good[29] ^ 0xFF]) + good[30:],
        "text chunk": good[:ihdr_end] + _chunk(b"tEXt", b"Comment\x00<script>") + good[ihdr_end:],
        "trailing data": good + b"PK\x05\x06" + b"\0" * 18,
        "huge dimensions": good[:16] + struct.pack(">II", 60000, 60000) + good[24:],
        "truncated": good[:-6],
    }
    for name, blob in cases.items():
        assert _reason(_with_preview(blob)) is FailureReason.BAD_PREVIEW, name
    assert _reason(_with_preview("not base64!!")) in (FailureReason.BAD_PREVIEW, FailureReason.SCHEMA_VIOLATION)


def test_preview_count_must_match_pages() -> None:
    out = _output()
    out["page_images"] = []
    assert _reason(out) is FailureReason.BAD_PREVIEW


def test_check_png_bounds() -> None:
    assert check_png(_png(PREVIEW_MAX_DIMENSION, 10)) == (PREVIEW_MAX_DIMENSION, 10)
    with pytest.raises(ValueError):
        check_png(_png(PREVIEW_MAX_DIMENSION + 1, 10))


# ---------------------------------------------------------------------------------------------------------------
# Shared vocabularies and visual-check consistency
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("warning", ["made-up-warning", "multiple-values:bogus_field", "multiple-values:", "deskewed:iban"])
def test_unknown_warnings_are_rejected(warning: str) -> None:
    assert _reason(_output(warnings=[warning])) is FailureReason.SCHEMA_VIOLATION


def test_known_warnings_pass() -> None:
    assert _validate(_output(warnings=["deskewed", "multiple-values:iban", "text-layer-not-visible:sort_code"]))


def test_unknown_risk_flag_is_rejected() -> None:
    bad = _output()
    bad["extraction"]["triage"]["risk_flags"] = ["javascript", "totally-benign"]
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


@pytest.mark.parametrize(
    ("field", "change", "flags"),
    [
        ("sort_code", {"visual_check": "override"}, ["text-layer-visual-mismatch"]),  # override needs an OCR source
        ("sort_code", {"visual_check": "override", "source": "ocr"}, []),  # override without its risk flag
        ("sort_code", {"visual_check": "hidden-candidate"}, []),  # hidden candidate without "hidden-text"
        ("sort_code", {"visual_check": "verified", "source": "ocr"}, []),  # verified means the text layer was confirmed
    ],
)
def test_visual_check_must_be_consistent(field: str, change: dict[str, Any], flags: list[str]) -> None:
    bad = _output()
    bad["extraction"]["fields"][field].update(change)
    bad["extraction"]["triage"]["risk_flags"] = flags
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION


def test_visual_check_only_on_money_fields() -> None:
    bad = _output()
    bad["extraction"]["fields"]["iban"]["visual_check"] = "verified"
    assert _validate(bad)  # IBAN is a checked field
    extra = ExtractedField(name=FieldName.INVOICE_NUMBER, value="ACM-1", raw="ACM-1", confidence=0.9, source="text-layer",
                           visual_check="verified").model_dump(mode="json")
    bad["extraction"]["fields"]["invoice_number"] = extra
    assert _reason(bad) is FailureReason.SCHEMA_VIOLATION
