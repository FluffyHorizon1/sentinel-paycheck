"""Glyph shapes against the text layer (review finding R3-2): a font whose glyphs show other characters than its
text layer reports. Ports of both reviewer variants, the non-embedded ToUnicode variant, the false-alarm cases
(honest embedded fonts, confusable typos), the vouching rules and every fail-closed path.

The lying fonts are reportlab's bundled Vera with a rewritten cmap (``factory.lying_font``, fontTools); each test first
checks with an independent reader (tesseract on the served PNG) that the page really shows the drawn digits.
"""

from __future__ import annotations

import time

import pytest

from paycheck.contracts import BANK_FIELDS, FieldName
from paycheck.document import analyse_document, glyphs, ocr
from paycheck.document.textlayer import _record_fonts, glyphs_vouched, read_text_layer

from .factory import (
    DIGIT_GLYPHS,
    embedded_invoice,
    font_invoice,
    lying_font,
    make_spec,
    ocr_text,
    redaction_problems,
    render_invoice,
    tounicode_lie_pdf,
)
from .test_document_unaccounted import in_process

pytest.importorskip("fontTools")
F = FieldName
pytestmark = [pytest.mark.security, pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")]
DRAWN = ("40-44-55", "11223344")


def letters_as_digits() -> str:
    return lying_font("LettersAsDigits", {chr(ord("A") + i): DIGIT_GLYPHS[i] for i in range(10)})  # A->0 ... J->9


def variant_a() -> bytes:
    """Text layer "EA-EE-FF   BBCCDDEE"; drawn "40-44-55   11223344"."""
    return font_invoice(letters_as_digits(), (("Payment details:", "EA-EE-FF   BBCCDDEE"),))


def readable(png: bytes, secrets) -> list[str]:
    text = ocr_text(png)
    return [s for s in secrets if s in text]


def test_letters_drawn_as_digits_are_read_flagged_and_redacted_end_to_end(doc_settings) -> None:
    """Variant A through the real sandbox: nothing bank-shaped is in the text layer, the page shows bank details."""
    analysis = analyse_document(variant_a(), settings=doc_settings)
    extraction = analysis.extraction
    assert readable(analysis.page_images[0], DRAWN) == list(DRAWN)  # the attack is real ...
    assert readable(analysis.redacted_page_images[0], DRAWN) == []  # ... and closed
    assert redaction_problems(analysis) == []
    assert extraction.triage is not None and "text-layer-visual-mismatch" in extraction.triage.risk_flags
    assert {"text-layer-visual-mismatch:sort_code", "hidden-text-layer-ignored"} <= set(extraction.warnings)
    assert extraction.ocr_used  # the page was read from its rendering
    assert extraction.fields[F.SORT_CODE].value == "404455" and extraction.fields[F.SORT_CODE].source == "ocr"
    assert {r.kind for r in extraction.sensitive_regions} >= {"sort_code", "account_number"}


def test_digits_drawn_as_other_digits_are_caught_by_the_visual_check() -> None:
    """Variant B: the text layer holds the genuine details where the page draws others. The visual cross-check reads
    every located value and overrides it; the glyph check sees the drawn values where the text layer has values and
    leaves the page to it (built here with its own font name: the reviewer's script embedded variant A's font)."""
    permuted = lying_font("DigitPermutation", {"6": "four", "0": "zero", "1": "four", "3": "five", "9": "one",
                                               "2": "two", "8": "three"})
    analysis = in_process(font_invoice(permuted, (("Sort Code:", "60-16-13"), ("Account No:", "31926819"))))
    assert readable(analysis.page_images[0], ("40-44-45", "54124341")) == ["40-44-45", "54124341"]
    extraction = analysis.extraction
    for name, drawn in ((F.SORT_CODE, "404445"), (F.ACCOUNT_NUMBER, "54124341")):
        item = extraction.fields[name]
        assert (item.value, item.source, item.visual_check) == (drawn, "ocr", "override"), name
    assert extraction.triage is not None and "text-layer-visual-mismatch" in extraction.triage.risk_flags
    assert readable(analysis.redacted_page_images[0], ("40-44-45", "54124341", "60-16-13", "31926819")) == []


def test_a_lying_tounicode_on_a_standard_font_is_caught() -> None:
    """Helvetica is not embedded (PDFium draws its own digits) but a /ToUnicode map says they are letters."""
    analysis = in_process(tounicode_lie_pdf())
    extraction = analysis.extraction
    assert readable(analysis.page_images[0], DRAWN) == list(DRAWN)
    assert extraction.triage is not None and "text-layer-visual-mismatch" in extraction.triage.risk_flags
    assert extraction.fields[F.SORT_CODE].value == "404455"
    assert readable(analysis.redacted_page_images[0], DRAWN) == []
    assert redaction_problems(analysis) == []


@pytest.mark.parametrize("seed", [3, 13])
def test_an_honest_embedded_font_invoice_raises_nothing(monkeypatch, seed: int) -> None:
    """How real invoices are made: every line is in an embedded font, so every line is read back - and agrees."""
    reads: list[int] = []
    real = glyphs._read
    monkeypatch.setattr(glyphs, "_read", lambda doc, lines, dpis, **kw: reads.append(len(lines)) or real(doc, lines, dpis, **kw))
    spec = make_spec(seed, include_all=True)
    extraction = in_process(embedded_invoice(spec)).extraction
    assert reads and reads[0] >= 15  # the glyph check read the page's lines (and did not need to confirm anything)
    assert extraction.triage is not None and extraction.triage.risk_flags == ()
    assert not [w for w in extraction.warnings if w.startswith(("text-layer", "hidden", "drawn", "visual"))]
    assert all(extraction.fields[name].value == value for name, value in spec.truth.items())
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT):
        assert extraction.fields[name].visual_check == "verified"


@pytest.mark.parametrize("typo", ["4O-44-55", "l1223344"])
def test_a_confusable_typo_is_no_mismatch_but_is_redacted(typo: str) -> None:
    """A letter O typed for a zero draws an "O" a reader takes for "0": the text layer, read as a reader would,
    says what is shown - no alarm - and the value is redacted like any other (region rule 2 reads it that way)."""
    analysis = in_process(font_invoice(lying_font("Honest"), (("Sort Code:" if "-" in typo else "Account No:", typo),
                                                              ("Sort Code:", "40-44-55"))))
    extraction = analysis.extraction
    assert extraction.triage is not None and "text-layer-visual-mismatch" not in extraction.triage.risk_flags
    assert not extraction.ocr_used
    shown = typo.replace("O", "0").replace("l", "1")
    assert readable(analysis.redacted_page_images[0], (shown, typo)) == []
    assert redaction_problems(analysis) == []


def test_standard_fonts_are_vouched_for_without_reading(monkeypatch) -> None:
    calls: list[int] = []
    monkeypatch.setattr(glyphs, "_read", lambda *a, **k: calls.append(1) or {})
    pdf = render_invoice(make_spec(11, include_all=True))
    assert read_text_layer(pdf, max_pages=1, deadline=time.monotonic() + 30).unvouched == {}
    in_process(pdf)
    assert calls == []  # the standard fonts' glyphs are PDFium's own: nothing to read back


# ---------------------------------------------------------------------------------------------------------------
# Which fonts are vouched for
# ---------------------------------------------------------------------------------------------------------------


def _fonts():
    from pdfminer.pdfinterp import PDFResourceManager
    from pdfminer.pdftypes import PDFStream
    from pdfminer.psparser import LIT

    def tounicode(pairs: dict[int, str]) -> PDFStream:
        body = "".join(f"<{code:02X}> <{ord(ch):04X}>\n" for code, ch in pairs.items())
        data = (f"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n1 begincodespacerange <00> <FF> "
                f"endcodespacerange\n{len(pairs)} beginbfchar\n{body}endbfchar\nendcmap end end").encode()
        return PDFStream({"Length": len(data)}, data)

    def spec(subtype: str = "Type1", name: str = "Helvetica", **extra) -> dict:
        return {"Type": LIT("Font"), "Subtype": LIT(subtype), "BaseFont": LIT(name), **extra}

    return PDFResourceManager(), spec, tounicode


@pytest.mark.parametrize(
    ("case", "vouched"),
    [("standard", True), ("standard, consistent ToUnicode", True), ("standard, lying ToUnicode", False),
     ("embedded program", False), ("TrueType", False), ("not a standard name", False), ("Type 3", False)],
)
def test_which_fonts_are_vouched_for(case: str, vouched: bool) -> None:
    from pdfminer.pdftypes import PDFStream

    rsrcmgr, spec, tounicode = _fonts()
    program = PDFStream({"Length": 4}, b"\x00\x01\x00\x00")
    specs = {
        "standard": spec(),
        "standard, consistent ToUnicode": spec(ToUnicode=tounicode({0x41: "A", 0x30: "0"})),
        "standard, lying ToUnicode": spec(ToUnicode=tounicode({0x30: "A"})),  # draws "0", reports "A"
        "embedded program": spec(FontDescriptor={"FontFile": program}),
        "TrueType": spec("TrueType", "Helvetica"),
        "not a standard name": spec(name="Arial", FontDescriptor={"FontBBox": [0, 0, 1000, 1000], "Flags": 32}),
        "Type 3": spec("Type3", "Helvetica", FontBBox=[0, 0, 1000, 1000], FontMatrix=[0.001, 0, 0, 0.001, 0, 0],
                       CharProcs={}, Resources={}),
    }
    assert glyphs_vouched(rsrcmgr.get_font(None, specs[case]), specs[case]) is vouched


def test_a_name_is_vouched_for_only_if_every_font_of_that_name_is() -> None:
    """A direct (uncached) font dictionary that reuses the name "Helvetica" for an embedded program takes the name's
    vouching away from the honest Helvetica too: glyphs are matched to fonts by name."""
    rsrcmgr, spec, _ = _fonts()
    from pdfminer.pdftypes import PDFStream

    vouched = _record_fonts(rsrcmgr)
    rsrcmgr.get_font(None, spec())
    assert vouched == {"Helvetica": True}
    rsrcmgr.get_font(None, spec(FontDescriptor={"FontFile": PDFStream({"Length": 1}, b"\x00")}))
    assert vouched == {"Helvetica": False}
    rsrcmgr.get_font(None, spec())
    assert vouched == {"Helvetica": False}  # never vouched again


# ---------------------------------------------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------------------------------------------


def test_beyond_the_bound_the_page_is_reported(monkeypatch) -> None:
    monkeypatch.setattr(glyphs, "GLYPH_CHECK_MAX_PIXELS", 10)
    extraction = in_process(variant_a()).extraction
    assert "drawn-content-not-read" in extraction.warnings
    assert extraction.triage is not None and "text-layer-visual-mismatch" not in extraction.triage.risk_flags


def test_ocr_failure_is_reported(monkeypatch) -> None:
    def fail(*_a, **_k):
        raise ocr.OcrFailed("tesseract error")

    monkeypatch.setattr(glyphs.ocr, "ocr_regions", fail)
    assert "visual-check-unavailable" in in_process(variant_a()).extraction.warnings


def test_values_seen_but_not_confirmable_are_painted(monkeypatch) -> None:
    """The detection read saw bank details the text layer does not explain, then the confirming reads could not run:
    the values seen are painted (fail closed for confidentiality) and the page reported."""
    real, calls = glyphs._read, []

    def first_only(doc, lines, dpis, **kw):
        calls.append(len(lines))
        if len(calls) > 1:
            raise ocr.OcrBudgetExceeded("no time left")
        return real(doc, lines, dpis, **kw)

    monkeypatch.setattr(glyphs, "_read", first_only)
    analysis = in_process(variant_a())
    extraction = analysis.extraction
    assert "drawn-content-not-read" in extraction.warnings
    assert not BANK_FIELDS & set(extraction.fields)  # not confirmed, so not read as the page's values ...
    assert {r.kind for r in extraction.sensitive_regions} >= {"sort_code"}  # ... but painted
    assert readable(analysis.redacted_page_images[0], DRAWN) == []
    assert redaction_problems(analysis) == []
