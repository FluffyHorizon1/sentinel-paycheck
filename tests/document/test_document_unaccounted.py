"""Content a text-layer page draws without having it in its text layer (review finding N4): pasted images and
annotation appearances are found from the rendering, OCR'd, extracted, cross-checked and redacted.

Ports of the reviewer's two proofs of concept (an embedded PNG of the bank-details box on a page with a normal text
layer; a ``/Circle`` annotation whose appearance draws bank details) plus the adversarial variants the detection
must survive (inline and Form XObject images, tiles, clipping, turned images, hidden/NoView/Invisible/optional-content
annotations, widgets) and the fail-closed paths (bounds, OCR failure, deadline). Documents are generated in the test.

Most tests run the worker's analysis code in-process and then the **parent's own validator**
(:func:`paycheck.document.validate.validate_worker_output`), so module constants can be patched while every
parent-side check still applies; the two PoC ports go through the real sandbox. "Readable" is decided by an
independent reader: tesseract on the PNG the API would serve, upscaled 2x (:func:`factory.ocr_text`).
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import time
from dataclasses import replace

import pypdfium2 as pdfium
import pytest
from PIL import Image, ImageDraw, ImageFilter

from paycheck.contracts import BANK_FIELDS, ENCRYPTED_FIELDS, FieldName, MediaType
from paycheck.document import analyse_document, ocr, unaccounted, worker
from paycheck.document.extract import find_candidates, select_all
from paycheck.document.layout import Word, unrotate_box
from paycheck.document.protocol import WorkerRequest
from paycheck.document.render import preview_image_from_page
from paycheck.document.textlayer import read_text_layer
from paycheck.document.validate import validate_worker_output

from .factory import (
    BANK_IMAGE_LINES,
    BANK_IMAGE_SECRETS,
    box_inside,
    image_invoice,
    logo_image,
    make_spec,
    ocr_text,
    placement_box,
    plain_invoice,
    printed_boxes,
    redaction_problems,
    render_invoice,
    stamp_image,
    text_image,
    with_annotation,
)

F = FieldName
pytestmark = [pytest.mark.security, pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")]
REQUEST = WorkerRequest(max_bytes=1 << 26, max_pages=10, ocr_dpi=200, budget_s=60)
BANK_AT, BANK_SIZE = (50, 520), (420, 66)  # image_invoice's default placement of the bank-details image
ANNOT_SECRETS = ("20-00-00", "55779911")  # what factory.with_annotation's appearance stream draws


def in_process(pdf: bytes):
    """The worker's analysis (identical to the sandboxed path minus isolation) validated by the parent."""
    raw = json.dumps(worker.analyse_bytes(pdf, REQUEST), separators=(",", ":"), ensure_ascii=True,
                     allow_nan=False).encode("ascii")
    return validate_worker_output(raw, expected_sha256=hashlib.sha256(pdf).hexdigest(), media_type=MediaType.PDF,
                                  size_bytes=len(pdf), max_pages=REQUEST.max_pages)


def readable(png: bytes, secrets) -> list[str]:
    text = ocr_text(png)
    return [s for s in secrets if s in text]


def assert_redacted(analysis, secrets, page: int = 0) -> None:
    """The preview shows ``secrets`` (else the check would be vacuous) and the redacted preview shows none of them."""
    assert readable(analysis.page_images[page], secrets) == list(secrets)
    assert readable(analysis.redacted_page_images[page], secrets) == []
    assert redaction_problems(analysis) == []  # painted boxes are exactly the recorded regions, nothing else changed


def regions_of(analysis, kind: str | None = None, page: int = 0):
    return [r for r in analysis.extraction.sensitive_regions if r.page == page and (kind is None or r.kind == kind)]


# ---------------------------------------------------------------------------------------------------------------
# The reviewer's proofs of concept, through the real sandbox
# ---------------------------------------------------------------------------------------------------------------


def test_bank_details_in_an_image_are_extracted_and_redacted_end_to_end(doc_settings) -> None:
    """PoC 1: an embedded image of the bank-details box on a page with a normal text layer."""
    analysis = analyse_document(image_invoice(), settings=doc_settings)
    extraction = analysis.extraction
    expected = {F.SORT_CODE: "404455", F.ACCOUNT_NUMBER: "11223344", F.IBAN: "GB29NWBK60161331926819"}
    for name, value in expected.items():
        item = extraction.fields[name]
        assert (item.value, item.source, item.visual_check) == (value, "ocr", "not-applicable"), name
        assert any(r.kind == name.value and box_inside(item.bbox, r.bbox) for r in extraction.sensitive_regions), name
    # The PoC's IBAN (the standard example) embeds 601613 / 31926819, not the image's sort code and account: values
    # read from an image get the same IBAN cross-check as any other.
    assert extraction.ocr_used and extraction.iban_consistent is False
    assert extraction.triage is not None and extraction.triage.risk_flags == ()  # a pasted image is no tampering sign
    assert "drawn-content-not-read" not in extraction.warnings  # read, so nothing was painted unread
    assert_redacted(analysis, BANK_IMAGE_SECRETS)
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE) == 0  # every inked pixel of the pasted image is painted


def test_annotation_appearance_is_flagged_extracted_and_redacted_end_to_end(doc_settings) -> None:
    """PoC 2: a /Circle annotation (outside the old markup list) whose appearance stream draws bank details."""
    analysis = analyse_document(with_annotation(plain_invoice(), "/Circle"), settings=doc_settings)
    extraction = analysis.extraction
    assert extraction.triage is not None and "markup-annotations" in extraction.triage.risk_flags
    assert extraction.fields[F.SORT_CODE].value == "200000" and extraction.fields[F.SORT_CODE].source == "ocr"
    assert extraction.fields[F.ACCOUNT_NUMBER].value == "55779911"
    assert_redacted(analysis, ANNOT_SECRETS)


def unaccounted_ink(analysis, at, size, page: int = 0, *, darker_than: int = 160) -> int:
    from .factory import unpainted_ink

    return unpainted_ink(analysis, page, placement_box(at, size), darker_than=darker_than)


@pytest.mark.parametrize("panel", [200, 140])
def test_bank_details_on_a_tinted_panel_are_read(panel: int) -> None:
    """Tesseract's single global threshold turned a grey panel around the text into a solid block (no word read at
    170 or darker, while a person reads it easily): region crops have their background lifted to white first. The
    reader used elsewhere fails here too, so the oracle is pixels: every text pixel is painted."""
    tinted = Image.eval(text_image(BANK_IMAGE_LINES), lambda v: min(v, panel))
    analysis = in_process(image_invoice(tinted))
    fields = analysis.extraction.fields
    assert (fields[F.SORT_CODE].value, fields[F.ACCOUNT_NUMBER].value) == ("404455", "11223344")
    assert fields[F.IBAN].value == "GB29NWBK60161331926819"
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE, darker_than=100) == 0  # the text (the panel may show)
    assert redaction_problems(analysis) == []


# ---------------------------------------------------------------------------------------------------------------
# Images: every way a picture reaches the page
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["inline", "form", "tiles", "clipped"])
def test_every_embedding_of_the_image_is_found(mode: str) -> None:
    analysis = in_process(image_invoice(mode=mode))
    fields = analysis.extraction.fields
    assert fields[F.SORT_CODE].value == "404455" and fields[F.ACCOUNT_NUMBER].value == "11223344", mode
    if mode == "clipped":  # only the left half is visible: the IBAN is cut, what shows of it is still painted
        assert F.IBAN not in fields
        assert readable(analysis.redacted_page_images[0], ("40-44-55", "11223344", "GB29")) == []
    else:
        assert fields[F.IBAN].value == "GB29NWBK60161331926819"
        assert_redacted(analysis, BANK_IMAGE_SECRETS)
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE) == 0
    assert redaction_problems(analysis) == []


@pytest.mark.parametrize("angle", [30, 90, 180])
def test_a_turned_image_is_painted_whole(angle: int) -> None:
    """Tesseract cannot read turned text at a page's angle: such a region is re-read turned level (both ways up)
    and, whatever that read gets, painted whole - OCR cannot vouch for it."""
    picture = text_image(BANK_IMAGE_LINES).rotate(angle, expand=True, fillcolor=255)
    scale = 72 / 300 * 1.4  # text_image renders at 300 DPI; drawn 1.4x larger than that
    at, size = (120, 150), (picture.width * scale, picture.height * scale)
    analysis = in_process(image_invoice(picture, at=at, size=size))
    assert unaccounted_ink(analysis, at, size) == 0
    ink = _ink_box(picture, at, size)
    assert any(r.kind == "bank_block" and box_inside(ink, r.bbox) for r in regions_of(analysis))  # the whole text
    assert analysis.extraction.fields[F.SORT_CODE].value == "404455"  # read from the turned text
    assert "drawn-content-not-read" in analysis.extraction.warnings  # painted whole: OCR cannot vouch for it
    assert redaction_problems(analysis) == []


def _ink_box(picture: Image.Image, at, size, page_size=(595.2756, 841.8898)):
    """Normalised box of the ink of ``picture`` drawn at ``at`` with ``size`` (where its pixels are not white)."""
    x0, y0, x1, y1 = picture.convert("L").point(lambda v: 255 if v < 160 else 0).getbbox()
    sx, sy = size[0] / picture.width, size[1] / picture.height
    left, top = at[0], page_size[1] - at[1] - size[1]
    return ((left + x0 * sx) / page_size[0], (top + y0 * sy) / page_size[1], (left + x1 * sx) / page_size[0],
            (top + y1 * sy) / page_size[1])


def _overlaps(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def test_details_on_a_later_page_are_found_and_only_that_page_is_painted() -> None:
    analysis = in_process(image_invoice(pages=2, image_page=1))
    assert analysis.extraction.fields[F.SORT_CODE].value == "404455" and analysis.extraction.fields[F.SORT_CODE].page == 1
    assert analysis.redacted_page_images[0] == analysis.page_images[0]  # nothing confidential on page 1
    assert_redacted(analysis, BANK_IMAGE_SECRETS, page=1)
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE, page=1) == 0


# ---------------------------------------------------------------------------------------------------------------
# The visual cross-check: rendered bank details the text layer does not say
# ---------------------------------------------------------------------------------------------------------------


def test_image_details_contradicting_the_text_layer_raise_a_visual_mismatch() -> None:
    """The fraud variant: genuine details in the text layer, new ones only in an image, so text-based checks see
    the genuine ones. What the page shows is now checked too."""
    spec = make_spec(8, include_all=True)
    pdf = stamp_image(render_invoice(spec), text_image(BANK_IMAGE_LINES[:2]), at=(320, 60), size=(240, 40))
    analysis = in_process(pdf)
    extraction = analysis.extraction
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER):  # the text layer's values stay selected (visible, verified) ...
        assert extraction.fields[name].value == spec.truth[name]
        assert extraction.fields[name].visual_check == "verified"
        assert f"text-layer-visual-mismatch:{name.value}" in extraction.warnings  # ... but the page shows others
        assert f"multiple-values:{name.value}" in extraction.warnings
    assert extraction.triage is not None and "text-layer-visual-mismatch" in extraction.triage.risk_flags
    assert extraction.fields[F.SORT_CODE].confidence < 0.8  # two visible values: ambiguous (was ~1.0)
    for printed in (spec.printed[F.SORT_CODE], spec.printed[F.ACCOUNT_NUMBER]):
        boxes = printed_boxes(pdf, printed)
        assert boxes and all(any(box_inside(b, r.bbox) for r in regions_of(analysis)) for b in boxes)
    assert unaccounted_ink(analysis, (320, 60), (240, 40)) == 0
    assert readable(analysis.redacted_page_images[0], ("40-44-55", "11223344")) == []


def test_a_misread_of_the_text_layer_value_is_not_a_mismatch() -> None:
    """A region read that differs from the text layer is re-read twice before it counts: a read showing the
    text-layer value means the first was a misread, and it is dropped (no flag, no ambiguity)."""
    pdf = plain_invoice((*BANK_IMAGE_LINES[:1], "Account No: 11223344", "Total Due: 1,250.00"))
    layer = read_text_layer(pdf, max_pages=1, deadline=time.monotonic() + 30)
    found = find_candidates(layer.pages)
    selections = select_all(found.candidates)
    genuine = selections[F.SORT_CODE].best
    misread = replace(genuine, value="404456", raw="40-44-56", source="ocr", word_confidence=0.9)
    doc = pdfium.PdfDocument(pdf)
    try:
        combined = unaccounted.combine(doc, selections, {F.SORT_CODE: [misread]}, deadline=time.monotonic() + 60)
    finally:
        doc.close()
    assert combined.risk_flags == () and combined.warnings == ()
    assert combined.selections[F.SORT_CODE] == selections[F.SORT_CODE]  # untouched: the misread was dropped


def test_text_printed_over_a_background_image_is_not_read_twice() -> None:
    """Letterhead style: a tinted panel image behind the text layer's bank details. The panel is a region; the OCR
    words repeating the text layer are dropped, so there is no competing value, flag or warning."""
    panel = Image.new("L", (840, 108), 200)
    lines = (*INVOICE_LINES, "", "", "Sort Code: 60-16-13", "Account No: 31926819")  # baselines 674 and 656
    pdf = _overprint(image_invoice(panel, at=(44, 640), size=(420, 54), lines=()), lines)
    analysis = in_process(pdf)
    extraction = analysis.extraction
    assert extraction.fields[F.SORT_CODE].value == "601613" and extraction.fields[F.SORT_CODE].visual_check == "verified"
    assert extraction.fields[F.ACCOUNT_NUMBER].value == "31926819"
    assert extraction.triage is not None and extraction.triage.risk_flags == ()
    assert not [w for w in extraction.warnings if w.startswith(("multiple-values", "text-layer"))]
    assert redaction_problems(analysis) == []
    # every word read on the panel repeated the text layer: nothing was added (text_chars counts only new words)
    assert extraction.text_chars == in_process(plain_invoice(lines)).extraction.text_chars


INVOICE_LINES =("Northwind Fixtures Ltd", "INVOICE", "Invoice No: NWF-2041", "Invoice Date: 01/11/2026",
                 "Total Due: 1,250.00 GBP")


def _overprint(pdf: bytes, lines) -> bytes:
    """``pdf`` with ``lines`` drawn as text on top of page 1 (left column, 18 pt apart from the top)."""
    from pypdf import PdfReader, PdfWriter
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica", 12)
    for k, line in enumerate(lines):
        c.drawString(50, 800 - 18 * k, line)
    c.save()
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.pages[0].merge_page(PdfReader(io.BytesIO(buf.getvalue())).pages[0])
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


# ---------------------------------------------------------------------------------------------------------------
# Annotations: every subtype that draws, and the flags that may or may not hide it
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("subtype", ["/Polygon", "/Line", "/FreeText", "/Bogus", None])
def test_annotation_appearances_of_other_subtypes(subtype: str | None) -> None:
    analysis = in_process(with_annotation(plain_invoice(), subtype))
    extraction = analysis.extraction
    assert extraction.triage is not None and "markup-annotations" in extraction.triage.risk_flags, subtype
    assert extraction.fields[F.SORT_CODE].value == "200000"
    assert_redacted(analysis, ANNOT_SECRETS)


@pytest.mark.parametrize(
    ("flags", "oc_off", "drawn"),
    [
        (2, False, False),  # /Hidden: PDFium does not draw it
        (32, False, False),  # /NoView: not drawn on screen
        (1, False, True),  # /Invisible only concerns unknown subtypes without a handler: drawn
        (4, True, True),  # optional content group switched OFF: PDFium ignores /OC on annotations - drawn
    ],
)
def test_annotation_flags_are_handled_as_the_preview_shows_them(flags: int, oc_off: bool, drawn: bool) -> None:
    """Behaviour follows what the preview really shows, because detection diffs renderings made with the preview's
    own flags; the expectations pin the bundled PDFium's behaviour (documented in paycheck.document.render)."""
    pdf = with_annotation(plain_invoice(), "/Circle", flags=flags, oc_off=oc_off)
    analysis = in_process(pdf)
    shown = readable(analysis.page_images[0], ANNOT_SECRETS)
    assert bool(shown) is drawn
    assert readable(analysis.redacted_page_images[0], ANNOT_SECRETS) == []
    if drawn:
        assert analysis.extraction.fields[F.SORT_CODE].value == "200000"
        assert_redacted(analysis, ANNOT_SECRETS)
    else:  # nothing drawn: nothing read, nothing painted
        assert F.SORT_CODE not in analysis.extraction.fields
        assert analysis.redacted_page_images[0] == analysis.page_images[0]
    assert analysis.extraction.triage is not None and "markup-annotations" in analysis.extraction.triage.risk_flags


def test_widget_appearances_are_not_drawn_in_previews(doc_settings) -> None:
    """No form environment is set up, so PDFium draws no /Widget: the preview does not show a field's value, so
    nothing is read or painted for it (and if a widget were ever drawn, the diff would find it like any other)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica", 12)
    for k, line in enumerate(INVOICE_LINES):
        c.drawString(50, 800 - 18 * k, line)
    c.acroForm.textfield(name="pay", value="Sort Code 20-00-00 Account No 55779911", x=50, y=430, width=420,
                         height=26, fontName="Helvetica", fontSize=14, borderWidth=0, fillColor=None, textColor=None,
                         forceBorder=False)
    c.showPage()
    c.save()
    for pdf in (buf.getvalue(), with_annotation(plain_invoice(), "/Widget")):
        analysis = in_process(pdf)
        assert readable(analysis.page_images[0], ANNOT_SECRETS) == []
        assert not BANK_FIELDS & set(analysis.extraction.fields)
        assert analysis.redacted_page_images[0] == analysis.page_images[0]
        assert analysis.extraction.triage is not None and "markup-annotations" not in analysis.extraction.triage.risk_flags


# ---------------------------------------------------------------------------------------------------------------
# Fail closed: what is not read is painted
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("constant", "value"), [("REGION_OCR_MAX_PIXELS", 1000), ("REGION_OCR_MAX_REGIONS", 0),
                                                 ("REGION_OCR_MAX_TOTAL_PIXELS", 1000)])
def test_a_region_beyond_the_bounds_is_painted_unread(monkeypatch, constant: str, value: int) -> None:
    monkeypatch.setattr(unaccounted, constant, value)
    analysis = in_process(image_invoice())
    extraction = analysis.extraction
    assert "drawn-content-not-read" in extraction.warnings and "page-text-truncated" not in extraction.warnings
    assert not BANK_FIELDS & set(extraction.fields)  # not read ...
    ink = _ink_box(text_image(BANK_IMAGE_LINES), BANK_AT, BANK_SIZE)
    assert any(r.kind == "bank_block" and box_inside(ink, r.bbox) for r in regions_of(analysis))  # ... but painted
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE) == 0
    assert_redacted(analysis, BANK_IMAGE_SECRETS)


def test_ocr_failure_paints_the_regions(monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise ocr.OcrFailed("tesseract error")

    monkeypatch.setattr(unaccounted.ocr, "ocr_regions", fail)
    analysis = in_process(image_invoice())
    assert "visual-check-unavailable" in analysis.extraction.warnings
    assert "drawn-content-not-read" not in analysis.extraction.warnings  # tesseract failed: its own warning
    assert unaccounted_ink(analysis, BANK_AT, BANK_SIZE) == 0
    assert_redacted(analysis, BANK_IMAGE_SECRETS)


def test_out_of_time_a_page_with_images_is_painted_whole(monkeypatch) -> None:
    monkeypatch.setattr(unaccounted, "REGION_OCR_RESERVE_S", 1e6)  # region OCR never has time
    analysis = in_process(image_invoice(pages=2, image_page=1))
    assert "drawn-content-not-read" in analysis.extraction.warnings
    assert [r.bbox for r in regions_of(analysis, page=1)] == [(0.0, 0.0, 1.0, 1.0)]
    assert regions_of(analysis, page=0) == []  # the text-only page has nothing unaccounted
    assert analysis.redacted_page_images[0] == analysis.page_images[0]
    assert redaction_problems(analysis) == []


def test_a_page_whose_objects_cannot_be_walked_is_painted_whole(monkeypatch) -> None:
    monkeypatch.setattr(unaccounted, "UNACCOUNTED_MAX_PAGE_OBJECTS", 3)
    analysis = in_process(image_invoice())
    assert "drawn-content-not-read" in analysis.extraction.warnings
    assert [r.bbox for r in regions_of(analysis)] == [(0.0, 0.0, 1.0, 1.0)]
    assert redaction_problems(analysis) == []


# ---------------------------------------------------------------------------------------------------------------
# No false alarms: logos and ordinary invoices
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", [None, "ACME"])
def test_a_logo_is_neither_redacted_nor_flagged(text: str | None) -> None:
    spec = make_spec(3, include_all=True)
    at, size = (470, 802), (90, 36)  # top right, above the header's text
    pdf = stamp_image(render_invoice(spec), logo_image(text), at=at, size=size)
    analysis = in_process(pdf)
    extraction = analysis.extraction
    assert extraction.triage is not None and extraction.triage.risk_flags == ()
    assert all(extraction.fields[name].value == value for name, value in spec.truth.items())
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT):
        assert extraction.fields[name].visual_check == "verified"
    assert not [w for w in extraction.warnings if w.startswith(("multiple-values", "text-layer", "page-text", "drawn-content"))]
    logo = placement_box(at, size)
    assert not [r for r in regions_of(analysis) if _overlaps(r.bbox, logo)]  # no region touches the logo
    assert redaction_problems(analysis) == []
    for name in ENCRYPTED_FIELDS & set(spec.truth):
        assert any(r.kind == name.value and box_inside(extraction.fields[name].bbox, r.bbox)
                   for r in extraction.sensitive_regions)


@pytest.mark.slow
def test_a_searchable_scan_is_read_without_false_alarms() -> None:
    """A scanner's searchable PDF: the page is one image with an invisible text layer on top. The whole image is
    a region; its words repeat the text layer and are dropped, so nothing competes and nothing is flagged."""
    from .factory import searchable_scan

    spec = make_spec(5, include_all=True)
    analysis = in_process(searchable_scan(render_invoice(spec)))
    extraction = analysis.extraction
    assert extraction.triage is not None and "text-layer-visual-mismatch" not in extraction.triage.risk_flags
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
        assert extraction.fields[name].value == spec.truth[name]
    assert not [w for w in extraction.warnings if w.startswith(("multiple-values", "text-layer-visual"))]
    assert (0.0, 0.0, 1.0, 1.0) not in [r.bbox for r in regions_of(analysis)]  # read, not painted whole
    assert redaction_problems(analysis) == []
    assert readable(analysis.redacted_page_images[0], (spec.printed[F.ACCOUNT_NUMBER],)) == []


# ---------------------------------------------------------------------------------------------------------------
# Units: detection, components, repeats, geometry, glyphs, the region sheet
# ---------------------------------------------------------------------------------------------------------------


def test_detection_leaves_the_preview_untouched_and_ignores_text_only_pages() -> None:
    pdf = image_invoice()
    doc = pdfium.PdfDocument(pdf)
    try:
        detection = unaccounted.detect(doc, 0)
        assert detection is not None and len(detection.boxes) == 1
        x0, top, x1, bottom = detection.boxes[0]  # the image's ink and about one 6 pt cell of margin
        ink = _ink_box(text_image(BANK_IMAGE_LINES), BANK_AT, BANK_SIZE)
        width, height = detection.width, detection.height
        assert box_inside(ink, (x0 / width, top / height, x1 / width, bottom / height))
        assert x0 > ink[0] * width - 14 and x1 < ink[2] * width + 14 and top > ink[1] * height - 14
        assert bottom < ink[3] * height + 14
        after = preview_image_from_page(doc[0])[0]
    finally:
        doc.close()
    fresh = pdfium.PdfDocument(pdf)
    try:
        assert preview_image_from_page(fresh[0])[0] == after  # deactivation happened on a separate page handle
    finally:
        fresh.close()
    text_only = pdfium.PdfDocument(plain_invoice())
    try:
        assert unaccounted.detect(text_only, 0) == unaccounted.Detection((), *text_only[0].get_size())
        assert unaccounted.has_sources(text_only, 0) is False
    finally:
        text_only.close()


def test_an_image_painted_white_on_white_paper_is_no_region() -> None:
    doc = pdfium.PdfDocument(image_invoice(Image.new("L", (400, 80), 255)))
    try:
        detection = unaccounted.detect(doc, 0)
    finally:
        doc.close()
    assert detection is not None and detection.boxes == ()


def test_components_are_8_connected() -> None:
    grid = Image.new("L", (12, 8), 0)
    draw = ImageDraw.Draw(grid)
    draw.point([(1, 1), (2, 2), (3, 3)], fill=255)  # a diagonal: one component
    draw.rectangle((6, 1, 8, 2), fill=255)  # a block
    draw.point([(10, 6)], fill=255)  # alone
    draw.rectangle((0, 6, 4, 7), fill=255)
    draw.point([(5, 5)], fill=255)  # touches the bar below diagonally
    assert sorted(unaccounted.components(grid)) == [(0, 5, 6, 8), (1, 1, 4, 4), (6, 1, 9, 3), (10, 6, 11, 7)]


def test_repeats_of_the_text_layer_are_strict() -> None:
    under = [Word("Sort", 50, 100, 72, 112), Word("Code:", 75, 100, 105, 112), Word("40-44-55", 108, 100, 155, 112)]
    index: dict = {}
    for w in under:
        for key in unaccounted._cells((w.x0, w.top, w.x1, w.bottom)):
            index.setdefault(key, []).append(w)
    assert unaccounted.repeats_text_layer(Word("40-44-55", 109, 101, 154, 111), index)
    assert unaccounted.repeats_text_layer(Word("Code:40-44-55", 76, 101, 154, 111), index)  # tesseract joined two
    assert unaccounted.repeats_text_layer(Word("44-55", 130, 101, 154, 111), index)  # ... or split one
    assert not unaccounted.repeats_text_layer(Word("40-44-56", 109, 101, 154, 111), index)  # reads differently: kept
    assert not unaccounted.repeats_text_layer(Word("20-00-00", 109, 130, 154, 141), index)  # elsewhere: kept


@pytest.mark.parametrize("angle", [30.0, 90.0, 150.0, 180.0, 270.0, -40.0, 4.0])
def test_unrotate_box_inverts_pillows_expanding_rotation(angle: float) -> None:
    image = Image.new("L", (300, 120), 255)
    ImageDraw.Draw(image).rectangle((38, 23, 42, 27), fill=0)
    turned = image.rotate(angle, expand=True, fillcolor=255)
    x0, y0, x1, y1 = turned.point(lambda v: 255 if v < 128 else 0).getbbox()
    back = unrotate_box((x0, y0, x1, y1), angle, image.size, turned.size)
    assert back[0] <= 38.5 and back[1] <= 23.5 and back[2] >= 42.5 and back[3] >= 27.5  # contains the original
    assert back[2] - back[0] < 14 and back[3] - back[1] < 14


def test_glyph_count_tells_text_from_pictures() -> None:
    text = text_image(BANK_IMAGE_LINES)
    for angle in (0, 30, 90, 180):
        assert unaccounted.glyph_count(text.rotate(angle, expand=True, fillcolor=255)) >= unaccounted.MIN_GLYPHS, angle
    assert unaccounted.glyph_count(text_image(("Sort Code: 40-44-55",))) >= unaccounted.MIN_GLYPHS
    signature = Image.new("L", (400, 120), 255)
    ImageDraw.Draw(signature).line([(10 + 4 * i, 60 + 25 * math.sin(i / 3)) for i in range(95)], fill=0, width=3)
    pictures = [logo_image(), Image.linear_gradient("L").resize((400, 300)), signature,
                Image.effect_noise((400, 300), 60).filter(ImageFilter.GaussianBlur(6))]
    assert [unaccounted.glyph_count(p) for p in pictures] == [0, 0, 0, 0]


def test_region_sheet_words_land_in_their_own_crop() -> None:
    first = text_image(("Sort Code: 40-44-55",), dpi=200)
    second = text_image(("Account No: 11223344",), dpi=200).rotate(3, expand=True, fillcolor=255)  # deskewed
    words = ocr.ocr_regions([first, second], deadline=time.monotonic() + 60)
    assert [w.text for w in words[0]][-1] == "40-44-55" and [w.text for w in words[1]][-1] == "11223344"
    for crop, found in zip((first, second), words, strict=True):
        assert all(0 <= w.x0 < w.x1 <= crop.width and 0 <= w.top < w.bottom <= crop.height for w in found)


def test_text_only_documents_do_no_region_work(monkeypatch) -> None:
    """Latency: the extra renders and OCR happen only on pages that have images or annotations."""
    calls: list[str] = []
    real_render, real_ocr = unaccounted.render_gray, unaccounted.ocr.ocr_regions
    monkeypatch.setattr(unaccounted, "render_gray", lambda *a, **k: calls.append("render") or real_render(*a, **k))
    monkeypatch.setattr(unaccounted.ocr, "ocr_regions", lambda *a, **k: calls.append("ocr") or real_ocr(*a, **k))
    spec = make_spec(11, include_all=True)
    in_process(render_invoice(spec))
    assert calls == []
    in_process(image_invoice())
    assert calls.count("ocr") == 1  # one tesseract run for the document's regions
    assert calls.count("render") == 4  # detection: as shown + without; the region: its crop + its crop without


def test_merged_page_pairs_a_text_layer_label_with_a_pasted_value() -> None:
    """Labels in the text layer, the value only in an image beside them (both found, the value extracted)."""
    digits = text_image(("11223344",), width=90, line_pt=16, size=12)  # its baseline 6 pt above its bottom edge
    lines = (*INVOICE_LINES, "", "", "", "Sort Code: 60-16-13", "Account No:")  # the label's baseline is y = 638
    analysis = in_process(image_invoice(digits, at=(125, 632), size=(90, 22), lines=lines))
    assert analysis.extraction.fields[F.ACCOUNT_NUMBER].value == "11223344"
    assert analysis.extraction.fields[F.ACCOUNT_NUMBER].source == "ocr"
    assert analysis.extraction.fields[F.SORT_CODE].value == "601613"
    assert readable(analysis.redacted_page_images[0], ("11223344",)) == []
    assert redaction_problems(analysis) == []
