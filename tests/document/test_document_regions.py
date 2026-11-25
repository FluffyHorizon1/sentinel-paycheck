"""Sensitive regions (redaction control C32): everything confidential the sandbox saw, in the preview frame.

Pure tests: text layers are read in-process and the worker's region pipeline is applied without the sandbox, the
visual cross-check or OCR (end-to-end versions live in ``test_document_sandbox.py``). Ground truth for where text
is printed comes from pdfplumber directly or from the factory's own drawing positions, never from the code under
test.
"""

from __future__ import annotations

import dataclasses
import io
import time

import pytest
from PIL import Image

from paycheck.contracts import BANK_FIELDS, ENCRYPTED_FIELDS, ExtractionResult, FieldName
from paycheck.document.extract import Extraction, extract, finalise, find_candidates, select_all
from paycheck.document.layout import PageText, Word, normalised_bbox, unskew_box
from paycheck.document.limits import HARD_MAX_PAGES, MAX_SENSITIVE_REGIONS
from paycheck.document.regions import Region, collect, finalise_regions, hidden_regions, underlay, underlay_pages
from paycheck.document.textlayer import TextLayer, read_text_layer
from paycheck.phone import normalise_phone

from .factory import InvoiceSpec, incremental_overlay, make_spec, render_invoice
from .factory import box_inside as _inside
from .factory import printed_boxes as _printed_boxes

F = FieldName
Box = tuple[float, float, float, float]
A4 = (595.2756, 841.8898)
SECOND_IBAN = "GB82 WEST 1234 5698 7654 32"
THIRD_IBAN = "GB33 BUKB 2020 1555 5555 55"
pytestmark = pytest.mark.security


def _pipeline(pdf: bytes) -> tuple[TextLayer, Extraction, tuple]:
    """The worker's region pipeline on a text-layer PDF (same calls as ``worker._analyse_pdf``)."""
    layer = read_text_layer(pdf, max_pages=5, deadline=time.monotonic() + 60)
    found = find_candidates(layer.pages)
    extraction = finalise(select_all(found.candidates), found.lines)
    regions = collect(found, extraction.selections, extraction.phone_hits)
    regions += hidden_regions(underlay_pages(layer, layer.pages, range(len(layer.pages))))
    return layer, extraction, finalise_regions(regions, page_count=layer.page_count)


def _overlaps(a: Box, b: Box) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _with_extra(seed: int, *lines: str, layout: str | None = None) -> InvoiceSpec:
    return dataclasses.replace(make_spec(seed, layout=layout, include_all=True), extra_lines=lines)


# ---------------------------------------------------------------------------------------------------------------
# Every candidate, every phone number and e-mail address
# ---------------------------------------------------------------------------------------------------------------


def test_a_second_iban_printed_elsewhere_is_a_region() -> None:
    spec = _with_extra(3, f"Alternative account: {SECOND_IBAN}", f"Euro account IBAN: {THIRD_IBAN}")
    pdf = render_invoice(spec)
    _, extraction, regions = _pipeline(pdf)
    ibans = [r for r in regions if r.kind == "iban"]
    for printed in (spec.printed[F.IBAN], SECOND_IBAN, THIRD_IBAN):  # labelled, unlabelled, labelled again
        boxes = _printed_boxes(pdf, printed)
        assert boxes, printed
        assert all(any(_inside(box, r.bbox) for r in ibans) for box in boxes), printed
    assert extraction.fields[F.IBAN].value == spec.truth[F.IBAN]  # selection is unchanged: regions are extra


def test_every_phone_number_and_email_address_is_a_region() -> None:
    extra = ("07700 900123", "+1 415 555 0199", "020 7946 0991")
    # No phone label on these lines: only the located occurrences (not labelled candidates) can cover them.
    spec = _with_extra(4, f"Out of hours: {extra[0]} or {extra[1]}", f"Sales {extra[2]} / {extra[0]}",
                       "accounts@example.co.uk / billing@example.co.uk")
    pdf = render_invoice(spec)
    _, extraction, regions = _pipeline(pdf)
    printed = (spec.printed[F.PHONE], *extra)
    assert set(extraction.phone_numbers) == {normalise_phone(p) for p in printed}
    occurrences = [box for text in printed for box in _printed_boxes(pdf, text)]
    assert len(occurrences) == 5  # the mobile number is printed twice: both occurrences must be covered
    phones = [r for r in regions if r.kind == "phone"]
    assert all(any(_inside(box, r.bbox) for r in phones) for box in occurrences)
    emails = [r for r in regions if r.kind == "email"]
    for address in ("accounts@example.co.uk", "billing@example.co.uk"):
        assert any(_inside(box, r.bbox) for box in _printed_boxes(pdf, address) for r in emails), address


def test_every_located_confidential_field_is_inside_a_region_of_its_kind(text_corpus) -> None:
    """64 invoices covering every label variant, value format and layout."""
    for spec, pdf in text_corpus:
        _, extraction, regions = _pipeline(pdf)
        for name, item in extraction.fields.items():
            if name in ENCRYPTED_FIELDS:
                assert item.bbox is not None and item.page is not None
                kinds = [r for r in regions if r.kind == name.value and r.page == item.page]
                assert any(_inside(item.bbox, r.bbox, tol=1e-9) for r in kinds), (spec.seed, name)
        located = [extraction.fields[n] for n in BANK_FIELDS if n in extraction.fields]
        if len(located) >= 2:
            blocks = [r for r in regions if r.kind == "bank_block"]
            assert len(blocks) == 1, spec.seed
            assert all(_inside(f.bbox, blocks[0].bbox) for f in located if f.bbox), spec.seed  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------------------------
# Concealed text: overlay invoices yield the hidden and the visible value
# ---------------------------------------------------------------------------------------------------------------


def test_overlay_invoice_yields_the_hidden_and_the_visible_value() -> None:
    spec = make_spec(22, include_all=True)
    positions: dict = {}
    pdf = render_invoice(spec, positions_out=positions)
    edits = {F.ACCOUNT_NAME: "J Smith", F.IBAN: THIRD_IBAN, F.SORT_CODE: "20-00-00"}
    forged = incremental_overlay(pdf, [(*positions[name], text) for name, text in edits.items()])
    layer, extraction, regions = _pipeline(forged)
    concealed = " ".join(w.text for w in layer.concealed.get(0, ()))
    for name in edits:
        assert spec.printed[name].split()[0] in concealed  # the genuine value is under the white boxes
        visible = extraction.fields[name]
        assert visible.value == {F.ACCOUNT_NAME: "J Smith", F.IBAN: THIRD_IBAN.replace(" ", ""), F.SORT_CODE: "200000"}[name]
        same_kind = [r for r in regions if r.kind == name.value]
        assert any(_inside(visible.bbox, r.bbox) for r in same_kind), name  # type: ignore[arg-type]
        x, baseline, width, size = positions[name]
        # The hidden value starts exactly where the factory drew it; the retyped one is misregistered by 0.8 pt.
        hidden = (x / A4[0], (A4[1] - baseline - size) / A4[1], (x + width) / A4[0], (A4[1] - baseline) / A4[1])
        assert any(r.bbox[0] <= hidden[0] + 1e-4 and r.bbox[2] >= hidden[2] - 1e-4 and _overlaps(r.bbox, hidden)
                   for r in same_kind), name
    hidden_name = (positions[F.ACCOUNT_NAME][0] + positions[F.ACCOUNT_NAME][2]) / A4[0]
    assert hidden_name > extraction.fields[F.ACCOUNT_NAME].bbox[2] + 0.05  # type: ignore[index]  # visibly wider


def test_underlay_replaces_the_words_drawn_over_concealed_ones() -> None:
    label = [Word("Sort", 50, 100, 70, 110), Word("Code:", 72, 100, 100, 110)]
    retyped = Word("20-00-00", 104.8, 100.5, 149.8, 110.5)
    genuine = Word("87-60-80", 104, 100, 149, 110)
    elsewhere = Word("Thanks", 300, 100, 340, 110)
    assert underlay([*label, retyped, elsewhere], [genuine]) == [*label, elsewhere, genuine]


def test_concealed_text_on_a_page_that_was_read_directly_is_re_read() -> None:
    layer = TextLayer(pages=[PageText(0, 595, 842, (Word("Payee:", 50, 100, 80, 110),), "text-layer")])
    assert underlay_pages(layer, layer.pages, [0]) == []  # nothing concealed: the visible pass covered it
    layer.concealed[0] = (Word("Acme", 84, 100, 110, 110), Word("Ltd", 112, 100, 128, 110))
    (page,) = underlay_pages(layer, layer.pages, [0])
    assert [w.text for w in page.words] == ["Payee:", "Acme", "Ltd"]
    assert underlay_pages(layer, layer.pages, []) == []  # frame not mapped to the rendering: never placed


# ---------------------------------------------------------------------------------------------------------------
# Bank blocks
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("layout", ["inline", "stacked", "table", "compact"])
def test_one_padded_bank_block_covers_the_bank_details(layout: str) -> None:
    _, extraction, regions = _pipeline(render_invoice(make_spec(5, layout=layout, include_all=True)))
    blocks = [r for r in regions if r.kind == "bank_block"]
    assert len(blocks) == 1
    (block,) = blocks
    boxes = [extraction.fields[name].bbox for name in BANK_FIELDS]
    assert all(_inside(box, block.bbox) for box in boxes)  # type: ignore[arg-type]
    union = (min(b[0] for b in boxes), min(b[1] for b in boxes), max(b[2] for b in boxes), max(b[3] for b in boxes))  # type: ignore[index]
    assert block.bbox[0] < union[0] and block.bbox[1] < union[1] and block.bbox[3] > union[3]  # padded
    for other in (F.TOTAL_AMOUNT, F.INVOICE_NUMBER, F.VAT_NUMBER):
        assert not _overlaps(extraction.fields[other].bbox, block.bbox), other  # type: ignore[arg-type]


def _page(rows: list[tuple[float, str]], *, x: float = 50.0) -> PageText:
    words = []
    for top, text in rows:
        cursor = x
        for token in text.split():
            words.append(Word(token, cursor, top, cursor + 6 * len(token), top + 10))
            cursor += 6 * len(token) + 4
    return PageText(0, 595, 842, tuple(words), "text-layer")


def _regions_of(page: PageText) -> list[Region]:
    found = find_candidates([page])
    extraction = finalise(select_all(found.candidates), found.lines)
    return collect(found, extraction.selections, extraction.phone_hits)


def test_a_lone_bank_label_is_no_block_but_two_separate_blocks_are_two() -> None:
    lone = _regions_of(_page([(100, "IBAN: GB29 NWBK 6016 1331 9268 19")]))
    assert not [r for r in lone if r.kind == "bank_block"] and [r for r in lone if r.kind == "iban"]
    two = _regions_of(_page([(100, "Sort Code: 60-16-13"), (114, "Account No: 31926819"),
                             (600, "Payee: Acme Ltd"), (614, "IBAN: GB29 NWBK 6016 1331 9268 19")]))
    blocks = sorted(r.bbox for r in two if r.kind == "bank_block")
    assert len(blocks) == 2 and blocks[0][3] < blocks[1][1]


def test_unlabelled_account_number_beside_a_sort_code_is_a_region() -> None:
    regions = _regions_of(_page([(100, "Please pay 60-16-13 31926819 by BACS"), (200, "Order 12345678")]))
    accounts = [r for r in regions if r.kind == "account_number"]
    assert len(accounts) == 1 and accounts[0].bbox[1] < 200 / 842  # not the order number on its own line
    assert [r for r in regions if r.kind == "sort_code"]


# ---------------------------------------------------------------------------------------------------------------
# Frames: deskewed OCR boxes and the crop box
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("angle", [-4.6, -1.0, 2.6])
def test_unskew_box_inverts_the_deskew_rotation(angle: float) -> None:
    width, height = 400, 300
    original = Image.new("L", (width, height), 255)
    original.paste(0, (300, 50, 340, 62))  # a "word" near the top-right corner, where rotation moves it most
    deskewed = original.rotate(angle, resample=Image.Resampling.NEAREST, expand=False, fillcolor=255)
    ink = deskewed.point(lambda v: 255 if v < 128 else 0).getbbox()  # what OCR reports, in the deskewed frame
    assert ink is not None
    box = unskew_box(tuple(float(v) for v in ink), width, height, angle)  # type: ignore[arg-type]
    assert box[0] <= 301 and box[1] <= 51 and box[2] >= 339 and box[3] >= 61  # contains the word as printed
    assert box[2] - box[0] < 60 and box[3] - box[1] < 30  # and stays tight
    assert unskew_box((1.0, 2.0, 3.0, 4.0), width, height, 0.0) == (1.0, 2.0, 3.0, 4.0)


def test_ocr_boxes_are_reported_in_the_preview_frame() -> None:
    words = (Word("Sort", 1300, 200, 1380, 230, 0.95), Word("Code:", 1390, 200, 1480, 230, 0.95),
             Word("60-16-13", 1500, 200, 1640, 230, 0.95))
    page = PageText(0, 1654, 2339, words, "ocr", 0.95, skew=-3.0)
    field = extract([page]).fields[F.SORT_CODE]
    assert field.bbox == normalised_bbox((1500, 200, 1640, 230), 1654, 2339, skew=-3.0)
    assert field.bbox != normalised_bbox((1500, 200, 1640, 230), 1654, 2339)


def test_text_layer_frame_is_the_crop_box() -> None:
    """PDFium renders the CropBox: text-layer boxes must be relative to it, and text outside it is never shown."""
    import pypdfium2 as pdfium
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import RectangleObject
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(600, 800))
    c.setFont("Helvetica", 14)
    c.drawString(100, 650, "Sort Code: 60-16-13")
    c.drawString(100, 60, "IBAN: GB29 NWBK 6016 1331 9268 19")  # below the crop box: invisible in every viewer
    c.save()
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(buf.getvalue())))
    writer.pages[0].cropbox = RectangleObject((50, 100, 550, 750))
    out = io.BytesIO()
    writer.write(out)
    pdf = out.getvalue()
    layer = read_text_layer(pdf, max_pages=1, deadline=time.monotonic() + 30)
    page = layer.pages[0]
    assert (page.width, page.height) == (500.0, 650.0)
    assert [w.text for w in page.words] == ["Sort", "Code:", "60-16-13"]
    assert 0 in layer.hidden_text_pages and 0 not in layer.concealed  # hidden, and nothing on the preview to redact
    words = [normalised_bbox((w.x0, w.top, w.x1, w.bottom), page.width, page.height) for w in page.words]
    text_box = (words[0][0], min(b[1] for b in words), words[-1][2], max(b[3] for b in words))
    image = pdfium.PdfDocument(pdf)[0].render(scale=2).to_pil().convert("L")
    ink = image.point(lambda v: 255 if v < 128 else 0).getbbox()
    assert ink is not None
    ink_box = (ink[0] / image.width, ink[1] / image.height, ink[2] / image.width, ink[3] / image.height)
    assert abs(ink_box[0] - text_box[0]) < 0.01 and abs(ink_box[2] - text_box[2]) < 0.01
    assert text_box[1] - 0.005 <= ink_box[1] and ink_box[3] <= text_box[3] + 0.005


# ---------------------------------------------------------------------------------------------------------------
# The bound: merge, never drop
# ---------------------------------------------------------------------------------------------------------------


def _grid(page: int, kind: str, count: int) -> list[Region]:
    return [Region(page, kind, (0.01 * (k % 90), 0.0011 * k, 0.01 * (k % 90) + 0.005, 0.0011 * k + 0.0008))  # type: ignore[arg-type]
            for k in range(count)]


def test_regions_are_bounded_by_merging_never_by_dropping() -> None:
    raw = [*_grid(0, "phone", 400), *_grid(1, "phone", 300), *_grid(1, "sort_code", 20), *_grid(0, "email", 5)]
    out = finalise_regions(raw, page_count=2)
    assert len(out) <= MAX_SENSITIVE_REGIONS
    assert all(any(o.page == r.page and _inside(r.bbox, o.bbox, tol=0) for o in out) for r in raw)
    assert {(o.page, o.kind) for o in out} == {(0, "phone"), (1, "phone"), (1, "sort_code"), (0, "email")}
    per_page = finalise_regions(raw, page_count=2, cap=2)  # last level: one region per page
    assert [(o.page, o.kind) for o in per_page] == [(0, "phone"), (1, "bank_block")]
    assert all(any(o.page == r.page and _inside(r.bbox, o.bbox, tol=0) for o in per_page) for r in raw)
    with pytest.raises(ValueError):
        finalise_regions(raw, page_count=2, cap=1)
    assert MAX_SENSITIVE_REGIONS >= HARD_MAX_PAGES  # so the last level always fits in production
    limit = ExtractionResult.model_fields["sensitive_regions"].metadata
    assert any(getattr(m, "max_length", None) == MAX_SENSITIVE_REGIONS for m in limit)


def test_regions_are_cleaned_but_never_emptied() -> None:
    raw = [Region(0, "phone", (0.5, 0.5, 0.5, 0.6)), Region(0, "phone", (0.5, 0.5, 0.5, 0.6)),
           Region(3, "iban", (0.1, 0.1, 0.2, 0.2)), Region(0, "email", (0.99999, 0.2, 1.0, 0.2)),
           Region(0, "bank_block", (0.1, 0.1, 0.3, 0.3)), Region(0, "bank_block", (0.25, 0.25, 0.5, 0.5)),
           Region(0, "bank_block", (0.7, 0.7, 0.8, 0.8))]
    out = finalise_regions(raw, page_count=1)
    assert all(o.page == 0 for o in out)  # a page beyond the document is dropped (nothing to redact there)
    for region in out:
        x0, y0, x1, y1 = region.bbox
        assert 0.0 <= x0 < x1 <= 1.0 and 0.0 <= y0 < y1 <= 1.0
    phone = [o for o in out if o.kind == "phone"]
    assert len(phone) == 1 and _inside((0.5, 0.5, 0.5, 0.6), phone[0].bbox, tol=0)  # widened, de-duplicated
    email = next(o for o in out if o.kind == "email")
    assert email.bbox[2] == 1.0 and email.bbox[3] > email.bbox[1]  # widened inside the page at the corner
    blocks = sorted(o.bbox for o in out if o.kind == "bank_block")
    assert blocks == [(0.1, 0.1, 0.5, 0.5), (0.7, 0.7, 0.8, 0.8)]  # overlapping blocks are one block
