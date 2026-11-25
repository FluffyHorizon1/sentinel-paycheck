"""Field extraction over text-layer words: accuracy suite, label resolution and the confidence model.

These tests call the in-sandbox modules directly on generated (trusted) documents for speed; the end-to-end
path through the real sandbox is covered in ``test_document_sandbox.py``.
"""

from __future__ import annotations

import io
import time
from collections import Counter

import pytest

from paycheck.contracts import BANK_FIELDS, FieldName
from paycheck.document.extract import Candidate, extract, label_hits, select
from paycheck.document.layout import PageText, Word, build_lines, normalise_word
from paycheck.document.textlayer import read_text_layer

from .factory import AMOUNT_FORMATS, DATE_FORMATS, FIELD_LABELS, LAYOUTS, SORT_FORMATS, make_spec, render_invoice

F = FieldName
TEXT_LAYER_TARGET = 0.98


def _words(pdf: bytes) -> list[PageText]:
    return read_text_layer(pdf, max_pages=5, deadline=time.monotonic() + 30).pages


def _page(lines: list[tuple[float, str]], *, size: float = 10.0) -> PageText:
    """A synthetic text-layer page: each entry is (top, "text with  double-space  column gaps")."""
    words: list[Word] = []
    for top, text in lines:
        x = 50.0
        for column in text.split("  "):
            for token in column.split(" "):
                if token:
                    width = 5.5 * len(token)
                    words.append(Word(token, x, top, x + width, top + size))
                    x += width + 2.8
            x += 60
    return PageText(index=0, width=595.0, height=842.0, words=tuple(words), source="text-layer")


# ---------------------------------------------------------------------------------------------------------------
# Accuracy suite (target >= 98 % exact field match on text-layer documents)
# ---------------------------------------------------------------------------------------------------------------


def test_corpus_covers_every_label_variant_and_format(text_corpus) -> None:
    used = {
        name: {spec.labels[name].rstrip(":").lower() for spec, _ in text_corpus if name in spec.printed} for name in FIELD_LABELS
    }
    for name, variants in FIELD_LABELS.items():
        assert {v.lower() for v in variants} <= used[name], f"{name.value}: missing label variants"
    assert {s.date_format for s, _ in text_corpus} == set(DATE_FORMATS)
    assert {s.amount_format for s, _ in text_corpus} == set(AMOUNT_FORMATS)
    assert {s.sort_format for s, _ in text_corpus} == set(SORT_FORMATS)
    assert {s.layout for s, _ in text_corpus} == set(LAYOUTS)


def test_text_layer_accuracy(text_corpus, record_property) -> None:
    total = correct = 0
    bank_total = bank_correct = 0
    misses: list[str] = []
    per_field: Counter[str] = Counter()
    for spec, pdf in text_corpus:
        result = extract(_words(pdf))
        for name, expected in spec.truth.items():
            got = result.fields.get(name)
            ok = got is not None and got.value == expected
            total += 1
            correct += ok
            if name in BANK_FIELDS:
                bank_total += 1
                bank_correct += ok
            if not ok:
                per_field[name.value] += 1
                misses.append(f"seed={spec.seed} {name.value} printed={spec.printed[name]!r} got={got.value if got else None!r}")
    accuracy = correct / total
    record_property("text_layer_accuracy", round(accuracy, 4))
    print(f"\ntext-layer exact-match accuracy {correct}/{total} = {accuracy:.4f}; bank {bank_correct}/{bank_total}")
    assert accuracy >= TEXT_LAYER_TARGET, misses[:20]
    assert bank_correct == bank_total, misses


def test_supplier_name_and_phone_list(text_corpus) -> None:
    names = phones = phone_docs = 0
    for spec, pdf in text_corpus[:24]:
        result = extract(_words(pdf))
        names += result.fields.get(F.SUPPLIER_NAME) is not None and result.fields[F.SUPPLIER_NAME].value == spec.supplier
        if F.PHONE in spec.truth:
            phone_docs += 1
            phones += result.phone_numbers == (spec.truth[F.PHONE],)
        assert result.fields[F.SUPPLIER_NAME].confidence <= 0.35  # heuristic: deliberately low
    assert names >= 22 and phones == phone_docs


def test_document_level_checks(sample_invoice) -> None:
    _, pdf = sample_invoice
    result = extract(_words(pdf))
    assert result.iban_consistent is True
    assert result.vat_checksum_valid is True
    assert result.fields[F.CURRENCY].value == "GBP"
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
        field = result.fields[name]
        assert field.source == "text-layer" and field.page == 0
        assert field.bbox is not None and 0 <= field.bbox[0] < field.bbox[2] <= 1 and 0 <= field.bbox[1] < field.bbox[3] <= 1
        assert "iban-corroborated" in (field.validation_detail or "")


# ---------------------------------------------------------------------------------------------------------------
# Label resolution
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Due Date: 01/05/2025", [F.DUE_DATE]),
        ("Invoice Date: 01/04/2025", [F.INVOICE_DATE]),
        ("Date: 01/04/2025", [F.INVOICE_DATE]),
        ("Sub Total: 100.00", [None]),
        ("VAT @ 20%: 20.00", [None]),
        ("Total VAT 20.00", [None]),
        ("Total Due: 120.00", [F.TOTAL_AMOUNT]),
        ("Total (GBP) 120.00", [F.TOTAL_AMOUNT]),
        ("Invoice #123", [F.INVOICE_NUMBER]),
        ("Telford Road", []),
        ("Sort Code: 60-16-13 Account No: 31926819", [F.SORT_CODE, F.ACCOUNT_NUMBER]),
        ("VAT Reg No: GB980780684 Company No: 08123456", [F.VAT_NUMBER, F.COMPANY_NUMBER]),
        ("Account Name: ACME LTD", [F.ACCOUNT_NAME]),
        ("Beneficiary Bank: Example Bank", [None]),
        ("Registered in England and Wales No. 08123456", [F.COMPANY_NUMBER]),
        ("Customer Ref: 4500012345", [None]),
        ("AIC No 31926819", [F.ACCOUNT_NUMBER]),  # OCR'd "A/C No"
    ],
)
def test_longest_label_wins_and_blockers_block(text: str, expected: list[FieldName | None]) -> None:
    assert [hit.spec.field for hit in label_hits(text)] == expected


def test_value_below_label_and_right_column() -> None:
    page = _page(
        [
            (100, "Invoice Number  Invoice Date"),
            (114, "ACM-1043  01/04/2025"),
            (200, "Sort Code  60 16 13"),
            (220, "Account Name:  ACME OFFICE SUPPLIES LTD  Example Bank PLC"),
        ]
    )
    result = extract([page])
    assert result.fields[F.INVOICE_NUMBER].value == "ACM-1043"
    assert result.fields[F.INVOICE_DATE].value == "2025-04-01"
    assert result.fields[F.SORT_CODE].value == "601613"
    assert result.fields[F.ACCOUNT_NAME].value == "ACME OFFICE SUPPLIES LTD"


def test_line_item_total_column_does_not_beat_summary_total() -> None:
    page = _page(
        [
            (100, "Description  Qty  Total"),
            (114, "Paper  1  \u00a3500.00"),
            (128, "Toner  1  \u00a3593.75"),
            (160, "TOTAL  \u00a31,312.50"),
        ]
    )
    result = extract([page])
    assert result.fields[F.TOTAL_AMOUNT].value == "131250"


# ---------------------------------------------------------------------------------------------------------------
# Confidence model
# ---------------------------------------------------------------------------------------------------------------


def _candidate(value: str, score_strength: float, *, source: str = "text-layer", validation: str = "valid") -> Candidate:
    return Candidate(F.SORT_CODE, value, value, validation, None, False, None, 0, (0, 0, 1, 1), 595, 842, source,  # type: ignore[arg-type]
                     score_strength, 1.0, 1.0, "right", (0, 0.0, 0.0))


def test_ambiguity_penalty() -> None:
    lone = select(F.SORT_CODE, [_candidate("601613", 1.0)])
    agreeing = select(F.SORT_CODE, [_candidate("601613", 1.0), _candidate("601613", 0.9)])
    weak_dissent = select(F.SORT_CODE, [_candidate("601613", 1.0), _candidate("200000", 0.2)])
    strong_dissent = select(F.SORT_CODE, [_candidate("601613", 1.0), _candidate("200000", 1.0)])
    assert lone and agreeing and weak_dissent and strong_dissent
    assert lone.confidence == agreeing.confidence == 1.0
    assert weak_dissent.confidence == pytest.approx(0.9)
    assert strong_dissent.confidence == pytest.approx(0.5)
    assert [c.value for c in strong_dissent.alternatives] == ["200000"]


def test_validation_factor_depends_on_source() -> None:
    text_invalid = _candidate("GB28NWBK60161331926819", 1.0, validation="invalid")
    ocr_invalid = _candidate("GB28NWBK60161331926819", 1.0, source="ocr", validation="invalid")
    assert text_invalid.score == pytest.approx(0.85)  # printed that way: keep, but below a valid reading
    assert ocr_invalid.score == pytest.approx(0.45)  # probably a misread


def test_iban_inconsistent_with_printed_sort_code() -> None:
    page = _page([(100, "Sort Code: 20-00-00"), (114, "Account No: 55779911"), (128, "IBAN: GB29 NWBK 6016 1331 9268 19")])
    result = extract([page])
    assert result.iban_consistent is False
    assert "iban-corroborated" not in (result.fields[F.SORT_CODE].validation_detail or "")


def test_invalid_vat_is_reported() -> None:
    result = extract([_page([(100, "VAT Reg No: GB 980 7806 85")])])
    assert result.vat_checksum_valid is False
    assert result.fields[F.VAT_NUMBER].validation == "invalid"


def test_missing_bank_details_warn() -> None:
    result = extract([_page([(100, "Invoice No: ACM-1"), (114, "Total Due: 10.00")])])
    assert "no-bank-details-found" in result.warnings


def test_due_date_before_invoice_date_lowers_confidence() -> None:
    result = extract([_page([(100, "Invoice Date: 10/04/2025"), (114, "Due Date: 01/04/2025")])])
    assert "due-date-before-invoice-date" in result.warnings
    assert result.fields[F.DUE_DATE].confidence < 0.8


def test_phone_list_ignores_bank_digits() -> None:
    page = _page([(100, "Sort Code: 04-00-04  Account No: 01234567"), (114, "Tel: 01632 960123  Fax: 020 7946 0999")])
    result = extract([page])
    assert result.phone_numbers == ("+441632960123", "+442079460999")
    assert result.fields[F.PHONE].value == "+441632960123"


# ---------------------------------------------------------------------------------------------------------------
# Text normalisation and hidden text
# ---------------------------------------------------------------------------------------------------------------


def test_normalisation_removes_invisible_characters_and_reports_them() -> None:
    text, had_format, mixed = normalise_word("60\u200b-16\u201313\u202e")
    assert text == "60-16-13" and had_format and not mixed
    text, _, mixed = normalise_word("\u0410CME")  # Cyrillic A + Latin CME
    assert mixed
    text, _, _ = normalise_word("\uff16\uff10")  # full-width digits
    assert text == "60"


def test_hidden_text_is_dropped_and_the_page_flagged() -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica", 10)
    c.drawString(72, 800, "Sort Code: 60-16-13")
    c.setFillColorRGB(1, 1, 1)
    c.drawString(72, 780, "Sort Code: 20-00-00")  # white on white
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 0.5)
    c.drawString(72, 760, "Account No: 99999999")  # 0.5 pt
    c.save()
    layer = read_text_layer(buf.getvalue(), max_pages=1, deadline=time.monotonic() + 10)
    assert layer.hidden_text_pages == {0} and layer.hidden_chars >= 8
    texts = " ".join(w.text for w in layer.pages[0].words)
    assert "20-00-00" not in texts and "99999999" not in texts and "60-16-13" in texts


def test_lines_cluster_by_baseline() -> None:
    words = (
        Word("c", 200, 101.5, 210, 111.5),  # slightly lower baseline, far right: same line
        Word("a", 50, 100, 60, 110),
        Word("b", 70, 100, 80, 110),
        Word("d", 50, 130, 60, 140),
        Word("BIG", 300, 96, 360, 126),  # a tall word must not chain the two lines together
    )
    lines = build_lines(PageText(0, 595, 842, words, "text-layer"))
    assert [ln.text for ln in lines][:2] == ["a b c BIG", "d"] or [ln.text for ln in lines] == ["a b c", "BIG", "d"]
    assert "d" not in lines[0].text


def test_overprinted_values_become_competing_candidates() -> None:
    from paycheck.document.extract import find_candidates

    words = (
        Word("Sort", 50, 100, 70, 110), Word("Code:", 73, 100, 100, 110),
        Word("15-10-17", 120, 100, 160, 110), Word("20-00-00", 120, 100, 162, 110),  # drawn on top of each other
    )
    found = find_candidates([PageText(0, 595, 842, words, "text-layer")])
    assert found.overprinted
    assert {c.value for c in found.candidates[F.SORT_CODE]} == {"151017", "200000"}


def test_layouts_render_for_every_template() -> None:
    for layout in LAYOUTS:
        spec = make_spec(1, layout=layout, include_all=True)
        result = extract(_words(render_invoice(spec)))
        assert all(result.fields[name].value == value for name, value in spec.truth.items()), layout


# ---------------------------------------------------------------------------------------------------------------
# Visibility model (content order): occlusion and contrast
# ---------------------------------------------------------------------------------------------------------------


def _char(text: str, x: float, top: float, colour=(0.0,), size: float = 10.0) -> dict:
    return {"object_type": "char", "text": text, "x0": x, "x1": x + 6, "top": top, "bottom": top + size, "size": size,
            "non_stroking_color": colour, "upright": True, "doctop": top}


def _rect(x0: float, top: float, x1: float, bottom: float, colour=(1.0, 1.0, 1.0)) -> dict:
    return {"object_type": "rect", "x0": x0, "top": top, "x1": x1, "bottom": bottom, "fill": True, "non_stroking_color": colour}


def test_glyphs_under_a_later_white_box_are_occluded_but_retyped_text_survives() -> None:
    from paycheck.document.textlayer import visible_chars

    objects = [_char("1", 100, 100), _char("2", 106, 100), _rect(98, 97, 115, 112), _char("9", 100.8, 100.5)]
    verdict = visible_chars(objects, 595, 842)
    assert [c["text"] for c in verdict.visible] == ["9"]
    assert verdict.occluded == 2 and verdict.hidden == 0


def test_contrast_is_judged_against_the_background_painted_before() -> None:
    from paycheck.document.textlayer import visible_chars

    band = _rect(0, 0, 595, 60, colour=(0.1, 0.2, 0.5))  # dark header band painted first
    objects = [band, _char("A", 40, 20, colour=(1.0, 1.0, 1.0)),  # white on dark: visible
               _char("B", 40, 200, colour=(1.0, 1.0, 1.0)),  # white on white paper: hidden
               _char("C", 40, 300, colour=(0.0, 0.0, 0.0, 0.0))]  # CMYK no ink: hidden
    verdict = visible_chars(objects, 595, 842)
    assert [c["text"] for c in verdict.visible] == ["A"] and verdict.hidden == 2


def test_glyphs_under_a_later_image_mark_the_page_for_ocr() -> None:
    from paycheck.document.textlayer import visible_chars

    image = {"object_type": "image", "x0": 90, "top": 90, "x1": 200, "bottom": 120}
    masked = dict(image, x0=300, x1=400, imagemask=True)
    verdict = visible_chars([_char("1", 100, 100), _char("2", 310, 100), image, masked], 595, 842)
    assert verdict.hidden == 1 and [c["text"] for c in verdict.visible] == ["2"]


def test_white_on_dark_header_is_extracted_as_text() -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFillColorRGB(0.1, 0.25, 0.45)
    c.rect(0, 780, 595, 62, stroke=0, fill=1)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(40, 800, "Oakhaven Shredding Services Ltd")
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 10)
    c.drawString(40, 700, "Sort Code: 60-16-13")
    c.save()
    layer = read_text_layer(buf.getvalue(), max_pages=1, deadline=time.monotonic() + 10)
    assert layer.hidden_text_pages == set() and layer.occluded_pages == set()
    assert "Oakhaven" in " ".join(w.text for w in layer.pages[0].words)


def test_incremental_white_out_and_retype_is_read_as_the_visible_values() -> None:
    from .factory import incremental_overlay

    spec = make_spec(21, include_all=True)
    positions: dict = {}
    pdf = render_invoice(spec, positions_out=positions)
    edits = []
    for name, new in ((F.SORT_CODE, "20-00-00"), (F.ACCOUNT_NUMBER, "55779911"), (F.ACCOUNT_NAME, "JOANNA NICHOLLS")):
        x, y, width, size = positions[name]
        edits.append((x, y, width, size, new))
    layer = read_text_layer(incremental_overlay(pdf, edits), max_pages=2, deadline=time.monotonic() + 10)
    assert layer.occluded_pages == {0} and layer.hidden_text_pages == set()
    result = extract(layer.pages)
    assert result.fields[F.SORT_CODE].value == "200000"
    assert result.fields[F.ACCOUNT_NUMBER].value == "55779911"
    assert result.fields[F.ACCOUNT_NAME].value == "JOANNA NICHOLLS"  # not "OLD JOANNA NAME NICHOLLS" interleaved
    assert result.iban_consistent is False  # the untouched IBAN still carries the genuine account


def test_hidden_punctuation_is_dropped_without_flagging_the_page() -> None:
    """A decorative separator overflowing the page edge (two genuine corpus invoices) is not tampering."""
    from paycheck.document.textlayer import visible_chars

    objects = [_char("=", 590 + 7 * i, 80) for i in range(12)] + [_char("A", 40, 80)]
    verdict = visible_chars(objects, 595, 842)
    assert verdict.hidden == 0 and [c["text"] for c in verdict.visible] == ["=", "A"]  # x0=590 is still on the page
    off_page_digit = visible_chars([_char("7", 600, 80)], 595, 842)
    assert off_page_digit.hidden == 1 and not off_page_digit.visible


def test_ocr_word_overlaps_are_not_overprinting() -> None:
    from paycheck.document.extract import find_candidates

    words = (Word("Sort", 50, 100, 70, 110, 0.9), Word("Code:", 73, 100, 100, 110, 0.9),
             Word("15-10-17", 120, 100, 160, 110, 0.9), Word("15-10-1", 121, 100, 158, 110, 0.4))
    found = find_candidates([PageText(0, 595, 842, words, "ocr")])
    assert not found.overprinted


def test_ocr_speck_token_between_label_and_value_is_skipped() -> None:
    def page(source: str) -> PageText:
        words = (Word("Payment", 50, 100, 95, 112, 0.95), Word("Due:", 98, 100, 120, 112, 0.95),
                 Word("2", 126, 100, 131, 112, 0.5), Word("30/05/2025", 136, 100, 200, 112, 0.95))
        return PageText(0, 1654, 2339, words, source)  # type: ignore[arg-type]

    assert extract([page("ocr")]).fields[F.DUE_DATE].value == "2025-05-30"
    assert F.DUE_DATE not in extract([page("text-layer")]).fields  # exact text layers are never second-guessed


def test_iban_visual_tolerance_is_one_edit_and_iban_only() -> None:
    from paycheck.document.visual import _edit_distance_at_most_one, _same

    assert _edit_distance_at_most_one("GBO07QRTZ04068084781118", "GB07QRTZ04068084781118")  # OCR inserted "O"
    assert not _edit_distance_at_most_one("GB08QRTZ04068084781119", "GB07QRTZ04068084781118")
    iban = Candidate(F.IBAN, "GB07QRTZ04068084781118", "GB07 QRTZ 0406 8084 7811 18", "valid", None, False, None, 0,
                     (0, 0, 1, 1), 595, 842, "text-layer", 1.0, 1.0, 1.0, "right", (0, 0.0, 0.0))
    assert _same(F.IBAN, iban, "GBO07 QRTZ 0406 8084 7811 18")
    account = Candidate(F.ACCOUNT_NUMBER, "31926819", "31926819", "valid", None, False, None, 0, (0, 0, 1, 1), 595, 842,
                        "text-layer", 1.0, 1.0, 1.0, "right", (0, 0.0, 0.0))
    assert not _same(F.ACCOUNT_NUMBER, account, "31926818")  # one digit is another account: never tolerated


def test_unconfirmed_fields_are_not_lifted_by_corroboration() -> None:
    from dataclasses import replace as dc_replace

    from paycheck.document.extract import Selection, apply_corroboration

    def sel(name: FieldName, value: str, visual: str = "verified") -> Selection:
        cand = Candidate(name, value, value, "valid", None, False, None, 0, (0, 0, 1, 1), 595, 842, "text-layer", 1.0, 1.0,
                         1.0, "right", (0, 0.0, 0.0))
        return Selection(best=cand, confidence=0.8, visual=visual)  # type: ignore[arg-type]

    selections = {F.SORT_CODE: sel(F.SORT_CODE, "601613"), F.ACCOUNT_NUMBER: sel(F.ACCOUNT_NUMBER, "31926819"),
                  F.IBAN: dc_replace(sel(F.IBAN, "GB29NWBK60161331926819", "unconfirmed"), confidence=0.3)}
    out, consistent = apply_corroboration(selections)
    assert consistent is True
    assert out[F.IBAN].confidence == 0.3 and out[F.SORT_CODE].confidence == pytest.approx(0.9)
