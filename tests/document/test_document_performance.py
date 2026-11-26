"""Timings against the system target (< 3 s per invoice). Reported via ``record_property`` and stdout.

Bounds asserted here only catch gross regressions (3-4x the target): CI runners are shared, run coverage and
other suites concurrently, and wall-clock time there is not the product's latency. ``docs/handoff/document.md``
records measured medians and worker CPU time.
"""

from __future__ import annotations

import statistics
import time

import pytest

from paycheck.document import analyse_document, ocr

from .factory import (
    BANK_IMAGE_LINES,
    DIGIT_GLYPHS,
    embedded_invoice,
    font_invoice,
    image_invoice,
    logo_image,
    lying_font,
    make_spec,
    plain_invoice,
    rasterise,
    render_invoice,
    searchable_scan,
    stamp_image,
    text_image,
    with_annotation,
)

TARGET_S = 3.0


def test_text_layer_end_to_end_latency(doc_settings, record_property) -> None:
    pdf = render_invoice(make_spec(11, include_all=True))
    analyse_document(pdf, settings=doc_settings)  # warm the page cache / worker-command probe
    samples = []
    for _ in range(5):
        started = time.monotonic()
        analyse_document(pdf, settings=doc_settings)
        samples.append(time.monotonic() - started)
    median = statistics.median(samples)
    record_property("text_layer_e2e_median_s", round(median, 3))
    print(f"\ntext-layer end-to-end (sandbox + visual check): median {median:.2f}s, max {max(samples):.2f}s")
    assert median < 3 * TARGET_S


def _drawn_variant(name: str) -> bytes:
    spec = make_spec(11, include_all=True)
    if name == "logo":  # the common benign case: a header logo on a text-layer invoice
        return stamp_image(render_invoice(spec), logo_image("ACME"), at=(470, 802), size=(90, 36))
    if name == "pasted-bank-details":  # bank details only in an image
        return image_invoice()
    if name == "annotation":  # bank details drawn by an annotation appearance
        return with_annotation(plain_invoice(), "/Circle")
    if name == "contested":  # new details in an image, genuine ones in the text layer: + 2 confirmation reads each
        return stamp_image(render_invoice(spec), text_image(BANK_IMAGE_LINES[:2]), at=(320, 60), size=(240, 40))
    return searchable_scan(render_invoice(spec))  # one page image under an invisible text layer: the whole page read


@pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")
@pytest.mark.parametrize("variant", ["logo", "pasted-bank-details", "annotation", "contested", "searchable-scan"])
def test_drawn_content_end_to_end_latency(doc_settings, record_property, variant: str) -> None:
    """Content drawn without a text layer is OCR'd (finding N4): images and annotation appearances only - a text-only
    page does no extra work (test_document_unaccounted.test_text_only_documents_do_no_region_work)."""
    pdf = _drawn_variant(variant)
    analyse_document(pdf, settings=doc_settings)  # warm-up
    samples = []
    for _ in range(3):
        started = time.monotonic()
        analyse_document(pdf, settings=doc_settings)
        samples.append(time.monotonic() - started)
    median = statistics.median(samples)
    record_property(f"drawn_{variant}_e2e_median_s", round(median, 3))
    print(f"\n{variant} end-to-end (sandbox, region detection + OCR): median {median:.2f}s, max {max(samples):.2f}s")
    assert median < 3 * TARGET_S


@pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")
@pytest.mark.parametrize("variant", ["embedded-fonts", "lying-font"])
def test_glyph_check_end_to_end_latency(doc_settings, record_property, variant: str) -> None:
    """Glyphs of fonts that cannot be vouched for are read back (finding R3-2). ``embedded-fonts`` is the real-world
    cost: a full invoice set in an embedded font, every line read at 120 DPI in one tesseract run. ``lying-font``
    adds the confirming reads and the page's re-read from its rendering. Invoices in the standard fonts are not read
    at all (test_document_glyphs.test_standard_fonts_are_vouched_for_without_reading)."""
    pytest.importorskip("fontTools")
    if variant == "embedded-fonts":
        pdf = embedded_invoice(make_spec(11, include_all=True))
    else:
        font = lying_font("LettersAsDigits", {chr(ord("A") + i): DIGIT_GLYPHS[i] for i in range(10)})
        pdf = font_invoice(font, (("Payment details:", "EA-EE-FF   BBCCDDEE"),))
    analyse_document(pdf, settings=doc_settings)  # warm-up
    samples = []
    for _ in range(3):
        started = time.monotonic()
        analyse_document(pdf, settings=doc_settings)
        samples.append(time.monotonic() - started)
    median = statistics.median(samples)
    record_property(f"glyphs_{variant}_e2e_median_s", round(median, 3))
    print(f"\n{variant} end-to-end (sandbox, glyph check): median {median:.2f}s, max {max(samples):.2f}s")
    assert median < 3 * TARGET_S


@pytest.mark.slow
@pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")
def test_ocr_page_latency(record_property) -> None:
    image = rasterise(render_invoice(make_spec(12, include_all=True)), dpi=200, angle=1.0, noise=10, seed=12)
    samples = []
    for _ in range(2):
        started = time.monotonic()
        ocr.ocr_page(image, index=0, deadline=time.monotonic() + 60)
        samples.append(time.monotonic() - started)
    best = min(samples)
    record_property("ocr_page_s", round(best, 3))
    print(f"\nOCR one noisy A4 page @200 DPI (deskew + denoise + tesseract): {best:.2f}s")
    assert best < 4 * TARGET_S
