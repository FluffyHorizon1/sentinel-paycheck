"""OCR path: scanned invoices (rasterised at 200 DPI, Gaussian noise + speckle, +/-1-1.2 degree rotation).

Kept deliberately small (two CPUs are shared by the whole team's test-suite): one accuracy suite of ten
scans run in-process, one scanned PDF through the real sandbox, and unit tests for deskew/denoise.
"""

from __future__ import annotations

import time

import pytest
from PIL import Image

from paycheck.contracts import BANK_FIELDS, FieldName
from paycheck.document import analyse_document, ocr
from paycheck.document.extract import extract

from .factory import image_only_pdf, make_spec, rasterise, render_invoice

F = FieldName
OCR_BANK_TARGET = 0.90
pytestmark = pytest.mark.skipif(not ocr.available(), reason="tesseract not installed")


@pytest.fixture(scope="module")
def scans() -> list[tuple[object, Image.Image]]:
    out = []
    for seed in range(100, 110):
        spec = make_spec(seed)
        angle = -1.2 if seed % 2 else 1.0
        out.append((spec, rasterise(render_invoice(spec), dpi=200, angle=angle, noise=10, seed=seed)))
    return out


@pytest.mark.slow
def test_ocr_accuracy_on_noisy_rotated_scans(scans, record_property) -> None:
    bank_total = bank_ok = total = ok = 0
    timings = []
    misses = []
    for spec, image in scans:
        started = time.monotonic()
        page, _ = ocr.ocr_page(image, index=0, deadline=time.monotonic() + 60)
        result = extract([page])
        timings.append(time.monotonic() - started)
        for name, expected in spec.truth.items():  # type: ignore[attr-defined]
            got = result.fields.get(name)
            hit = got is not None and got.value == expected
            total += 1
            ok += hit
            if name in BANK_FIELDS:
                bank_total += 1
                bank_ok += hit
            if not hit:
                misses.append((spec.seed, name.value, got.value if got else None, got.confidence if got else None))  # type: ignore[attr-defined]
            elif name in BANK_FIELDS:
                assert got is not None and got.source == "ocr"
    bank_accuracy, accuracy = bank_ok / bank_total, ok / total
    record_property("ocr_bank_accuracy", round(bank_accuracy, 4))
    record_property("ocr_all_accuracy", round(accuracy, 4))
    print(f"\nOCR @200dpi: bank {bank_ok}/{bank_total} = {bank_accuracy:.3f}; all {ok}/{total} = {accuracy:.3f}; "
          f"median {sorted(timings)[len(timings) // 2]:.2f}s/page; misses={misses}")
    assert bank_accuracy >= OCR_BANK_TARGET


@pytest.mark.slow
def test_wrong_ocr_reads_carry_low_confidence(scans) -> None:
    """Calibration sanity: wrong bank-field reads must on average be far less confident than right ones."""
    right, wrong = [], []
    for spec, image in scans[:6]:
        page, _ = ocr.ocr_page(image, index=0, deadline=time.monotonic() + 60)
        result = extract([page])
        for name in BANK_FIELDS & set(result.fields):
            target = right if spec.truth.get(name) == result.fields[name].value else wrong  # type: ignore[attr-defined]
            target.append(result.fields[name].confidence)
    assert right and min(right) > 0.5
    if wrong:
        assert sum(wrong) / len(wrong) < sum(right) / len(right)


def test_deskew_recovers_small_rotations() -> None:
    spec = make_spec(5, include_all=True)
    base = rasterise(render_invoice(spec), dpi=100)
    for angle in (-2.0, 1.4):
        rotated = base.rotate(angle, resample=Image.Resampling.BICUBIC, expand=False, fillcolor=255)
        assert ocr.estimate_skew(rotated) == pytest.approx(-angle, abs=0.3)


def test_denoise_only_runs_on_noisy_images() -> None:
    spec = make_spec(6)
    clean = rasterise(render_invoice(spec), dpi=100)
    noisy = rasterise(render_invoice(spec), dpi=100, noise=10, seed=1)
    assert not ocr.is_noisy(clean) and ocr.is_noisy(noisy)
    assert ocr.denoise(clean) is clean


@pytest.mark.slow
def test_scanned_pdf_end_to_end(doc_settings) -> None:
    spec = make_spec(9, include_all=True)
    pdf = image_only_pdf(rasterise(render_invoice(spec), dpi=200, angle=0.7, noise=6, seed=9))
    extraction = analyse_document(pdf, settings=doc_settings).extraction
    assert extraction.ocr_used and extraction.text_chars > 200
    assert extraction.triage is not None and extraction.triage.producer == "Fictional Scan Station 2"
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
        assert extraction.fields[name].value == spec.truth[name]
        assert extraction.fields[name].source == "ocr"
    assert extraction.iban_consistent is True


def test_uploads_are_flattened_before_ocr() -> None:
    from paycheck.document.worker import flatten

    assert flatten(Image.new("I;16", (4, 4), 65535)).getpixel((0, 0)) == (255, 255, 255)  # not clipped to garbage
    assert flatten(Image.new("RGBA", (4, 4), (0, 0, 0, 0))).getpixel((0, 0)) == (255, 255, 255)  # transparent -> paper
    assert flatten(Image.new("LA", (4, 4), (0, 255))).getpixel((0, 0)) == (0, 0, 0)  # opaque ink stays ink


@pytest.mark.slow
def test_rotated_page_is_read_from_its_rendering(doc_settings) -> None:
    """Content drawn sideways + /Rotate 90 (how many scanners store landscape captures): pdfminer's coordinates
    are unrotated, so the worker OCRs PDFium's upright rendering instead of trusting the text layer."""
    import io

    from pypdf import PdfReader, PdfWriter

    spec = make_spec(3, include_all=True)
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(render_invoice(spec))))
    page = writer.pages[0]
    page.rotate(-90)
    page.transfer_rotation_to_content()
    page.rotate(90)
    out = io.BytesIO()
    writer.write(out)
    extraction = analyse_document(out.getvalue(), settings=doc_settings).extraction
    assert "rotated-pages-ocr" in extraction.warnings and extraction.ocr_used
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT):
        assert extraction.fields[name].value == spec.truth[name]
