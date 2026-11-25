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

from .factory import make_spec, rasterise, render_invoice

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
