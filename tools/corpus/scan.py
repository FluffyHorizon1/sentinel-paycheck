"""Scanned / photographed invoices for the OCR path.

The genuine PDF is rasterised with PDFium at 200 DPI (``paycheck.config.Settings.ocr_dpi``), converted to
greyscale and degraded the way office scanners and phone captures degrade documents: a small skew
(|angle| between 0.3 and 1.5 degrees), mild Gaussian blur, paper tint, and either sensor noise (JPEG) or dust
speckle with 4-bit greyscale quantisation (PNG, as MFP "text" modes produce). Image-only PDFs embed the JPEG
unchanged (DCTDecode) at 200 DPI, so rendering them at 200 DPI is pixel-aligned. Parameters were chosen so that
tesseract 5 still reads the printed identifiers; ``python -m tools.corpus.validate --ocr N`` measures it.
"""

from __future__ import annotations

import hashlib
import io
import random
from dataclasses import dataclass
from datetime import datetime

import numpy as np
import pypdfium2 as pdfium
from PIL import Image, ImageFilter
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas

from tools.corpus.common import OCR_DPI, pdf_date
from tools.corpus.invoice_pdf import neutralise_header


@dataclass(frozen=True)
class ScanResult:
    data: bytes
    media_type: str
    extension: str
    angle: float
    blur: float
    noise: str


def _rasterise(pdf: bytes, page_index: int = 0) -> Image.Image:
    document = pdfium.PdfDocument(pdf)
    try:
        page = document[page_index]
        bitmap = page.render(scale=OCR_DPI / 72.0, grayscale=True)
        image = bitmap.to_pil().convert("L")
        page.close()
    finally:
        document.close()
    return image


def _degrade(image: Image.Image, rng: random.Random, mode: str) -> tuple[Image.Image, float, float]:
    angle = rng.uniform(0.3, 1.5) * rng.choice((-1, 1))
    paper = rng.randint(236, 250)
    image = image.rotate(angle, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=255)
    blur = rng.uniform(0.35, 0.75)
    image = image.filter(ImageFilter.GaussianBlur(blur))
    np_rng = np.random.default_rng(rng.getrandbits(64))
    arr = np.asarray(image, dtype=np.float64)
    arr = arr * (paper / 255.0)  # paper tint: white becomes light grey
    if mode == "jpeg":
        arr += np_rng.normal(0.0, rng.uniform(2.5, 5.0), arr.shape)
    else:
        speckle = np_rng.random(arr.shape) < rng.uniform(0.0004, 0.0012)
        arr[speckle] = np_rng.integers(40, 160, int(speckle.sum()))
        arr = np.floor(arr / 16.0) * 16.0 + 8.0  # 4-bit greyscale quantisation
    arr = np.clip(arr, 0, 255).astype(np.uint8)
    return Image.fromarray(arr, "L"), angle, blur


def scan_document(pdf: bytes, kind: str, rng: random.Random, *, producer: str = "", creator: str = "",
                  created: datetime | None = None, doc_key: str = "") -> ScanResult:
    """Turn a rendered invoice into a ``png``, ``jpeg`` or image-only ``pdf`` scan (page 1 only for images)."""
    if kind == "png":
        image, angle, blur = _degrade(_rasterise(pdf), rng, "png")
        buf = io.BytesIO()
        image.save(buf, "PNG", optimize=True, dpi=(OCR_DPI, OCR_DPI))
        return ScanResult(buf.getvalue(), "image/png", "png", angle, blur, "speckle+4bit")
    if kind == "jpeg":
        image, angle, blur = _degrade(_rasterise(pdf), rng, "jpeg")
        buf = io.BytesIO()
        image.save(buf, "JPEG", quality=rng.randint(72, 84), dpi=(OCR_DPI, OCR_DPI), optimize=False)
        return ScanResult(buf.getvalue(), "image/jpeg", "jpg", angle, blur, "gaussian")
    if kind != "pdf":
        raise ValueError(f"unknown scan kind {kind!r}")
    counter = pdfium.PdfDocument(pdf)
    pages = len(counter)
    counter.close()
    buffer = io.BytesIO()
    canvas = Canvas(buffer, pagesize=A4, invariant=1, pageCompression=1)
    canvas.setProducer(producer)
    canvas.setCreator(creator)
    canvas.setTitle("Scanned Document")
    canvas.setAuthor("")
    canvas.setSubject("")
    stamp = pdf_date(created) if created else "D:20000101000000+00'00'"
    canvas.setDateFormatter(lambda *_: stamp)
    angle = blur = 0.0
    for index in range(pages):
        image, angle, blur = _degrade(_rasterise(pdf, index), rng, "jpeg")
        jpeg = io.BytesIO()
        image.save(jpeg, "JPEG", quality=rng.randint(70, 80), dpi=(OCR_DPI, OCR_DPI))
        canvas.drawImage(ImageReader(io.BytesIO(jpeg.getvalue())), 0, 0, width=A4[0], height=A4[1])
        canvas.showPage()
    digest = hashlib.sha256(doc_key.encode("utf-8")).hexdigest()[:32].encode("ascii")
    canvas._doc._ID = b"\n[<" + digest + b"><" + digest + b">]\n"
    canvas.save()
    return ScanResult(neutralise_header(buffer.getvalue()), "application/pdf", "pdf", angle, blur, "gaussian")
