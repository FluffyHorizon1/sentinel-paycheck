"""Sandboxed document worker - the only code that parses untrusted document bytes.

Run as ``python -I -m paycheck.document.worker`` by :mod:`paycheck.document.sandbox` (never by hand): it reads one
length-prefixed request from stdin (:func:`~paycheck.document.protocol.decode_worker_request`), writes one JSON
document to stdout and reports failures only through its exit status (:class:`~paycheck.document.protocol.WorkerExit`).

Before touching the document the worker *attests its own sandbox* (:func:`self_check`): the parent states what
it applied (unprivileged uid, ``no_new_privs``, address-space limit) and the worker refuses to parse if any of
it is missing - so a regression in the parent's ``preexec_fn`` fails closed instead of silently parsing
untrusted input unconfined. Network-namespace isolation is best effort; its absence is reported as a warning.

Stdout hygiene: fd 1 is duplicated to a private descriptor and then pointed at stderr, so stray output from
any library (Python ``print`` or C ``printf`` in PDFium/tesseract) can never corrupt or inject into the JSON
result. Library warnings and logging are silenced because their messages may quote document content.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import logging
import os
import resource
import statistics
import sys
import time
import warnings
from typing import Any

from paycheck.document.limits import (
    IMAGE_MAX_PIXELS,
    IMAGES_TOTAL_MAX_BYTES,
    MAX_PHONE_NUMBERS,
    MAX_RISK_FLAGS,
    MAX_WARNINGS,
    MAX_WORKER_OUTPUT_BYTES,
    MIN_TEXT_CHARS_PER_PAGE,
    OCR_MAX_RENDER_PIXELS,
    PREVIEW_TOTAL_MAX_BYTES,
    TRIAGE_MAX_STREAM_DECOMPRESSED,
)
from paycheck.document.pillow_limits import install_pillow_limits
from paycheck.document.protocol import (
    OUTPUT_PROTOCOL,
    PARSER_VERSION,
    ProtocolError,
    WorkerExit,
    WorkerRequest,
    decode_worker_request,
)

PR_GET_NO_NEW_PRIVS = 39


class WorkerError(Exception):
    def __init__(self, code: WorkerExit) -> None:
        super().__init__(code.name)
        self.code = code


# ---------------------------------------------------------------------------------------------------------------
# Process hygiene and self-attestation
# ---------------------------------------------------------------------------------------------------------------


def isolate_stdout() -> int:
    """Return a private fd for the result; route fd 1 (and so every stray write) to stderr."""
    result_fd = os.dup(1)
    os.set_inheritable(result_fd, False)
    os.dup2(2, 1)
    return result_fd


def quiet_libraries() -> None:
    """Silence library diagnostics (they can quote document content) and harden parser limits.

    ``pandas``/``numpy`` are blocked from import (``sys.modules[name] = None`` makes ``import`` raise
    ``ModuleNotFoundError``, a documented import-system rule): pytesseract would otherwise import pandas eagerly
    (~200 ms and a large native attack surface) although the worker never needs either.
    """
    warnings.simplefilter("ignore")
    logging.disable(logging.CRITICAL)
    for blocked in ("pandas", "numpy"):
        if blocked not in sys.modules:
            sys.modules[blocked] = None  # type: ignore[assignment]
    # CVE-2026-137940: no Pillow release is fixed. Refuse TIFF and ImageMath before any upload is decoded.
    install_pillow_limits()
    import pypdf

    # pypdf 7 removed the module-level cap constants: assigning them makes PdfReader
    # raise (apply_legacy_configuration), which the object walk reports as
    # object-walk-incomplete on every document. Use the Configuration API instead.
    pypdf.overwrite_configuration(
        zlib_maximum_output_length=TRIAGE_MAX_STREAM_DECOMPRESSED,
        lzw_maximum_output_length=TRIAGE_MAX_STREAM_DECOMPRESSED,
        run_length_maximum_output_length=TRIAGE_MAX_STREAM_DECOMPRESSED,
        maximum_declared_stream_length=TRIAGE_MAX_STREAM_DECOMPRESSED,
        jbig2dec_binary=None,  # never spawn the external jbig2dec decoder
    )


def _no_new_privs() -> int | None:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
    except (OSError, AttributeError):
        return None
    prctl.restype = ctypes.c_int
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    return int(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0))


def self_check(request: WorkerRequest) -> str | None:
    """Return a reason string if the sandbox the parent promised is not in place (then refuse to parse)."""
    if request.expect_unprivileged and 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid()):
        return "privileged"
    if request.expect_no_new_privs and _no_new_privs() != 1:
        return "no_new_privs"
    if request.expect_rlimit_as is not None:
        soft, _ = resource.getrlimit(resource.RLIMIT_AS)
        if soft == resource.RLIM_INFINITY or soft > request.expect_rlimit_as:
            return "rlimit_as"
    if resource.getrlimit(resource.RLIMIT_CORE)[0] != 0:
        return "rlimit_core"
    return None


def network_isolated(request: WorkerRequest) -> bool | None:
    if request.parent_netns is None:
        return None
    try:
        return os.stat("/proc/self/ns/net").st_ino != request.parent_netns
    except OSError:
        return None


# ---------------------------------------------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------------------------------------------


def _bounded(items: list[str], limit: int) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))[:limit]


def analyse_bytes(data: bytes, request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, Any]:
    """Analyse one document; returns the JSON-ready worker output. Raises :class:`WorkerError`."""
    from paycheck.contracts import MediaType
    from paycheck.document.sniff import sniff_media_type
    from paycheck.errors import PayloadTooLarge, UnsupportedMediaType

    started = time.monotonic()
    deadline = started + request.budget_s
    notes = list(warnings_in or [])
    try:
        media = sniff_media_type(data, max_bytes=request.max_bytes)
    except (UnsupportedMediaType, PayloadTooLarge) as exc:
        raise WorkerError(WorkerExit.UNSUPPORTED_MEDIA) from exc
    digest = hashlib.sha256(data).hexdigest()
    if media is MediaType.PDF:
        payload, previews, redacted = _analyse_pdf(data, request, deadline, notes)
    else:
        payload, previews, redacted = _analyse_image(data, media, request, deadline, notes)
    preview_bytes, redacted_bytes = sum(len(p) for p in previews), sum(len(r) for r in redacted)
    if len(redacted) != len(previews) or max(preview_bytes, redacted_bytes) > PREVIEW_TOTAL_MAX_BYTES or (
        preview_bytes + redacted_bytes > IMAGES_TOTAL_MAX_BYTES
    ):
        raise WorkerError(WorkerExit.RESOURCE_LIMIT)
    from paycheck.contracts import ExtractionResult

    result = ExtractionResult(
        file_sha256=digest,
        media_type=media,
        size_bytes=len(data),
        parser_version=PARSER_VERSION,
        duration_ms=int((time.monotonic() - started) * 1000),
        **payload,
    )
    return {
        "protocol": OUTPUT_PROTOCOL,
        "extraction": result.model_dump(mode="json"),
        "page_images": [base64.b64encode(p).decode("ascii") for p in previews],
        "redacted_page_images": [base64.b64encode(r).decode("ascii") for r in redacted],
    }


def _ocr_mean(pages: list[Any]) -> float | None:
    values = [p.ocr_confidence for p in pages if p.source == "ocr" and p.ocr_confidence is not None]
    return round(statistics.fmean(values), 4) if values else None


def _analyse_pdf(
    data: bytes, request: WorkerRequest, deadline: float, notes: list[str]
) -> tuple[dict[str, Any], list[bytes], list[bytes]]:
    import pypdfium2 as pdfium
    import pypdfium2.raw as pdfium_c

    from paycheck.contracts import PdfTriage
    from paycheck.document import glyphs, ocr, unaccounted, visual
    from paycheck.document.extract import finalise, find_candidates, select_all
    from paycheck.document.layout import PageText
    from paycheck.document.redact import page_boxes, redacted_preview
    from paycheck.document.regions import collect, finalise_regions, hidden_regions, underlay_pages
    from paycheck.document.render import RenderError, preview_image_from_page, render_page
    from paycheck.document.textlayer import BudgetExceeded, TextLayerError, read_text_layer
    from paycheck.document.triage import DecompressionBomb, triage

    if not ocr.available():
        # Fail closed (#127): without OCR the visual check cannot run, and the text layer alone is what it guards.
        raise WorkerError(WorkerExit.OCR_FAILED)
    triage_deadline = min(deadline, time.monotonic() + max(1.0, 0.3 * request.budget_s))
    try:
        report = triage(data, deadline=triage_deadline)
    except DecompressionBomb as exc:
        raise WorkerError(WorkerExit.RESOURCE_LIMIT) from exc
    if report.password_required:
        raise WorkerError(WorkerExit.ENCRYPTED)
    try:
        doc = pdfium.PdfDocument(data)
    except pdfium.PdfiumError as exc:
        code = WorkerExit.ENCRYPTED if getattr(exc, "err_code", None) == pdfium_c.FPDF_ERR_PASSWORD else WorkerExit.MALFORMED
        raise WorkerError(code) from exc
    try:
        page_count = len(doc)
        if page_count > request.max_pages:
            raise WorkerError(WorkerExit.TOO_MANY_PAGES)
        if page_count < 1:
            raise WorkerError(WorkerExit.MALFORMED)
        flags = list(report.fields["risk_flags"])
        try:
            layer = read_text_layer(data, max_pages=page_count, deadline=deadline)
        except TextLayerError as exc:
            if exc.password_required:
                raise WorkerError(WorkerExit.ENCRYPTED) from exc
            layer = None
            notes.append("text-layer-unreadable")
        except BudgetExceeded as exc:
            raise WorkerError(WorkerExit.BUDGET_EXHAUSTED) from exc
        if layer is not None:
            if layer.page_count != page_count:
                flags.append("page-count-differential")
            if layer.hidden_text_pages or layer.occluded_pages:
                # hidden pages are re-read by OCR below; occluded glyphs were already removed from the layer
                flags.append("hidden-text")
                notes.append("hidden-text-layer-ignored")
            if layer.format_char_words:
                notes.append("format-characters-removed")
            if layer.mixed_script_words:
                notes.append("mixed-script-text")
            if layer.truncated_pages:
                notes.append("page-text-truncated")
            if layer.rotated_pages:
                notes.append("rotated-pages-ocr")
        pages: list[PageText] = []
        mapped: set[int] = set()  # text-layer pages whose frame is the rendering's (regions may use their boxes)
        for index in range(page_count):
            text_page = layer.pages[index] if layer is not None and index < len(layer.pages) else None
            visible = sum(len(w.text) for w in text_page.words) if text_page is not None else 0
            render_width, render_height = doc[index].get_size()
            same_frame = text_page is not None and abs(text_page.width - render_width) <= 1.0 and abs(
                text_page.height - render_height) <= 1.0
            # Distrust the text layer of pages with hidden text, of /Rotate'd pages (pdfminer keeps the content
            # stream's reading direction, so labels and values are no longer left-to-right) and of pages whose
            # visible area pdfplumber and PDFium disagree on: OCR what PDFium actually renders.
            rotated = layer is not None and index in layer.rotated_pages
            distrusted = layer is not None and (index in layer.hidden_text_pages or rotated or not same_frame)
            if same_frame and not rotated:
                mapped.add(index)
            if text_page is not None and visible >= MIN_TEXT_CHARS_PER_PAGE and not distrusted:
                pages.append(text_page)
                continue
            bitmap = render_page(doc[index], dpi=request.ocr_dpi, max_pixels=OCR_MAX_RENDER_PIXELS, grayscale=True)
            ocr_text, angle = ocr.ocr_page(bitmap, index=index, deadline=deadline)
            if angle:
                notes.append("deskewed")
            pages.append(ocr_text)
        # Glyphs of fonts that cannot be vouched for are read back; a page whose glyphs show values its text layer
        # does not say is read from its rendering instead, like a page with hidden text (paycheck.document.glyphs).
        unvouched = layer.unvouched if layer is not None else {}
        glyph_check = glyphs.check(doc, {i: p for i, p in enumerate(pages) if p.source == "text-layer" and i in unvouched},
                                   unvouched, deadline=deadline)
        flags.extend(glyph_check.risk_flags)
        notes.extend(glyph_check.warnings)
        for index in glyph_check.pages:
            bitmap = render_page(doc[index], dpi=request.ocr_dpi, max_pixels=OCR_MAX_RENDER_PIXELS, grayscale=True)
            pages[index], angle = ocr.ocr_page(bitmap, index=index, deadline=deadline)
            if angle:
                notes.append("deskewed")
        found = find_candidates(pages)
        if found.overprinted:
            flags.append("overprinted-text")
            notes.append("overprinted-text")
        candidates, lines = found.candidates, found.lines
        # What text-layer pages draw beyond their text layer - images, annotation appearances - is read from the
        # rendering, so it is extracted, cross-checked and redacted like an OCR'd page (paycheck.document.unaccounted).
        text_pages = {i: p for i, p in enumerate(pages) if p.source == "text-layer" and i in mapped}
        drawn = unaccounted.scan(doc, text_pages, ocr_dpi=request.ocr_dpi, deadline=deadline)
        drawn_candidates, drawn_found = unaccounted.region_candidates(drawn, found)
        selections = select_all(candidates)
        outcome = visual.verify(doc, selections, deadline=deadline)
        flags.extend(outcome.risk_flags)
        combined = unaccounted.combine(doc, outcome.selections, drawn_candidates, deadline=deadline)
        flags.extend(combined.risk_flags)
        extraction = finalise(combined.selections, lines,
                              extra_warnings=[*notes, *outcome.warnings, *drawn.warnings, *combined.warnings])
        regions = collect(found, extraction.selections, extraction.phone_hits)
        if layer is not None:
            if time.monotonic() > deadline:
                raise WorkerError(WorkerExit.BUDGET_EXHAUSTED)  # never return a result with redaction gaps
            regions.extend(hidden_regions(underlay_pages(layer, pages, mapped)))
        drawn_regions, drawn_phones = unaccounted.merged_regions(drawn, drawn_found)
        regions.extend(drawn_regions)
        regions.extend(glyph_check.painted)
        phones = list(extraction.phone_numbers)
        phones.extend(n for n in dict.fromkeys(drawn_phones) if n not in extraction.phone_numbers)
        sensitive = finalise_regions(regions, page_count=page_count)
        previews: list[bytes] = []
        redacted: list[bytes] = []
        for index in range(page_count):
            if time.monotonic() > deadline:
                raise WorkerError(WorkerExit.BUDGET_EXHAUSTED)
            preview, image = preview_image_from_page(doc[index])
            previews.append(preview)  # painted on the very bitmap the preview encodes: same size, same other pixels
            redacted.append(redacted_preview(image, page_boxes(sensitive, extraction.fields, index)))
    except (ocr.OcrBudgetExceeded, BudgetExceeded) as exc:
        raise WorkerError(WorkerExit.BUDGET_EXHAUSTED) from exc
    except (ocr.OcrFailed, ocr.OcrUnavailable) as exc:
        raise WorkerError(WorkerExit.OCR_FAILED) from exc
    except RenderError as exc:
        raise WorkerError(WorkerExit.RESOURCE_LIMIT) from exc
    finally:
        doc.close()
    triage_fields = dict(report.fields)
    triage_fields["risk_flags"] = _bounded(flags, MAX_RISK_FLAGS)
    read_pages = [*pages, *drawn.merged] if combined.from_regions else pages  # a field was read from a region
    payload = {
        "page_count": page_count,
        "triage": PdfTriage(page_count=page_count, **triage_fields),
        "fields": extraction.fields,
        "phone_numbers": tuple(phones[:MAX_PHONE_NUMBERS]),
        "sensitive_regions": sensitive,
        "text_chars": sum(len(w.text) for p in pages for w in p.words) + drawn.chars,
        "ocr_used": any(p.source == "ocr" for p in read_pages),
        "ocr_mean_confidence": _ocr_mean(read_pages),
        "iban_consistent": extraction.iban_consistent,
        "vat_checksum_valid": extraction.vat_checksum_valid,
        "warnings": _bounded(list(extraction.warnings), MAX_WARNINGS),
    }
    return payload, previews, redacted


def flatten(image: Any) -> Any:
    """RGB rendition of an upload: transparency composited onto white (transparent pixels are usually stored as
    black), 16-bit/float greyscale rescaled to 8 bits (Pillow's direct conversion clips 16-bit values to white)."""
    from PIL import Image as PILImage

    if image.mode in ("I;16", "I;16B", "I;16L", "I"):
        return image.convert("I").point(lambda v: v * (1 / 256)).convert("RGB")
    if image.mode == "F":
        return image.point(lambda v: v * 255).convert("RGB")
    if "A" in image.getbands() or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        canvas = PILImage.new("RGBA", rgba.size, (255, 255, 255, 255))
        return PILImage.alpha_composite(canvas, rgba).convert("RGB")
    return image.convert("RGB")


def _scale_for_ocr(image: Any, dpi: int) -> Any:
    """Resample a photo/scan so its width matches an A4 page at ``dpi`` (clamped 0.5x..2.5x, pixel-capped)."""
    from PIL import Image as PILImage

    target = 8.27 * dpi
    factor = max(0.5, min(2.5, target / max(image.width, 1)))
    if image.width * image.height * factor * factor > OCR_MAX_RENDER_PIXELS:
        factor = (OCR_MAX_RENDER_PIXELS / (image.width * image.height)) ** 0.5
    if abs(factor - 1.0) < 0.05:
        return image
    size = (max(1, int(image.width * factor)), max(1, int(image.height * factor)))
    return image.resize(size, PILImage.Resampling.LANCZOS)


def _analyse_image(
    data: bytes, media: Any, request: WorkerRequest, deadline: float, notes: list[str]
) -> tuple[dict[str, Any], list[bytes], list[bytes]]:
    from PIL import Image, ImageOps

    from paycheck.contracts import MediaType
    from paycheck.document import ocr
    from paycheck.document.extract import finalise, find_candidates, select_all
    from paycheck.document.redact import page_boxes, redacted_preview
    from paycheck.document.regions import collect, finalise_regions
    from paycheck.document.render import RenderError, encode_preview_image

    install_pillow_limits()
    Image.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
    fmt = "PNG" if media is MediaType.PNG else "JPEG"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=[fmt]) as probe:
                probe.verify()  # structural check (CRCs, truncation) before decoding pixels
            image = Image.open(io.BytesIO(data), formats=[fmt])
            if getattr(image, "n_frames", 1) != 1 or getattr(image, "is_animated", False):
                raise WorkerError(WorkerExit.IMAGE_REJECTED)
            image.load()
            # Mode I is the signed 32-bit pixel type ImageMath's DIV_I/MOD_I trap on. PNG and JPEG do not
            # produce it; refuse it if a decoder ever does.
            if image.mode == "I":
                raise WorkerError(WorkerExit.IMAGE_REJECTED)
            upright: Image.Image = ImageOps.exif_transpose(image)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise WorkerError(WorkerExit.IMAGE_REJECTED) from exc
    except WorkerError:
        raise
    except (OSError, SyntaxError, ValueError, EOFError, TypeError, IndexError, KeyError) as exc:
        raise WorkerError(WorkerExit.MALFORMED) from exc
    try:
        flat = flatten(upright)
        page, angle = ocr.ocr_page(_scale_for_ocr(flat.convert("L"), request.ocr_dpi), index=0, deadline=deadline)
        preview, preview_image = encode_preview_image(flat)
    except ocr.OcrBudgetExceeded as exc:
        raise WorkerError(WorkerExit.BUDGET_EXHAUSTED) from exc
    except (ocr.OcrFailed, ocr.OcrUnavailable) as exc:
        raise WorkerError(WorkerExit.OCR_FAILED) from exc
    except RenderError as exc:
        raise WorkerError(WorkerExit.RESOURCE_LIMIT) from exc
    if angle:
        notes.append("deskewed")
    found = find_candidates([page])  # OCR words: no overprint analysis (a text-layer notion)
    extraction = finalise(select_all(found.candidates), found.lines, extra_warnings=notes)
    sensitive = finalise_regions(collect(found, extraction.selections, extraction.phone_hits), page_count=1)
    try:
        redacted = redacted_preview(preview_image, page_boxes(sensitive, extraction.fields, 0))
    except RenderError as exc:  # pragma: no cover - redacted_preview falls back to a fully painted page
        raise WorkerError(WorkerExit.RESOURCE_LIMIT) from exc
    payload = {
        "page_count": 1,
        "triage": None,
        "fields": extraction.fields,
        "phone_numbers": extraction.phone_numbers,
        "sensitive_regions": sensitive,
        "text_chars": sum(len(w.text) for w in page.words),
        "ocr_used": True,
        "ocr_mean_confidence": _ocr_mean([page]),
        "iban_consistent": extraction.iban_consistent,
        "vat_checksum_valid": extraction.vat_checksum_valid,
        "warnings": _bounded(list(extraction.warnings), MAX_WARNINGS),
    }
    return payload, [preview], [redacted]


# ---------------------------------------------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------------------------------------------


def _read_stdin(n: int) -> bytes:
    return os.read(0, n)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def main() -> int:
    result_fd = isolate_stdout()
    quiet_libraries()
    try:
        request, data = decode_worker_request(_read_stdin)
    except ProtocolError:
        return WorkerExit.BAD_REQUEST
    if self_check(request) is not None:
        return WorkerExit.SELF_CHECK_FAILED
    notes: list[str] = []
    if network_isolated(request) is False:
        notes.append("network-isolation-unavailable")
    try:
        output = analyse_bytes(data, request, warnings_in=notes)
        blob = json.dumps(output, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    except WorkerError as exc:
        return exc.code
    except MemoryError:
        return WorkerExit.RESOURCE_LIMIT
    except RecursionError:
        return WorkerExit.MALFORMED
    except Exception as exc:  # last line of defence: never leak a traceback, just fail closed
        os.write(2, f"worker internal error: {type(exc).__name__}\n".encode("ascii", "replace"))
        return WorkerExit.INTERNAL
    if len(blob) > MAX_WORKER_OUTPUT_BYTES:
        return WorkerExit.RESOURCE_LIMIT
    _write_all(result_fd, blob)
    os.close(result_fd)
    return WorkerExit.OK


if __name__ == "__main__":
    os._exit(int(main()))
