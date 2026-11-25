"""Visual cross-check: do the text-layer bank details and total match what the page *shows*?

Threat (CWE-451 UI misrepresentation; CWE-436 interpretation conflict): a PDF's text layer and its rendering
are independent. A tampered invoice can keep the genuine sort code/account in the text layer (so automated
comparison against the ledger sees no change) while the visible page shows the fraudster's details - via
invisible text (render mode 3), a white box or image pasted over the original, or an overlay annotation. The
reverse also works for amounts: the approver sees GBP 1,000 while the extracted (and paid) figure is 10,000.

Defence: every text-layer value of a *money-moving* field (sort code, account number, IBAN, total) is
cropped from the PDFium rendering at >= 300 DPI and OCR'd; all crops go to tesseract in one strip (one process
start, ~0.2-0.4 s). Outcomes per field:

* **verified** - OCR of the crop parses to the same value: uncertainty is halved (independent evidence).
* **hidden candidate** - the chosen value is not visible but a competing text-layer value for the same field is:
  the visible one wins and ``text-layer-hidden-candidate:<field>`` is reported (overlay tampering).
* **override** - the crop shows a *different* valid value: the visible value replaces the text-layer value
  (``source="ocr"``), and ``text-layer-visual-mismatch:<field>`` plus risk flag
  ``text-layer-visual-mismatch`` are reported. What the human sees is what the system checks.
* **unconfirmed** - nothing parseable is visible there: confidence is capped at 0.3 and
  ``text-layer-not-visible:<field>`` is reported, so ``OCR_LOW_CONFIDENCE`` forces an eyes-on check.

When tesseract is unavailable the check is skipped with ``visual-check-unavailable`` and confidences are
reduced by 10 %.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Final

from paycheck.contracts import FieldName
from paycheck.document import ocr
from paycheck.document import values as vp
from paycheck.document.extract import PARSERS, Candidate, Selection

if TYPE_CHECKING:  # pragma: no cover
    import pypdfium2 as pdfium
    from PIL import Image

F = FieldName
VERIFIED_FIELDS: Final = (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT)
CROP_DPI: Final = 300
UNCONFIRMED_CAP: Final = 0.3
OVERRIDE_FACTOR: Final = 0.8


@dataclass(frozen=True, slots=True)
class VisualOutcome:
    selections: dict[FieldName, Selection]
    warnings: tuple[str, ...]
    risk_flags: tuple[str, ...]


def _crop(page: pdfium.PdfPage, cand: Candidate, dpi: int) -> Image.Image | None:
    width, height = page.get_size()
    if abs(width - cand.page_width) > 1.0 or abs(height - cand.page_height) > 1.0:
        return None  # text-layer and render geometry disagree (e.g. CropBox != MediaBox): do not guess
    x0, top, x1, bottom = cand.box
    h = max(bottom - top, 1.0)
    # Extend to the right by ~3 characters: a forged value drawn over a shorter genuine one is wider than the
    # genuine word's box. Parsers are anchored at the start, so trailing neighbours in the crop are harmless.
    # The left pad stays tiny: a word space can be narrower than 0.3 em, and clipping the preceding label's
    # colon produces a spurious leading glyph (the OCR strip adds its own white margin).
    pad_left, pad_right, pad_y = 0.1 * h, 3.0 * h, 0.3 * h
    crop = (
        max(0.0, x0 - pad_left),
        max(0.0, height - (bottom + pad_y)),
        max(0.0, width - (x1 + pad_right)),
        max(0.0, top - pad_y),
    )
    if crop[0] + crop[2] >= width or crop[1] + crop[3] >= height:
        return None
    bitmap = page.render(scale=dpi / 72.0, crop=crop, may_draw_forms=False, draw_annots=True, grayscale=True)
    try:
        image = bitmap.to_pil().convert("L")
        image.load()
        return image
    finally:
        bitmap.close()


def _visible_value(name: FieldName, text: str) -> str | None:
    """The valid value visible in a crop; one short leading token (a clipped neighbouring glyph) may be skipped."""
    attempts = [text]
    head, _, rest = text.partition(" ")
    if rest and len(head) <= 2:
        attempts.append(rest)
    for attempt in attempts:
        parsed = PARSERS[name](attempt, ocr=True)
        if parsed is not None and parsed.validation == "valid":
            return parsed.value
    return None


def _same(name: FieldName, cand: Candidate, text: str) -> bool:
    visible = _visible_value(name, text)
    if visible is not None:
        return visible == cand.value
    if name is F.IBAN:
        return re.sub(r"[^A-Z0-9]", "", text.upper()) == cand.value
    digits = re.sub(r"\D", "", vp.repair_digits(text.replace(" ", "")))
    return bool(digits) and digits == re.sub(r"\D", "", cand.value)


def verify(
    doc: pdfium.PdfDocument, selections: dict[FieldName, Selection], *, deadline: float, dpi: int = CROP_DPI
) -> VisualOutcome:
    jobs: list[tuple[FieldName, Candidate]] = []
    for name in VERIFIED_FIELDS:
        sel = selections.get(name)
        if sel is None or sel.best.source != "text-layer":
            continue
        jobs.append((name, sel.best))
        jobs.extend((name, alt) for alt in sel.alternatives[:2] if alt.source == "text-layer")
    if not jobs:
        return VisualOutcome(selections, (), ())
    out = dict(selections)
    warnings: list[str] = []
    flags: list[str] = []
    if not ocr.available():
        for name, _ in jobs:
            sel = out[name]
            out[name] = replace(sel, confidence=sel.confidence * 0.9, notes=(*sel.notes, "visual-unavailable"))
        return VisualOutcome(out, ("visual-check-unavailable",), ())
    crops: list[Image.Image] = []
    usable: list[tuple[FieldName, Candidate]] = []
    for name, cand in jobs:
        image = _crop(doc[cand.page], cand, dpi)
        if image is None:
            if cand is out[name].best:
                warnings.append(f"visual-check-skipped:{name.value}")
                sel = out[name]
                out[name] = replace(sel, confidence=sel.confidence * 0.8, notes=(*sel.notes, "visual-skipped"))
            continue
        crops.append(image)
        usable.append((name, cand))
    try:
        texts = ocr.ocr_crops(crops, deadline=deadline)
    except (ocr.OcrFailed, ocr.OcrUnavailable):
        texts = [("", 0.0)] * len(crops)
        warnings.append("visual-check-unavailable")
    seen: dict[FieldName, list[tuple[Candidate, str, float]]] = {}
    for (name, cand), (text, conf) in zip(usable, texts, strict=True):
        seen.setdefault(name, []).append((cand, text, conf))
    for name, results in seen.items():
        sel = out[name]
        best_result = next(((t, c) for cand, t, c in results if cand is sel.best), None)
        if best_result is None:
            continue
        text, conf = best_result
        if _same(name, sel.best, text):
            out[name] = replace(sel, confidence=1.0 - (1.0 - sel.confidence) * 0.5, notes=(*sel.notes, "visual-verified"))
            continue
        visible_alt = next((cand for cand, t, _ in results if cand is not sel.best and _same(name, cand, t)), None)
        if visible_alt is not None:
            others = tuple(c for c in (sel.best, *sel.alternatives) if c is not visible_alt)
            out[name] = Selection(best=visible_alt, confidence=visible_alt.score * 0.8, alternatives=others,
                                  ambiguity=1.0, notes=("visual-verified", "hidden-candidate-rejected"))
            warnings.append(f"text-layer-hidden-candidate:{name.value}")
            flags.append("hidden-text")
            continue
        visible = _visible_value(name, text)
        if visible is not None and visible != sel.best.value:
            parsed = PARSERS[name](text, ocr=True) or PARSERS[name](text.partition(" ")[2], ocr=True)
            if parsed is None:  # pragma: no cover - _visible_value just parsed the same text
                continue
            override = replace(sel.best, value=visible, raw=text[:512], validation=parsed.validation, detail=parsed.detail,
                               repaired=parsed.repaired, currency=parsed.currency or sel.best.currency, source="ocr",
                               word_confidence=conf, origin="visual")
            out[name] = Selection(best=override, confidence=override.score * OVERRIDE_FACTOR, alternatives=(sel.best,),
                                  ambiguity=1.0, notes=("visual-override",))
            warnings.append(f"text-layer-visual-mismatch:{name.value}")
            flags.append("text-layer-visual-mismatch")
            continue
        out[name] = replace(sel, confidence=min(sel.confidence, UNCONFIRMED_CAP), notes=(*sel.notes, "visual-unconfirmed"))
        warnings.append(f"text-layer-not-visible:{name.value}")
    return VisualOutcome(out, tuple(warnings), tuple(dict.fromkeys(flags)))
