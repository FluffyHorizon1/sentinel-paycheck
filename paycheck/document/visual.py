"""Visual cross-check: do the text-layer bank details and total match what the page *shows*?

Threat (CWE-451 UI misrepresentation; CWE-436 interpretation conflict): a PDF's text layer and its rendering
are independent. A tampered invoice can keep the genuine sort code/account in the text layer (so automated
comparison against the ledger sees no change) while the visible page shows the fraudster's details - via
invisible text (render mode 3), a white box or image pasted over the original, or an overlay annotation. The
reverse also works for amounts: the approver sees GBP 1,000 while the extracted (and paid) figure is 10,000.

Defence: every text-layer value of a *money-moving* field (sort code, account number, IBAN, total) is
cropped from the PDFium rendering and OCR'd; all crops go to tesseract in one strip (one process start,
~0.2-0.4 s). Each crop is rendered at the resolution that makes its text ~34 px tall (tesseract's LSTM is
most reliable around that size; at a fixed 300-400 DPI an 11 pt bold total is ~50-60 px and was misread on
the corpus, e.g. "2,519.82" -> "2,919.82"). Outcomes per field:

* **verified** - OCR of the crop parses to the same value: uncertainty is halved (independent evidence).
* **hidden candidate** - the chosen value is not visible but a competing text-layer value for the same field is:
  the visible one wins and ``text-layer-hidden-candidate:<field>`` is reported (overlay tampering).
* **override** - when the strip read disagrees, two confirmation reads of that crop alone follow (single-line
  segmentation, text rendered ~30 px and ~44 px tall). If any of the three reads equals the text layer the field
  is *verified*; the visible value replaces the text-layer value only when **at least two of the three reads
  agree** on the same different valid value (``source="ocr"``, ``text-layer-visual-mismatch:<field>``, risk flag
  ``text-layer-visual-mismatch``). What the human sees is what the system checks. The vote exists because sort
  codes, account numbers and amounts have no check digits: a single OCR misread (Times "77" read as "71" at
  some scales) of a genuine invoice must not be able to raise a tampering alarm.
* **unconfirmed** - otherwise (reads disagree, or nothing parseable is visible): confidence is capped at 0.3 and
  ``text-layer-not-visible:<field>`` is reported, so ``OCR_LOW_CONFIDENCE`` forces an eyes-on check.

Each outcome is also reported structurally in ``ExtractedField.visual_check``. A missing tesseract never gets
this far: the parser service refuses to start (:func:`paycheck.document.ocr.require`) and the worker refuses a PDF
with ``ocr_failed`` (#127). If OCR still fails here, the check is skipped (``visual_check="skipped"``, warning
``visual-check-unavailable``) and confidences are reduced by 10 %.

The crops above only look where the text layer put a value. What a page draws *elsewhere* without text - a pasted
image, an annotation appearance - is read by :mod:`paycheck.document.unaccounted`; a value read there that
contradicts the text layer's goes through :func:`corroborate`, the same two-of-three rule, and raises
``text-layer-visual-mismatch`` when it holds.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Final, Literal

from paycheck.contracts import FieldName
from paycheck.document import ocr
from paycheck.document import values as vp
from paycheck.document.extract import PARSERS, Candidate, Selection

if TYPE_CHECKING:  # pragma: no cover
    import pypdfium2 as pdfium
    from PIL import Image

F = FieldName
VERIFIED_FIELDS: Final = (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT)
STRIP_TEXT_PX: Final = 34  # rendered text height for the strip read
CONFIRM_TEXT_PX: Final = (30, 44)  # rendered text heights for the confirmation reads
MIN_CROP_DPI: Final = 100
MAX_CROP_DPI: Final = 600
UNCONFIRMED_CAP: Final = 0.3
OVERRIDE_FACTOR: Final = 0.8
# Crop padding in multiples of the value's box height. To the right by ~3 characters: a forged value drawn over a
# shorter genuine one is wider than the genuine word's box (parsers are anchored at the start, so trailing
# neighbours in the crop are harmless). The left pad stays tiny: a word space can be narrower than 0.3 em, and
# clipping the preceding label's colon produces a spurious leading glyph (the OCR strip adds its own margin).
CROP_PAD_LEFT: Final = 0.1
CROP_PAD_RIGHT: Final = 3.0
CROP_PAD_Y: Final = 0.3


@dataclass(frozen=True, slots=True)
class VisualOutcome:
    selections: dict[FieldName, Selection]
    warnings: tuple[str, ...]
    risk_flags: tuple[str, ...]


def _halve(confidence: float) -> float:
    return 1.0 - (1.0 - confidence) * 0.5


def _dpi_for(cand: Candidate, text_px: float) -> float:
    height_pt = max(cand.box[3] - cand.box[1], 1.0)
    return max(MIN_CROP_DPI, min(MAX_CROP_DPI, text_px * 72.0 / height_pt))


def crop_box(cand: Candidate) -> tuple[float, float, float, float]:
    """The page area (page units, top-left origin) the cross-check reads for a candidate - what a viewer sees there."""
    x0, top, x1, bottom = cand.box
    h = max(bottom - top, 1.0)
    return (x0 - CROP_PAD_LEFT * h, top - CROP_PAD_Y * h, x1 + CROP_PAD_RIGHT * h, bottom + CROP_PAD_Y * h)


def _crop(page: pdfium.PdfPage, cand: Candidate, dpi: float) -> Image.Image | None:
    width, height = page.get_size()
    if abs(width - cand.page_width) > 1.0 or abs(height - cand.page_height) > 1.0:
        return None  # text-layer and render geometry disagree (e.g. CropBox != MediaBox): do not guess
    x0, top, x1, bottom = crop_box(cand)
    crop = (  # margins to cut from the left, bottom, right and top of the rendered page
        max(0.0, x0),
        max(0.0, height - bottom),
        max(0.0, width - x1),
        max(0.0, top),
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


def _parse_visible(name: FieldName, text: str) -> vp.Parsed | None:
    for attempt in (text, text.partition(" ")[2]):
        parsed = PARSERS[name](attempt, ocr=True) if attempt else None
        if parsed is not None and parsed.validation == "valid":
            return parsed
    return None


def _confirmation_reads(doc: pdfium.PdfDocument, cand: Candidate, deadline: float) -> list[tuple[str, float]]:
    """Independent reads of one crop alone, at other text sizes, with single-line segmentation."""
    reads: list[tuple[str, float]] = []
    for text_px in CONFIRM_TEXT_PX:
        image = _crop(doc[cand.page], cand, _dpi_for(cand, text_px))
        if image is None:
            continue
        try:
            reads.append(ocr.ocr_line(image, deadline=deadline))
        except (ocr.OcrFailed, ocr.OcrUnavailable):
            continue
    return reads


def _edit_distance_at_most_one(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = j = edits = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(a) == len(b):
            i += 1
        j += 1
    return edits + (len(b) - j) + (len(a) - i) <= 1


def _same(name: FieldName, cand: Candidate, text: str) -> bool:
    visible = _visible_value(name, text)
    if visible is not None:
        return visible == cand.value
    if name is F.IBAN:
        # One OCR edit (e.g. "GB07" read "GBO07") is tolerated for IBANs only: ISO 7064 MOD 97-10 rejects every
        # single substitution and an insertion/deletion breaks the registry length, so no *other valid* IBAN lies
        # within one edit of the printed one. Sort codes, accounts and amounts have no check digits: exact only.
        compact = re.sub(r"[^A-Z0-9]", "", text.upper())
        return _edit_distance_at_most_one(compact[: len(cand.value) + 1], cand.value)
    digits = re.sub(r"\D", "", vp.repair_digits(text.replace(" ", "")))
    return bool(digits) and digits == re.sub(r"\D", "", cand.value)


Verdict = Literal["same", "different", "unconfirmed"]


def corroborate(
    doc: pdfium.PdfDocument, name: FieldName, reference: Candidate, cand: Candidate, *, deadline: float
) -> tuple[Verdict, str | None]:
    """Does the rendering at ``cand`` (a value read by region OCR) really show a value other than ``reference``'s?

    The same rule as an override: the region read plus two confirmation reads of ``cand``'s crop
    (:func:`_confirmation_reads`). ``"same"`` if any read shows the reference value (the region read was a misread),
    ``("different", value)`` if at least two reads agree on one other valid value, else ``"unconfirmed"``. A
    confirmation read that tesseract cannot fit into the deadline counts as no read.
    """
    reads = [(cand.raw, cand.word_confidence)]
    with contextlib.suppress(ocr.OcrBudgetExceeded):
        reads.extend(_confirmation_reads(doc, cand, deadline))
    if any(_same(name, reference, read) for read, _ in reads):
        return "same", None
    votes: dict[str, int] = {}
    for read, _ in reads:
        seen = _visible_value(name, read)
        if seen is not None and seen != reference.value:
            votes[seen] = votes.get(seen, 0) + 1
    winner = max(votes.items(), key=lambda kv: kv[1], default=None)
    if winner is not None and winner[1] >= 2:
        return "different", winner[0]
    return "unconfirmed", None


def verify(doc: pdfium.PdfDocument, selections: dict[FieldName, Selection], *, deadline: float) -> VisualOutcome:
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
        for name in {name for name, _ in jobs}:
            sel = out[name]
            out[name] = replace(sel, confidence=sel.confidence * 0.9, notes=(*sel.notes, "visual-unavailable"), visual="skipped")
        return VisualOutcome(out, ("visual-check-unavailable",), ())
    crops: list[Image.Image] = []
    usable: list[tuple[FieldName, Candidate]] = []
    for name, cand in jobs:
        image = _crop(doc[cand.page], cand, _dpi_for(cand, STRIP_TEXT_PX))
        if image is None:
            if cand is out[name].best:
                warnings.append(f"visual-check-skipped:{name.value}")
                sel = out[name]
                out[name] = replace(sel, confidence=sel.confidence * 0.8, notes=(*sel.notes, "visual-skipped"), visual="skipped")
            continue
        crops.append(image)
        usable.append((name, cand))
    try:
        texts = ocr.ocr_crops(crops, deadline=deadline)
    except (ocr.OcrFailed, ocr.OcrUnavailable):
        for name in {name for name, _ in usable}:
            sel = out[name]
            out[name] = replace(sel, confidence=sel.confidence * 0.9, notes=(*sel.notes, "visual-unavailable"), visual="skipped")
        return VisualOutcome(out, (*warnings, "visual-check-unavailable"), ())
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
            out[name] = replace(sel, confidence=_halve(sel.confidence), notes=(*sel.notes, "visual-verified"), visual="verified")
            continue
        visible_alt = next((cand for cand, t, _ in results if cand is not sel.best and _same(name, cand, t)), None)
        if visible_alt is not None:
            others = tuple(c for c in (sel.best, *sel.alternatives) if c is not visible_alt)
            out[name] = Selection(best=visible_alt, confidence=visible_alt.score * 0.8, alternatives=others, ambiguity=1.0,
                                  notes=("visual-verified", "hidden-candidate-rejected"), visual="hidden-candidate")
            warnings.append(f"text-layer-hidden-candidate:{name.value}")
            flags.append("hidden-text")
            continue
        reads = [(text, conf), *_confirmation_reads(doc, sel.best, deadline)]
        if any(_same(name, sel.best, read) for read, _ in reads[1:]):  # the strip read was the misread
            out[name] = replace(sel, confidence=_halve(sel.confidence), notes=(*sel.notes, "visual-verified"), visual="verified")
            continue
        votes: dict[str, list[tuple[str, float]]] = {}
        for read, read_conf in reads:
            seen_value = _visible_value(name, read)
            if seen_value is not None and seen_value != sel.best.value:
                votes.setdefault(seen_value, []).append((read, read_conf))
        winner = max(votes.items(), key=lambda kv: len(kv[1]), default=None)
        if winner is not None and len(winner[1]) >= 2:
            visible_value, supporting = winner
            parsed = _parse_visible(name, supporting[0][0])
            if parsed is None:  # pragma: no cover - _visible_value just parsed the same text
                continue
            override = replace(sel.best, value=visible_value, raw=supporting[0][0][:512], validation=parsed.validation,
                               detail=parsed.detail, repaired=parsed.repaired, currency=parsed.currency or sel.best.currency,
                               source="ocr", word_confidence=min(c for _, c in supporting), origin="visual")
            out[name] = Selection(best=override, confidence=override.score * OVERRIDE_FACTOR, alternatives=(sel.best,),
                                  ambiguity=1.0, notes=("visual-override",), visual="override")
            warnings.append(f"text-layer-visual-mismatch:{name.value}")
            flags.append("text-layer-visual-mismatch")
            continue
        out[name] = replace(sel, confidence=min(sel.confidence, UNCONFIRMED_CAP), notes=(*sel.notes, "visual-unconfirmed"),
                            visual="unconfirmed")
        warnings.append(f"text-layer-not-visible:{name.value}")
    return VisualOutcome(out, tuple(warnings), tuple(dict.fromkeys(flags)))
