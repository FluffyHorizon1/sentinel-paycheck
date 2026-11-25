"""Hard rules: deterministic, explainable risk floors evaluated on the :class:`FeatureVector` alone.

Rules can only *raise* risk: each contributes a floor (the final score is at least the floor), may force
an out-of-band verification hold, and may require the stage-2 approver to acknowledge the finding
explicitly. Nothing the ML model outputs can lower a floor or cancel a hold (see :mod:`paycheck.risk.engine`).

Scale. Floors are chosen against the shared bands (:func:`paycheck.contracts.band_for_score`):
CRITICAL >= 85 for findings that on their own indicate fraud with high probability, HIGH 60-84 for strong
mandate-fraud indicators that a legitimate supplier can still explain on a call-back, MEDIUM 30-59 for
control gaps rather than evidence of fraud. The default hold threshold (60) is the start of HIGH.

Indicator features are 0/1 by contract; a rule treats any value >= 0.5 as set. That keeps every rule
monotone in its features (raising a feature can never switch a rule off) and fails closed if an
upstream component ever emits a non-canonical encoding such as 2.0 or 0.9999.

Guidance underpinning the hold/call-back design
-----------------------------------------------
* UK Finance / Take Five to Stop Fraud, "Invoice and mandate scams": always confirm bank details directly
  with the company before paying, and query any change because "companies rarely change their bank
  details"; UK Finance advises never to use the contact details in the email but those on official
  documentation. PayCheck's call-back must use a number already on the supplier ledger.
* NCSC (UK), "Business email compromise" (2024): verify important email requests using another method.
* Confirmation of Payee (Pay.UK; extended to ~400 PSPs by PSR Specific Direction 17, 2022) checks the
  payee *name* against the account, which a mule account opened in a plausible name can satisfy; it does
  not show that the supplier asked for the change, so it complements but cannot replace the call-back.
* Email authentication: SPF RFC 7208, DKIM RFC 6376, DMARC RFC 7489; confusable domains: Unicode UTS #39.
* Document manipulation: text a parser reads but a person does not see (or the reverse), as in the PDF
  "shadow attacks" of Mainka, Mladenov, Rohlmann and Schwenk (NDSS 2021); payee identity: ISO 13616 IBAN
  structure with ISO/IEC 7064 MOD 97-10 check digits.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from paycheck.contracts import FEATURE_INDEX, FeatureVector, ReasonCode, RuleHit
from paycheck.ml.explain import format_value

__all__ = [
    "FLAG_ON",
    "HARD_RULES",
    "LOOKALIKE_THRESHOLD",
    "LOW_CONFIDENCE_THRESHOLD",
    "HardRule",
    "evaluate_rules",
]

FLAG_ON: Final = 0.5
LOOKALIKE_THRESHOLD: Final = 0.75
LOW_CONFIDENCE_THRESHOLD: Final = 0.80


def _v(fv: FeatureVector, name: str) -> float:
    return fv.values[FEATURE_INDEX[name]]


def _on(fv: FeatureVector, name: str) -> bool:
    return _v(fv, name) >= FLAG_ON


@dataclass(frozen=True, slots=True)
class HardRule:
    """One rule: ``predicate`` decides whether it fires; ``features`` are the inputs it reads."""

    rule_id: str
    reason: ReasonCode
    floor: int
    hold: bool
    acknowledgement_required: bool
    features: tuple[str, ...]
    predicate: Callable[[FeatureVector], bool]
    rationale: str

    def hit(self) -> RuleHit:
        return RuleHit(
            rule_id=self.rule_id,
            reason=self.reason,
            floor=self.floor,
            hold=self.hold,
            acknowledgement_required=self.acknowledgement_required,
        )

    def detail(self, fv: FeatureVector) -> str:
        """PII-free description: rule id, the triggering feature values and the rule's effect."""
        values = ", ".join(f"{name}={format_value(_v(fv, name))}" for name in self.features)
        effects = [f"floor {self.floor}"]
        if self.hold:
            effects.append("call-back hold")
        if self.acknowledgement_required:
            effects.append("approver acknowledgement")
        return f"{self.rule_id}: {values}; {', '.join(effects)}"


def r1_bank_change(fv: FeatureVector) -> bool:
    """Payee bank details differ from the verified mandate on the supplier ledger.

    The defining step of invoice/mandate fraud (corpus classes F1-F4: lookalike-domain BEC, exact-domain
    spoofing, supplier mailbox takeover, edited PDFs all end in "please pay this new account"). Take Five /
    UK Finance: confirm any change directly with the supplier, as companies rarely change bank details.
    Floor 60 (HIGH, at the default hold threshold): genuine changes do happen (a supplier moves bank), so
    this alone is not CRITICAL, but payment must wait for a call-back on the number on file and the
    approver must acknowledge that the destination account is new.
    """
    return _on(fv, "bank_details_changed")


def r2_no_mandate(fv: FeatureVector) -> bool:
    """The supplier has no verified bank mandate at all (first payment, or the mandate was revoked).

    A control gap rather than evidence of fraud: there is nothing to compare the payee against, so the
    details must be verified out of band before the first payment (Take Five also recommends a small test
    payment for new payees). Floor 50 (MEDIUM) with a hold; no acknowledgement because the call-back
    itself establishes the mandate.
    """
    return _on(fv, "no_active_mandate")


def r3_dmarc_fail_known_sender(fv: FeatureVector) -> bool:
    """DMARC fails although the From domain is a verified domain of the matched supplier.

    Exact-domain spoofing (corpus class F2): the visible sender is the real supplier's domain, yet neither
    SPF nor DKIM authenticated it with alignment (RFC 7489 s3.1, s6.6.2). A known domain makes the
    lure maximally credible to staff, while a supplier's own mail sent through its own systems aligns.
    Plain forwarding breaks SPF but leaves DKIM intact unless the message is modified (e.g. mailing-list
    footers), so genuine failures are rare and a call-back resolves them cheaply; the downside of trusting
    a spoof is the whole payment. CRITICAL (floor 85), acknowledgement.
    """
    return _on(fv, "dmarc_fail") and _on(fv, "sender_domain_known")


def r4_lookalike(fv: FeatureVector) -> bool:
    """The sender domain imitates a known supplier domain (similarity >= 0.75, not an exact match).

    Cousin/homoglyph domains (``acme-suppiies.co.uk``; UTS #39 confusable skeletons, typos, TLD swaps) are
    registered precisely to pass SPF/DKIM/DMARC for the attacker, so authentication checks alone cannot
    catch them (corpus class F1). Legitimate suppliers do not invoice from near-copies of their own domain,
    so a high similarity to a domain the client already deals with, without being that domain, has no
    innocent explanation in practice: floor 90, acknowledgement. 0.75 is the design threshold; its
    false-positive rate on hard negatives (e.g. sister companies with similar names) should be confirmed by
    the evaluation harness on the corpus.
    """
    return _v(fv, "lookalike_score") >= LOOKALIKE_THRESHOLD


def r5_active_content(fv: FeatureVector) -> bool:
    """The PDF contains JavaScript, launch actions, embedded files, RichMedia or XFA (ISO 32000 actions).

    Invoices are static documents; active content is a malware-delivery or document-forgery signal and
    genuine accounting packages do not emit it. The document is never rendered outside the sandbox, but
    the invoice is held for verification (floor 70, HIGH).
    """
    return _on(fv, "pdf_active_content")


def r6_iban_inconsistent(fv: FeatureVector) -> bool:
    """A GB IBAN embeds a sort code/account number different from those printed on the same invoice.

    ISO 13616 GB IBANs contain the sort code and account number, so the two forms must agree. A mismatch is
    the signature of an edited invoice (corpus class F4): the attacker changed one rendering of the payee
    but not the other, betting that the payer types whichever form their bank asks for. CRITICAL (floor 85),
    acknowledgement.
    """
    return _on(fv, "iban_inconsistent")


def r7_mule_account(fv: FeatureVector) -> bool:
    """The destination account is already associated with a *different* supplier on the ledger.

    Fraudsters reuse a small number of mule accounts across victims and impersonated suppliers; a genuine
    supplier's account belongs to that supplier alone. The highest floor (95): this is the strongest single
    indicator available and the payment would go to a third party even if every other check passed.
    """
    return _on(fv, "payee_seen_other_supplier")


def r8_duplicate(fv: FeatureVector) -> bool:
    """Same invoice number, or same amount within 7 days, already exists for the supplier.

    Duplicate payment is the classic accounts-payable loss (corpus class F5 also covers resubmitted and
    inflated invoices). Floor 70 with a hold; the approver must acknowledge it is not a duplicate.
    """
    return _on(fv, "duplicate_suspect")


def r9_low_confidence(fv: FeatureVector) -> bool:
    """Bank details were extracted, but with minimum confidence below 0.80.

    OCR errors in sort codes and account numbers misdirect payments, and adversarial documents can be
    crafted to read differently to humans and to OCR. 0 means no bank field was extracted (handled by the
    mandate rules), so the rule fires on the open interval (0, 0.80). No hold - this is a data-quality
    issue, not fraud evidence - but a MEDIUM floor (40) and an acknowledgement that the details were
    checked by eye against the page image.
    """
    confidence = _v(fv, "extraction_min_conf")
    return 0.0 < confidence < LOW_CONFIDENCE_THRESHOLD


def r10_supplier_unmatched(fv: FeatureVector) -> bool:
    """The invoice could not be matched to any supplier on the ledger.

    Without a ledger supplier there is no verified domain, mandate, history or call-back number, so no
    other control can establish legitimacy; fake-supplier invoices start here. Floor 80 (HIGH) with a hold
    until the supplier is onboarded through the normal (dual-control) process.
    """
    return _on(fv, "supplier_unmatched")


def r11_vat_invalid(fv: FeatureVector) -> bool:
    """A VAT number is present but fails HMRC check-digit validation (mod 97 / mod 9755).

    Genuine VAT-registered suppliers print valid numbers; an invalid one indicates a fabricated or altered
    invoice (or a fake supplier). Floor 60 (HIGH) with a hold for verification.
    """
    return _on(fv, "vat_invalid")


def r12_bank_details_invalid(fv: FeatureVector) -> bool:
    """Bank details are printed on the invoice but fail validation, so there is no usable payee identity.

    A malformed sort code or account number, or an IBAN failing its ISO 7064 MOD 97-10 check digits, cannot
    be compared with the verified mandate, so R1 (bank details changed) cannot fire on it. Without this rule
    an attacker could evade the mandate comparison by printing deliberately invalid or garbled details (a
    transposed digit, an IBAN split across lines) and rely on a clerk keying "corrected" details from the
    page by hand - exactly the step a call-back exists to control. Fail closed: hold for a call-back on the
    number on file, floor 70 (HIGH) and an explicit approver acknowledgement that the payee was confirmed.
    """
    return _on(fv, "bank_details_invalid")


def r13_pdf_visual_mismatch(fv: FeatureVector) -> bool:
    """The PDF's text layer contradicts the rendered page (hidden, overprinted or substituted text).

    Examples are invisible text (rendering mode 3), white boxes drawn over the genuine payee details with
    new details printed on top, or glyph substitution. PayCheck compares the *text layer* with the ledger
    while the approver reads the *rendered page*, so the attacker can show one payee to the machine and
    another to the person: the human/machine variant of the PDF "shadow attacks" (Mainka et al., NDSS 2021).
    Invoices produced by accounting software render exactly their text layer; a contradiction indicates
    manipulation (or, rarely, a defective OCR text layer, which a call-back resolves cheaply). CRITICAL
    (floor 85), hold and acknowledgement.
    """
    return _on(fv, "pdf_visual_mismatch")


def _rule(rule_id: str, reason: ReasonCode, floor: int, hold: bool, ack: bool, features: tuple[str, ...],
          predicate: Callable[[FeatureVector], bool]) -> HardRule:
    doc = (predicate.__doc__ or "").strip().splitlines()[0]
    return HardRule(rule_id, reason, floor, hold, ack, features, predicate, doc)


RC = ReasonCode
HARD_RULES: Final[tuple[HardRule, ...]] = (
    _rule("R1_BANK_CHANGE", RC.BANK_DETAILS_CHANGED, 60, True, True, ("bank_details_changed",), r1_bank_change),
    _rule("R2_NO_MANDATE", RC.NO_ACTIVE_MANDATE, 50, True, False, ("no_active_mandate",), r2_no_mandate),
    _rule("R3_DMARC_FAIL_KNOWN_SENDER", RC.DMARC_FAIL, 85, True, True, ("dmarc_fail", "sender_domain_known"),
          r3_dmarc_fail_known_sender),
    _rule("R4_LOOKALIKE", RC.LOOKALIKE_DOMAIN, 90, True, True, ("lookalike_score",), r4_lookalike),
    _rule("R5_ACTIVE_CONTENT", RC.PDF_ACTIVE_CONTENT, 70, True, False, ("pdf_active_content",), r5_active_content),
    _rule("R6_IBAN_INCONSISTENT", RC.IBAN_INCONSISTENT, 85, True, True, ("iban_inconsistent",), r6_iban_inconsistent),
    _rule("R7_MULE_ACCOUNT", RC.MULE_ACCOUNT_REUSE, 95, True, True, ("payee_seen_other_supplier",), r7_mule_account),
    _rule("R8_DUPLICATE", RC.DUPLICATE_INVOICE, 70, True, True, ("duplicate_suspect",), r8_duplicate),
    _rule("R9_LOW_CONFIDENCE", RC.OCR_LOW_CONFIDENCE, 40, False, True, ("extraction_min_conf",), r9_low_confidence),
    _rule("R10_SUPPLIER_UNMATCHED", RC.SUPPLIER_UNMATCHED, 80, True, False, ("supplier_unmatched",),
          r10_supplier_unmatched),
    _rule("R11_VAT_INVALID", RC.VAT_INVALID, 60, True, False, ("vat_invalid",), r11_vat_invalid),
    _rule("R12_BANK_DETAILS_INVALID", RC.BANK_DETAILS_INVALID, 70, True, True, ("bank_details_invalid",),
          r12_bank_details_invalid),
    _rule("R13_PDF_VISUAL_MISMATCH", RC.PDF_VISUAL_MISMATCH, 85, True, True, ("pdf_visual_mismatch",),
          r13_pdf_visual_mismatch),
)
del RC


def evaluate_rules(features: FeatureVector) -> tuple[HardRule, ...]:
    """Rules that fire on ``features``, highest floor first (ties keep the table order R1..R13)."""
    fired = [(index, rule) for index, rule in enumerate(HARD_RULES) if rule.predicate(features)]
    fired.sort(key=lambda item: (-item[1].floor, item[0]))
    return tuple(rule for _, rule in fired)
