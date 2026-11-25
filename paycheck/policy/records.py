"""Approval and call-back records (read side), the call-back requirement and the user references shown next to them.

Call-back authenticity (security review round 2, N1; threats T03, T41): a call-back row is only a claim - the
application role can insert one "by" any finance user. :func:`callbacks_for` is therefore the **one verification
path**: every call-back it loads carries ``signature_valid``, re-computed on every load from the stored signature
(certified key of the performer, valid at ``performed_at``) *and* the call-back statement rebuilt from the current
rows (:mod:`paycheck.policy.callback_statement`). Only such call-backs ever count (:func:`counts_towards`) - after a
call-back is recorded, at stage 1 and stage 2, in activation evidence, in the views and at export. The SQL guards of
migrations 0007/0013 count only signed rows but cannot verify Ed25519: these Python checks are authoritative.
Separation-of-duties *exclusions* (the uploader, a repeat confirmer, a confirmer as checker) deliberately look at
every live CONFIRMED row, authentic or not, exactly as the SQL guards do: a refusal must never depend on a forgery.

Independent numbers and confirmers (round 2, N3; migration 0014): a call-back counts only if the number dialled was a
call-back number of the supplier that had been independently **verified** before the call (its signed verification
attestation re-verifies: :mod:`paycheck.policy.contact_statement`) and was not yet retired when the call was made -
a number retired since does not undo a confirmation made through it. Its confirmer must be none of: the uploader,
the supplier's creator, the proposer or any verifier of the number dialled (round 3: a number needs two verifiers),
the proposer of the payee mandate.

Revoked signing keys (round 2, C): until an invoice is BATCHED, a call-back whose performer's signing key has been
revoked since counts for nothing in a *current* evaluation (recording, stage 1, stage 2, export, views); evaluating
a sign-off as it was made (``valid_at``: which call-backs an approval relied on when it was signed, or the evidence
of a mandate activation that already happened) judges the key as of that moment.

Call-back requirement (security review F4; policies P-1/P-2; threats T03, T41): an invoice whose payment would change
who is paid - its payee is a PROPOSED mandate (P-1) or an ACTIVE mandate that has never been paid (P-2,
``UNPROVEN_MANDATE``) - needs **two** authentic CONFIRMED call-backs by two different users, neither of them the
uploader; any other held invoice needs one, not by the uploader. "Paid before" counts only a BATCHED historical import
or an item of a payment batch whose manifest signature verifies (round 2, variant A;
:func:`paycheck.ledger.repository.mandate_paid_before`). :func:`callbacks_required` and :func:`confirming_users` are
the Python side; ``invoice_callback_guard`` / ``callback_sod_guard`` / ``approval_sod_guard`` (migrations 0007, 0013)
re-derive the same rule from the same facts in SQL, as far as SQL can.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, LiteralString, Protocol

import psycopg

from paycheck.api.schemas import UserRef
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.ledger import repository as repo
from paycheck.policy.callback_statement import (
    CALLBACK_DOMAIN,
    CHECK_CODES,
    CallbackTerms,
    build_callback_statement,
    ciphertext_digest,
    parse_callback_statement,
)
from paycheck.policy.contact_statement import contact_attested
from paycheck.policy.signatures import user_signature_valid

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.policy.context import WorkflowContext

# CHECK_CODES (the six checklist items) is defined with the call-back statement and re-exported from here.
CHECKLIST_KEYS: dict[str, str] = {code: code.lower() for code in CHECK_CODES}  # API checklist field per DB code


@dataclass(frozen=True)
class ApprovalRow:
    approval_id: int
    public_id: str
    invoice_id: int
    stage: int
    decision: str
    approver_id: int
    signing_key_id: int
    assessment_id: int
    statement: bytes
    statement_sha256: bytes
    signature: bytes
    signed_at: datetime
    invalidated_at: datetime | None
    acknowledged: tuple[str, ...]
    key_revoked_at: datetime | None = None  # the approver's signing key revoked since (None: live)

    @property
    def live(self) -> bool:
        return self.invalidated_at is None

    def trusted(self, *, paid: bool) -> bool:
        """Not signed with a key revoked since - unless the invoice has been paid (security review round 2, C: until
        it is BATCHED a sign-off by a since-revoked key does not count; the signature itself is checked separately)."""
        return paid or self.key_revoked_at is None


@dataclass(frozen=True)
class CallbackRow:
    callback_id: int
    public_id: str
    invoice_id: int
    mandate_id: int
    contact_id: int
    amount_pence: int
    currency: str | None  # NULL only on unsigned rows from before migration 0013
    performed_by: int
    performed_at: datetime
    outcome: str
    invalidated_at: datetime | None
    checks: dict[str, bool]
    signing_key_id: int | None = None
    statement_sha256: bytes | None = None
    # The performer's attestation verifies: signature (certified key, valid at performed_at) and the statement rebuilt
    # from the current rows. Set only by callbacks_for / callbacks_for_mandate; a row built any other way never counts.
    signature_valid: bool = False
    contact_on_file: bool = False  # the number dialled is a call-back number of the invoice's (current) supplier
    contact_retired_at: datetime | None = None
    # N3: the number dialled - its verification attestation verifies (re-verified on load, like signature_valid),
    # when it was verified and who proposed and verified it - and the supplier's creator, the payee's proposer.
    contact_attested: bool = False
    contact_verified_at: datetime | None = None
    contact_proposed_by: int | None = None
    contact_verified_by: int | None = None
    contact_verifier_ids: frozenset[int] = frozenset()  # every user who verified the number (round 3: two)
    supplier_created_by: int | None = None
    mandate_proposed_by: int | None = None
    # C: when the performer's signing key was revoked (None: live); whether the invoice has been paid (BATCHED).
    key_revoked_at: datetime | None = None
    invoice_batched: bool = False

    @property
    def live(self) -> bool:
        return self.invalidated_at is None

    @property
    def fully_checked(self) -> bool:
        return all(self.checks.get(code, False) for code in CHECK_CODES)

    @property
    def statement_digest(self) -> str | None:
        """Lower-case hex SHA-256 of the signed statement - what an approval statement (version 2) commits to."""
        return self.statement_sha256.hex() if self.statement_sha256 is not None else None

    @property
    def number_valid(self) -> bool:
        """The number dialled was dialable when the call was made: a call-back number of the invoice's supplier on
        file, independently verified before the call (its attestation verifies) and not yet retired then. A number
        retired since does not undo a confirmation made through it (API.md); a number never verified never counts."""
        return (self.contact_on_file and self.contact_attested and self.contact_verified_at is not None
                and self.contact_verified_at <= self.performed_at
                and (self.contact_retired_at is None or self.contact_retired_at > self.performed_at))

    def trusted_at(self, moment: datetime | None) -> bool:
        """Authentic, and not signed with a key revoked by ``moment`` - by now when ``moment`` is ``None``, unless the
        invoice has been paid (security review round 2, C: until it is BATCHED, a sign-off by a since-revoked key
        does not count)."""
        if not self.signature_valid:
            return False
        if self.key_revoked_at is None:
            return True
        return self.invoice_batched if moment is None else self.key_revoked_at > moment

    @property
    def trusted(self) -> bool:
        return self.trusted_at(None)

    def excluded_confirmers(self, uploader: int | None) -> frozenset[int]:
        """Who can never confirm through this call-back (N3, R3-1): the uploader, the supplier's creator, the proposer
        and every verifier of the number dialled, the proposer of the payee mandate."""
        return frozenset(u for u in (uploader, self.supplier_created_by, self.contact_proposed_by,
                                     self.contact_verified_by, self.mandate_proposed_by) if u is not None
                         ) | self.contact_verifier_ids


def approvals_for(conn: psycopg.Connection[Any], invoice_id: int, *, for_update: bool = False) -> list[ApprovalRow]:
    query = (
        "SELECT a.approval_id, a.public_id::text AS public_id, a.invoice_id, a.stage, a.decision, a.approver_id, "
        "a.signing_key_id, a.assessment_id, a.statement, a.statement_sha256, a.signature, a.signed_at, a.invalidated_at, "
        "k.revoked_at AS key_revoked_at FROM approval a LEFT JOIN user_signing_key k ON k.signing_key_id = a.signing_key_id "
        "WHERE a.invoice_id = %s ORDER BY a.signed_at, a.approval_id FOR UPDATE OF a"
        if for_update else
        "SELECT a.approval_id, a.public_id::text AS public_id, a.invoice_id, a.stage, a.decision, a.approver_id, "
        "a.signing_key_id, a.assessment_id, a.statement, a.statement_sha256, a.signature, a.signed_at, a.invalidated_at, "
        "k.revoked_at AS key_revoked_at FROM approval a LEFT JOIN user_signing_key k ON k.signing_key_id = a.signing_key_id "
        "WHERE a.invoice_id = %s ORDER BY a.signed_at, a.approval_id"
    )
    rows = fetch_all(conn, query, (invoice_id,))
    acks: dict[int, list[str]] = {}
    if rows:
        for ack in fetch_all(conn, "SELECT approval_id, reason_code FROM approval_acknowledgement WHERE approval_id = ANY(%s) "
                                   "ORDER BY reason_code", ([int(r["approval_id"]) for r in rows],)):
            acks.setdefault(int(ack["approval_id"]), []).append(str(ack["reason_code"]))
    return [
        ApprovalRow(
            approval_id=int(r["approval_id"]),
            public_id=str(r["public_id"]),
            invoice_id=int(r["invoice_id"]),
            stage=int(r["stage"]),
            decision=r["decision"],
            approver_id=int(r["approver_id"]),
            signing_key_id=int(r["signing_key_id"]),
            assessment_id=int(r["assessment_id"]),
            statement=bytes(r["statement"]),
            statement_sha256=bytes(r["statement_sha256"]),
            signature=bytes(r["signature"]),
            signed_at=r["signed_at"],
            invalidated_at=r["invalidated_at"],
            acknowledged=tuple(acks.get(int(r["approval_id"]), [])),
            key_revoked_at=r["key_revoked_at"],
        )
        for r in rows
    ]


def live_approval(approvals: Iterable[ApprovalRow], stage: int) -> ApprovalRow | None:
    for approval in approvals:
        if approval.stage == stage and approval.live and approval.decision == "APPROVE":
            return approval
    return None


_CALLBACKS: LiteralString = (
    "SELECT cv.callback_id, cv.public_id::text AS public_id, cv.invoice_id, i.public_id::text AS invoice_public_id, "
    "cv.mandate_id, m.public_id::text AS mandate_public_id, encode(m.account_bidx, 'hex') AS account_mac, "
    "s.public_id::text AS supplier_public_id, cv.contact_id, sc.public_id::text AS contact_public_id, "
    "encode(sc.phone_bidx, 'hex') AS phone_mac, cv.amount_pence, cv.currency, cv.performed_by, "
    "u.public_id::text AS performer_public_id, cv.performed_at, cv.outcome, cv.invalidated_at, cv.pii_purged_at, "
    "cv.spoke_to_ct, cv.notes_ct, cv.statement, cv.statement_sha256, cv.signature, cv.signing_key_id, "
    "coalesce(sc.supplier_id = i.supplier_id AND sc.is_callback_number, false) AS contact_on_file, "
    "sc.retired_at AS contact_retired_at, sc.verified_at AS contact_verified_at, sc.proposed_by AS contact_proposed_by, "
    "sc.verified_by AS contact_verified_by, s.created_by AS supplier_created_by, m.proposed_by AS mandate_proposed_by, "
    "ARRAY(SELECT v.verifier_id FROM contact_verification v WHERE v.contact_id = sc.contact_id "
    "      AND v.verifier_id IS NOT NULL) AS contact_verifiers, "
    "k.revoked_at AS key_revoked_at, i.state = 'BATCHED' AS invoice_batched "
    "FROM callback_verification cv JOIN invoice i ON i.invoice_id = cv.invoice_id "
    "JOIN bank_mandate m ON m.mandate_id = cv.mandate_id JOIN supplier s ON s.supplier_id = m.supplier_id "
    "JOIN supplier_contact sc ON sc.contact_id = cv.contact_id JOIN app_user u ON u.user_id = cv.performed_by "
    "LEFT JOIN user_signing_key k ON k.signing_key_id = cv.signing_key_id "
)


def _authentic(conn: psycopg.Connection[Any], context: WorkflowContext, row: dict[str, Any],
               checks: dict[str, bool]) -> bool:
    """The call-back is its performer's attestation, unaltered (module docstring of
    :mod:`paycheck.policy.callback_statement`): hash, statement rebuilt from the current rows (constant-time
    comparison), then the signature. Never raises for bad data; ``False`` means "counts for nothing"."""
    if row["statement"] is None or row["statement_sha256"] is None or row["signature"] is None \
            or row["signing_key_id"] is None or row["currency"] is None:
        return False  # unsigned (e.g. written before migration 0013)
    statement = bytes(row["statement"])
    if not hmac.compare_digest(hashlib.sha256(statement).digest(), bytes(row["statement_sha256"])):
        return False
    body = parse_callback_statement(statement)
    if body is None:
        return False
    if row["pii_purged_at"] is not None and row["spoke_to_ct"] is None and row["notes_ct"] is None:
        # Retention removed the free text (callback_notes); its digests are taken from what the performer signed.
        spoke_to, notes = body.get("spoke_to_sha256"), body.get("notes_sha256")
    else:
        spoke_to, notes = ciphertext_digest(row["spoke_to_ct"]), ciphertext_digest(row["notes_ct"])
    try:
        expected = build_callback_statement(CallbackTerms(
            callback_public_id=str(row["public_id"]), invoice_public_id=str(row["invoice_public_id"]),
            outcome=str(row["outcome"]), supplier_public_id=str(row["supplier_public_id"]),
            payee_mandate_public_id=str(row["mandate_public_id"]), payee_account_mac=str(row["account_mac"]),
            amount_pence=int(row["amount_pence"]), currency=str(row["currency"]).strip(),
            contact_public_id=str(row["contact_public_id"]), contact_phone_mac=str(row["phone_mac"]), checks=checks,
            spoke_to_sha256=spoke_to, notes_sha256=notes, performer_public_id=str(row["performer_public_id"]),
            performed_at=row["performed_at"], nonce=str(body["nonce"])))
    except (ValueError, TypeError):  # CanonicalEncodingError is a TypeError
        return False
    if not hmac.compare_digest(expected, statement):
        return False
    return user_signature_valid(conn, context, user_id=int(row["performed_by"]), signing_key_id=int(row["signing_key_id"]),
                                statement=statement, signature=bytes(row["signature"]), signed_at=row["performed_at"],
                                domain=CALLBACK_DOMAIN)


def _load_callbacks(conn: psycopg.Connection[Any], context: WorkflowContext, query: LiteralString,
                    params: tuple[Any, ...]) -> list[CallbackRow]:
    rows = fetch_all(conn, query, params)
    checks: dict[int, dict[str, bool]] = {}
    if rows:
        for check in fetch_all(conn, "SELECT callback_id, check_code, passed FROM callback_check WHERE callback_id = ANY(%s)",
                               ([int(r["callback_id"]) for r in rows],)):
            checks.setdefault(int(check["callback_id"]), {})[str(check["check_code"])] = bool(check["passed"])
    attested: dict[int, bool] = {}
    for contact_id in {int(r["contact_id"]) for r in rows}:
        contact = repo.contact_by_id(conn, contact_id)
        attested[contact_id] = contact is not None and contact_attested(conn, context, contact)
    loaded = []
    for r in rows:
        own = checks.get(int(r["callback_id"]), {})
        loaded.append(CallbackRow(
            callback_id=int(r["callback_id"]),
            public_id=str(r["public_id"]),
            invoice_id=int(r["invoice_id"]),
            mandate_id=int(r["mandate_id"]),
            contact_id=int(r["contact_id"]),
            amount_pence=int(r["amount_pence"]),
            currency=str(r["currency"]).strip() if r["currency"] is not None else None,
            performed_by=int(r["performed_by"]),
            performed_at=r["performed_at"],
            outcome=r["outcome"],
            invalidated_at=r["invalidated_at"],
            checks=own,
            signing_key_id=int(r["signing_key_id"]) if r["signing_key_id"] is not None else None,
            statement_sha256=bytes(r["statement_sha256"]) if r["statement_sha256"] is not None else None,
            signature_valid=_authentic(conn, context, r, own),
            contact_on_file=bool(r["contact_on_file"]),
            contact_retired_at=r["contact_retired_at"],
            contact_attested=attested[int(r["contact_id"])],
            contact_verified_at=r["contact_verified_at"],
            contact_proposed_by=r["contact_proposed_by"],
            contact_verified_by=r["contact_verified_by"],
            contact_verifier_ids=frozenset(int(v) for v in (r["contact_verifiers"] or ())),
            supplier_created_by=r["supplier_created_by"],
            mandate_proposed_by=r["mandate_proposed_by"],
            key_revoked_at=r["key_revoked_at"],
            invoice_batched=bool(r["invoice_batched"]),
        ))
    return loaded


def callbacks_for(conn: psycopg.Connection[Any], context: WorkflowContext, invoice_id: int) -> list[CallbackRow]:
    """Every call-back of an invoice, oldest first, each with ``signature_valid`` freshly re-verified."""
    return _load_callbacks(conn, context, _CALLBACKS + "WHERE cv.invoice_id = %s ORDER BY cv.performed_at, cv.callback_id",
                           (invoice_id,))


def callbacks_for_mandate(conn: psycopg.Connection[Any], context: WorkflowContext, mandate_id: int) -> list[CallbackRow]:
    """Every call-back that read back ``mandate_id`` (supplier-page activation evidence), re-verified likewise."""
    return _load_callbacks(conn, context, _CALLBACKS + "WHERE cv.mandate_id = %s ORDER BY cv.performed_at, cv.callback_id",
                           (mandate_id,))


class PaymentTerms(Protocol):
    """What a call-back must match to count (an :class:`~paycheck.policy.invoice_state.InvoiceRow` provides it)."""

    @property
    def payee_mandate_id(self) -> int | None: ...

    @property
    def amount_pence(self) -> int | None: ...

    @property
    def currency(self) -> str: ...

    @property
    def uploaded_by(self) -> int | None: ...


def counts_towards(callback: CallbackRow, invoice: PaymentTerms, *, valid_at: datetime | None = None,
                   require_live: bool = True) -> bool:
    """Whether ``callback`` counts towards ``invoice``'s call-back requirement: an **authentic** attestation
    (``signature_valid``), live, CONFIRMED with all six checks, for the invoice's payee mandate, amount and currency,
    through a number that was independently verified and not yet retired when dialled (:attr:`CallbackRow.number_valid`),
    by a performer independent of the invoice, the supplier, the number and the payee
    (:meth:`CallbackRow.excluded_confirmers`) - the Python mirror of ``confirmed_callback_users`` minus the uploader
    (migrations 0007/0013/0014, which cannot check either signature).

    The performer's signing key must not have been revoked by ``valid_at`` - by now when it is ``None``, while the
    invoice is unpaid (:meth:`CallbackRow.trusted_at`; security review round 2, C). ``valid_at`` re-evaluates a
    sign-off as it was made (an approval's ``signed_at``; the stage 2 behind a mandate activation, which is exempt from
    later revocations). ``require_live=False`` only for the evidence of a mandate activation that has already happened
    (:mod:`paycheck.policy.activation`)."""
    return (callback.trusted_at(valid_at) and (callback.live or not require_live)
            and callback.outcome == "CONFIRMED" and callback.fully_checked and invoice.payee_mandate_id is not None
            and callback.mandate_id == invoice.payee_mandate_id and callback.amount_pence == invoice.amount_pence
            and callback.currency == invoice.currency and callback.number_valid
            and callback.performed_by not in callback.excluded_confirmers(invoice.uploaded_by))


def counted_callbacks(callbacks: Iterable[CallbackRow], invoice: PaymentTerms, *,
                      valid_at: datetime | None = None) -> list[CallbackRow]:
    return [c for c in callbacks if counts_towards(c, invoice, valid_at=valid_at)]


def confirming_users(callbacks: Iterable[CallbackRow], invoice: PaymentTerms, *,
                     valid_at: datetime | None = None) -> set[int]:
    """Distinct users whose authentic call-back counts towards the requirement (see :func:`counts_towards`): a
    current evaluation by default (recording, stage 1, stage 2, export, views); re-verification of a sign-off as it
    was made passes the approval's ``signed_at``."""
    return {c.performed_by for c in counted_callbacks(callbacks, invoice, valid_at=valid_at)}


def relied_on_callbacks(callbacks: Iterable[CallbackRow], invoice: PaymentTerms, *,
                        valid_at: datetime | None = None) -> tuple[str, ...]:
    """Sorted lower-case hex SHA-256 of the statements of the call-backs counted towards the requirement - the
    ``callbacks`` an approval statement (version 2) commits to (:mod:`paycheck.policy.statement`)."""
    return tuple(sorted({c.statement_digest for c in counted_callbacks(callbacks, invoice, valid_at=valid_at)
                         if c.statement_digest is not None}))


def confirmer_exclusions(conn: psycopg.Connection[Any], *, invoice_id: int, uploaded_by: int | None) -> frozenset[int]:
    """Who can never confirm a call-back for the invoice, whatever number they dial (N3): the uploader, the supplier's
    creator and the proposer of the payee mandate (a number's own proposer and verifier are excluded per number)."""
    row = fetch_one(conn, "SELECT s.created_by AS creator, m.proposed_by AS proposer FROM invoice i "
                          "LEFT JOIN supplier s ON s.supplier_id = i.supplier_id "
                          "LEFT JOIN bank_mandate m ON m.mandate_id = i.payee_mandate_id WHERE i.invoice_id = %s",
                    (invoice_id,))
    candidates = [uploaded_by, *((row["creator"], row["proposer"]) if row else ())]
    return frozenset(int(u) for u in candidates if u is not None)


def payee_changing(conn: psycopg.Connection[Any], keyring: Keyring, *, invoice_id: int, mandate_id: int | None,
                   assessment_id: int | None) -> bool:
    """P-1/P-2: the payee is a PROPOSED mandate, the assessment recorded ``UNPROVEN_MANDATE`` at analysis, or an
    ACTIVE mandate never paid before - "paid" meaning a BATCHED historical import or an item of a batch whose manifest
    signature verifies (:func:`paycheck.ledger.repository.mandate_paid_before`; never a row the application role could
    fabricate). The SQL ``payee_changing`` (0013) cannot verify the manifest and counts every batch item: Python is
    authoritative and at least as strict."""
    if mandate_id is None:
        return False
    row = fetch_one(
        conn,
        "SELECT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = %(m)s AND m.status = 'PROPOSED') "
        "OR EXISTS (SELECT 1 FROM assessment_reason r WHERE r.assessment_id = %(a)s AND r.reason_code = 'UNPROVEN_MANDATE') "
        "AS changing",
        {"m": mandate_id, "a": assessment_id},
    )
    if row and row["changing"]:
        return True
    return not repo.mandate_paid_before(conn, keyring, mandate_id, excluding_invoice_id=invoice_id)


def callbacks_required(conn: psycopg.Connection[Any], keyring: Keyring, *, invoice_id: int, mandate_id: int | None,
                       assessment_id: int | None, hold_required: bool) -> int:
    """2 for a payee-changing invoice, 1 for any other held invoice, else 0 (see the module docstring)."""
    if payee_changing(conn, keyring, invoice_id=invoice_id, mandate_id=mandate_id, assessment_id=assessment_id):
        return 2
    return 1 if hold_required else 0


# Fields that decide whom the invoice pays or how much (supplier identity, bank details, amount, currency): their
# corrector may not give stage 2 (finding F5; ``approval_sod_guard`` lists the same names).
TERM_FIELDS: tuple[str, ...] = ("sort_code", "account_number", "iban", "account_name", "total_amount", "currency",
                                "supplier_name", "vat_number", "company_number")


def term_correctors(conn: psycopg.Connection[Any], invoice_id: int) -> frozenset[int]:
    """Users who corrected a payment-term field of the invoice (:data:`TERM_FIELDS`)."""
    rows = fetch_all(conn, "SELECT DISTINCT corrected_by FROM field_correction WHERE invoice_id = %s "
                           "AND field_name = ANY(%s)", (invoice_id, list(TERM_FIELDS)))
    return frozenset(int(r["corrected_by"]) for r in rows)


def user_refs(conn: psycopg.Connection[Any], user_ids: Iterable[int | None]) -> dict[int, UserRef]:
    ids = sorted({uid for uid in user_ids if uid is not None})
    if not ids:
        return {}
    rows = fetch_all(conn, "SELECT user_id, public_id::text AS public_id, display_name FROM app_user WHERE user_id = ANY(%s)",
                     (ids,))
    return {int(r["user_id"]): UserRef(id=str(r["public_id"]), display_name=str(r["display_name"])) for r in rows}


def user_has_role(conn: psycopg.Connection[Any], user_id: int, role: str) -> bool:
    rows = fetch_all(
        conn,
        "SELECT 1 FROM user_role ur JOIN app_user u ON u.user_id = ur.user_id "
        "WHERE ur.user_id = %s AND ur.role_code = %s AND u.is_active",
        (user_id, role),
    )
    return bool(rows)
