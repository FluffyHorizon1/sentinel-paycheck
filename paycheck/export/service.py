"""Signed payment batches: the only way money leaves PayCheck (threats T10, T14, T16; invariants DB-2..DB-5).

``create_batch`` (FINANCE_APPROVER, step-up):

1. step-up on an idle connection (password + fresh TOTP);
2. one transaction: the AUTHORISED invoices are locked ``FOR UPDATE`` (in id order - no deadlocks). With an empty
   ``invoice_ids`` list every AUTHORISED invoice paying a currently ACTIVE UK mandate is taken; explicitly listed
   invoices that are not payable are an error, never silently dropped;
3. **re-verification of every invoice** (:func:`paycheck.policy.verification.payment_problems`): both approval
   signatures (key owned by the approver and valid when signed - F2), the statements *rebuilt from current database
   values* and byte-compared, dual control, acknowledgement coverage, the call-backs the approvals committed to
   (statement version 2: each exists, is live and is its performer's authentic signed attestation, and the committed
   set alone has the two independent confirmers a payee-changing invoice needs; checker neither a confirmer nor a
   corrector - F4/F5/N1) and the payee mandate's **signed activation** (F1). A call-back added, invalidated or altered
   after sign-off changes the rebuilt statement. Since security review round 2 (C), an approval or committed
   call-back whose signer's key has been revoked since no longer counts (``signature_key_revoked``,
   ``callback_key_revoked``). Any problem refuses the whole batch: the transaction rolls back, a critical
   ``security.signature_invalid`` (``stage: export``) is appended per affected invoice in a separate committed
   transaction, and the caller gets ``500 INTEGRITY_FAILURE``. Not payable - and skipped, or ``409`` when selected
   explicitly - is an invoice whose payee is no longer the supplier's ACTIVE mandate, a non-GBP or non-UK payee, and
   (round 2, G) a never-paid mandate activated less than ``new_payee_cooling_off_hours`` ago (first-payment
   cooling-off, default 24 h);
4. payees decrypted in memory, the CSV rendered (:mod:`paycheck.export.csvfile`), **encrypted at rest** with
   AES-256-GCM (``FieldContext("payment_batch", "file", <batch public id>)``) and written ``0600`` under
   ``settings.exports_dir`` named by the ciphertext's SHA-256; the canonical manifest - whose ``file_sha256`` is the
   plaintext's digest - is signed (:mod:`paycheck.export.manifest`);
5. ``payment_batch`` + ``payment_batch_item`` rows (DB-5: one batch per invoice, item terms = authorised terms,
   payee mandate ACTIVE), invoices AUTHORISED -> BATCHED, ``export.created``. Audit last.

A concurrent second export waits on the row locks and then finds no AUTHORISED invoices (``409``); the
``UNIQUE (invoice_id)`` on batch items is the database backstop against double payment.

``download`` re-reads the file (``O_NOFOLLOW``, bounded), checks the ciphertext against its name, decrypts it
(GCM authentication binds it to the batch), re-verifies the plaintext's SHA-256 against the batch and the manifest
signature before serving it, and audits ``export.downloaded``. (Batches written before files were encrypted are
named by the plaintext digest and read as before.) Once the retention schedule has
deleted the file (rule ``payment_export``, ``payment_batch.file_purged_at``; :mod:`paycheck.retention`) a download is
refused with ``404`` and audited as ``export.download_refused``; the batch, its manifest and signature remain.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import psycopg

from paycheck.api.schemas import ExportView, UserRef
from paycheck.contracts import InvoiceState
from paycheck.crypto.aead import FieldContext, decrypt_field_bytes, encrypt_field
from paycheck.crypto.signing import key_fingerprint
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import ConfigurationError, IntegrityFailure, NotFound, StateConflict, ValidationFailed
from paycheck.export.csvfile import FILE_FORMAT, PaymentLine, render_csv
from paycheck.export.manifest import build_manifest, export_public_key, parse_manifest, sign_manifest, verify_manifest
from paycheck.ingest.storage import ContentStore, sha256_hex
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.ledger.repository import new_public_id
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, invoice_from_row, transition, valid_public_id
from paycheck.policy.records import approvals_for, callbacks_for, live_approval, user_refs
from paycheck.policy.statement import format_timestamp
from paycheck.policy.verification import payment_problems

logger = logging.getLogger("paycheck.export")

MAX_BATCH = 500
MAX_PAYMENT_DAYS_AHEAD = 90
MAX_EXPORT_BYTES = 8 * 1024 * 1024


class _BatchRefused(Exception):
    def __init__(self, problems: dict[str, list[str]]) -> None:
        super().__init__("payment batch refused")
        self.problems = problems


def export_store(context: WorkflowContext) -> ContentStore:
    return ContentStore(context.settings.exports_dir, max_bytes=MAX_EXPORT_BYTES)


def file_context(batch_public_id: str) -> FieldContext:
    """AAD of an encrypted payment file: a file copied to another batch fails authentication."""
    return FieldContext("payment_batch", "file", batch_public_id)


def _lock_invoices(conn: psycopg.Connection[Any], invoice_ids: list[str]) -> list[InvoiceRow]:
    if invoice_ids:
        rows = fetch_all(
            conn,
            "SELECT i.invoice_id, i.public_id::text AS public_id, i.source, i.supplier_id, i.file_id, i.message_id, "
            "i.invoice_number, i.invoice_date, i.due_date, i.currency, i.amount_pence, i.payee_mandate_id, "
            "i.bank_details_changed, i.document_producer, i.state, i.state_version, i.hold_required, i.risk_score, "
            "i.risk_band, i.current_assessment_id, i.uploaded_by, i.submitted_at, i.created_at "
            "FROM invoice i WHERE i.public_id = ANY(%s::uuid[]) AND i.source = 'UPLOAD' ORDER BY i.invoice_id FOR UPDATE",
            (invoice_ids,),
        )
        if len(rows) != len(invoice_ids):
            raise NotFound("One or more invoices were not found.")
        invoices = [invoice_from_row(r) for r in rows]
        if any(i.state is not InvoiceState.AUTHORISED for i in invoices):
            raise StateConflict("Every selected invoice must be authorised and not yet paid.")
        return invoices
    rows = fetch_all(
        conn,
        "SELECT i.invoice_id, i.public_id::text AS public_id, i.source, i.supplier_id, i.file_id, i.message_id, "
        "i.invoice_number, i.invoice_date, i.due_date, i.currency, i.amount_pence, i.payee_mandate_id, "
        "i.bank_details_changed, i.document_producer, i.state, i.state_version, i.hold_required, i.risk_score, "
        "i.risk_band, i.current_assessment_id, i.uploaded_by, i.submitted_at, i.created_at "
        "FROM invoice i WHERE i.state = 'AUTHORISED' AND i.source = 'UPLOAD' ORDER BY i.invoice_id LIMIT %s FOR UPDATE",
        (MAX_BATCH,),
    )
    return [invoice_from_row(r) for r in rows]


@dataclass(frozen=True)
class _Payable:
    invoice: InvoiceRow
    mandate: repo.MandateRow
    line: PaymentLine
    statement_digests: tuple[str, str]


def _payable(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow) -> _Payable | str:
    """The payment line for an invoice, or a reason string why it is not payable in a UK bulk file."""
    if invoice.payee_mandate_id is None or invoice.amount_pence is None or invoice.supplier_id is None:
        return "terms_incomplete"
    if invoice.currency != "GBP":
        return "currency"
    mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
    if mandate is None or mandate.status != "ACTIVE" or mandate.supplier_id != invoice.supplier_id:
        return "mandate_not_active"
    if _cooling_off(conn, context, invoice, mandate):
        return "cooling_off"
    details = repo.decrypt_mandate(context.keyring, mandate)
    pair = details.domestic_pair()
    if pair is None:
        return "not_uk_account"
    supplier = repo.get_supplier(conn, invoice.supplier_id)
    approvals = approvals_for(conn, invoice.invoice_id)
    stage1, stage2 = live_approval(approvals, 1), live_approval(approvals, 2)
    digests = (stage1.statement_sha256.hex() if stage1 else "", stage2.statement_sha256.hex() if stage2 else "")
    line = PaymentLine(payee_name=details.account_name or (supplier.legal_name if supplier else "SUPPLIER"),
                       sort_code=pair[0], account_number=pair[1], amount_pence=invoice.amount_pence,
                       reference=invoice.invoice_number or invoice.public_id[:8])
    return _Payable(invoice, mandate, line, digests)


def _cooling_off(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                 mandate: repo.MandateRow) -> bool:
    """First-payment cooling-off (workflow round 2, G): a never-paid mandate activated less than
    ``new_payee_cooling_off_hours`` ago is not paid yet - time for the genuine supplier, or a colleague, to notice a
    fraudulent change before the money moves (0 disables it)."""
    hours = context.settings.new_payee_cooling_off_hours
    if hours <= 0 or mandate.activated_at is None or context.clock.now() - mandate.activated_at >= timedelta(hours=hours):
        return False
    return not repo.mandate_paid_before(conn, context.keyring, mandate.mandate_id, excluding_invoice_id=invoice.invoice_id)


def _today(context: WorkflowContext) -> date:
    return context.clock.now().astimezone(ZoneInfo(context.settings.timezone)).date()


def create_batch(
    context: WorkflowContext,
    principal: Principal,
    *,
    invoice_ids: list[str],
    payment_date: date,
    password: str,
    totp_code: str,
) -> str:
    """Create and sign one payment batch; returns its public id (see the module docstring)."""
    today = _today(context)
    if not today <= payment_date <= today + timedelta(days=MAX_PAYMENT_DAYS_AHEAD):
        raise ValidationFailed(f"The payment date must be between today and {MAX_PAYMENT_DAYS_AHEAD} days ahead.")
    wanted = sorted({i for i in invoice_ids})
    if any(not valid_public_id(i) for i in wanted) or len(wanted) > MAX_BATCH:
        raise ValidationFailed("The invoice selection is not valid.")
    with context.database.connection() as conn:
        context.step_up(conn, principal, password=password, totp_code=totp_code)
    try:
        return _create(context, principal, wanted, payment_date)
    except _BatchRefused as refused:
        with context.database.transaction() as conn:
            for invoice_public_id, problems in sorted(refused.problems.items()):
                codes: list[str | int | bool | None] = list(problems[:16])
                context.audit.append(conn, action="security.signature_invalid", actor_user_id=principal.user_id,
                                     object_type="invoice", object_id=invoice_public_id,
                                     details={"problems": codes, "stage": "export", "severity": "critical"})
        logger.error("payment batch refused: %d invoice(s) failed re-verification", len(refused.problems))
        raise IntegrityFailure("An approval could not be re-verified; the payment batch was not created.",
                               detail="export refused by re-verification") from None


def _create(context: WorkflowContext, principal: Principal, wanted: list[str], payment_date: date) -> str:
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoices = _lock_invoices(conn, wanted)
        payable: list[_Payable] = []
        skipped = 0
        problems: dict[str, list[str]] = {}
        for invoice in invoices:
            # Integrity first: a tampered invoice is a security event, never merely "not payable". The call-backs are
            # re-verified as they load (signature + rebuilt statement); only authentic ones can satisfy the checks.
            found = payment_problems(conn, context, invoice, approvals_for(conn, invoice.invoice_id),
                                     callbacks_for(conn, context, invoice.invoice_id))
            if found:
                problems[invoice.public_id] = found
                continue
            candidate = _payable(conn, context, invoice)
            if isinstance(candidate, str):
                if wanted and candidate == "cooling_off":
                    raise StateConflict(f"A selected invoice pays new bank details activated less than "
                                        f"{context.settings.new_payee_cooling_off_hours} hours ago; it can be paid "
                                        "after the cooling-off period.")
                if wanted:
                    raise StateConflict("A selected invoice cannot be paid by bulk transfer (payee or currency).")
                skipped += 1
                continue
            payable.append(candidate)
        if problems:
            raise _BatchRefused(problems)
        if not payable:
            raise StateConflict("No authorised invoices are ready for payment.")
        payable.sort(key=lambda p: p.invoice.public_id)
        content = render_csv(p.line for p in payable)
        file_sha = sha256_hex(content)
        batch_public_id = new_public_id()
        sealed = encrypt_field(context.keyring, content, file_context(batch_public_id))
        storage_name = sha256_hex(sealed)  # random nonce: every attempt writes a new name
        store = export_store(context)
        if not store.put_named(storage_name, sealed):  # pragma: no cover - a 256-bit collision
            store.get_named(storage_name, expected_sha256=storage_name)
        total = sum(p.line.amount_pence for p in payable)
        manifest = build_manifest({
            "batch_id": batch_public_id,
            "created_at": format_timestamp(now),
            "created_by": principal.public_id,
            "payment_date": payment_date.isoformat(),
            "currency": "GBP",
            "file_format": FILE_FORMAT,
            "file_sha256": file_sha,
            "item_count": len(payable),
            "total_pence": total,
            "signing_key_id": context.keyring.active_key_id,
            "items": [{"invoice": p.invoice.public_id, "mandate": p.mandate.public_id,
                       "amount_pence": p.line.amount_pence, "payee_mac": p.mandate.account_bidx_hex,
                       "approval_statements_sha256": list(p.statement_digests)} for p in payable],
        })
        signature, key_id = sign_manifest(context.keyring, manifest)
        batch = fetch_one(
            conn,
            "INSERT INTO payment_batch (public_id, created_by, created_at, payment_date, item_count, total_pence, "
            "file_sha256, manifest, signature, signing_key_id, storage_name) "
            "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING batch_id",
            (batch_public_id, principal.user_id, now, payment_date, len(payable), total, bytes.fromhex(file_sha),
             manifest, signature, key_id, storage_name),
        )
        if batch is None:  # pragma: no cover
            raise IntegrityFailure(detail="payment batch insert returned no row")
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) VALUES (%s, %s, %s, %s)",
                [(int(batch["batch_id"]), p.invoice.invoice_id, p.mandate.mandate_id, p.line.amount_pence) for p in payable],
            )
        for p in payable:
            transition(conn, events, p.invoice, InvoiceState.BATCHED, actor_user_id=principal.user_id, cause="batched")
        events.add("export.created", actor_user_id=principal.user_id, object_type="payment_batch",
                   object_id=batch_public_id,
                   details={"item_count": len(payable), "total_pence": total, "file_sha256": file_sha,
                            "manifest_sha256": hashlib.sha256(manifest).hexdigest(), "key_id": key_id,
                            "skipped": skipped, "payment_date": payment_date.isoformat()})
        events.flush(conn, context.audit)
    return batch_public_id


# ------------------------------------------------------------------------------------------------- read side
@dataclass(frozen=True)
class BatchRow:
    batch_id: int
    public_id: str
    created_by: int
    created_at: datetime
    payment_date: date
    item_count: int
    total_pence: int
    file_sha256: bytes
    manifest: bytes
    signature: bytes
    signing_key_id: str
    storage_name: str
    file_purged_at: datetime | None


_BATCH_BY_PUBLIC_ID = (
    "SELECT batch_id, public_id::text AS public_id, created_by, created_at, payment_date, item_count, total_pence, "
    "file_sha256, manifest, signature, signing_key_id, storage_name, file_purged_at FROM payment_batch "
    "WHERE public_id = %s::uuid"
)
_RECENT_BATCHES = (
    "SELECT batch_id, public_id::text AS public_id, created_by, created_at, payment_date, item_count, total_pence, "
    "file_sha256, manifest, signature, signing_key_id, storage_name, file_purged_at FROM payment_batch "
    "ORDER BY created_at DESC, batch_id DESC LIMIT %s"
)


def _batch(row: dict[str, Any]) -> BatchRow:
    return BatchRow(batch_id=int(row["batch_id"]), public_id=str(row["public_id"]), created_by=int(row["created_by"]),
                    created_at=row["created_at"], payment_date=row["payment_date"], item_count=int(row["item_count"]),
                    total_pence=int(row["total_pence"]), file_sha256=bytes(row["file_sha256"]),
                    manifest=bytes(row["manifest"]), signature=bytes(row["signature"]),
                    signing_key_id=str(row["signing_key_id"]), storage_name=str(row["storage_name"]),
                    file_purged_at=row["file_purged_at"])


def get_batch(conn: psycopg.Connection[Any], public_id: str) -> BatchRow:
    if not valid_public_id(public_id):
        raise NotFound()
    row = fetch_one(conn, _BATCH_BY_PUBLIC_ID, (public_id,))
    if row is None:
        raise NotFound()
    return _batch(row)


def manifest_valid(context: WorkflowContext, batch: BatchRow) -> bool:
    if not verify_manifest(context.keyring, batch.signing_key_id, batch.manifest, batch.signature):
        return False
    body = parse_manifest(batch.manifest)
    return (body is not None and body.get("file_sha256") == batch.file_sha256.hex() and body.get("batch_id") == batch.public_id
            and body.get("item_count") == batch.item_count and body.get("total_pence") == batch.total_pence)


def _fingerprint(context: WorkflowContext, key_id: str) -> str:
    try:
        return key_fingerprint(export_public_key(context.keyring, key_id))
    except ConfigurationError:  # key id no longer in the key ring
        return "unknown"


def batch_view(context: WorkflowContext, batch: BatchRow, creator: UserRef) -> ExportView:
    return ExportView(id=batch.public_id, created_by=creator, created_at=batch.created_at, payment_date=batch.payment_date,
                      item_count=batch.item_count, total_pence=batch.total_pence, file_sha256=batch.file_sha256.hex(),
                      signature_b64=base64.b64encode(batch.signature).decode("ascii"),
                      key_fingerprint=_fingerprint(context, batch.signing_key_id),
                      signature_valid=manifest_valid(context, batch))


def list_batches(context: WorkflowContext, *, limit: int = 200) -> list[ExportView]:
    with context.database.connection() as conn:
        rows = fetch_all(conn, _RECENT_BATCHES, (limit,))
        batches = [_batch(r) for r in rows]
        users = user_refs(conn, [b.created_by for b in batches])
    return [batch_view(context, b, users[b.created_by]) for b in batches if b.created_by in users]


def created_view(context: WorkflowContext, public_id: str) -> ExportView:
    with context.database.connection() as conn:
        batch = get_batch(conn, public_id)
        creator = user_refs(conn, [batch.created_by])[batch.created_by]
    return batch_view(context, batch, creator)


def download(context: WorkflowContext, principal: Principal, public_id: str) -> tuple[str, bytes]:
    """The CSV, after re-verifying file digest and manifest signature; audited (``export.downloaded``)."""
    with context.database.connection() as conn:
        batch = get_batch(conn, public_id)
    if batch.file_purged_at is not None:
        with context.database.transaction() as conn:
            context.audit.append(conn, action="export.download_refused", actor_user_id=principal.user_id,
                                 object_type="payment_batch", object_id=batch.public_id,
                                 details={"reason": "retention_purged"})
        raise NotFound("The payment file was deleted under the retention schedule; the batch record, its signed "
                       "manifest and signature remain.", detail="payment file purged by retention")
    problem = None
    content = b""
    try:
        content = _read_file(context, batch)
    except (IntegrityFailure, NotFound):
        problem = "file_digest"
    if problem is None and not manifest_valid(context, batch):
        problem = "manifest_signature"
    with context.database.transaction() as conn:
        if problem is not None:
            context.audit.append(conn, action="security.signature_invalid", actor_user_id=principal.user_id,
                                 object_type="payment_batch", object_id=batch.public_id,
                                 details={"problems": [problem], "stage": "download"})
        else:
            context.audit.append(conn, action="export.downloaded", actor_user_id=principal.user_id,
                                 object_type="payment_batch", object_id=batch.public_id,
                                 details={"file_sha256": batch.file_sha256.hex(), "item_count": batch.item_count})
    if problem is not None:
        raise IntegrityFailure("The payment file failed its integrity check and was not served.",
                               detail=f"export download refused: {problem}")
    return f"payment-batch-{batch.public_id}.csv", content


def _read_file(context: WorkflowContext, batch: BatchRow) -> bytes:
    """The plaintext CSV, verified: ciphertext digest = name, GCM bound to the batch, plaintext digest = batch."""
    store = export_store(context)
    if hmac.compare_digest(batch.storage_name, batch.file_sha256.hex()):  # written before files were encrypted
        return store.get_named(batch.storage_name, expected_sha256=batch.file_sha256.hex())
    sealed = store.get_named(batch.storage_name, expected_sha256=batch.storage_name)
    try:
        content = decrypt_field_bytes(context.keyring, sealed, file_context(batch.public_id))
    except UnicodeDecodeError as exc:  # a malformed key id in the header: tampering, like a failed GCM tag
        raise IntegrityFailure(detail="payment file ciphertext header is malformed") from exc
    if not hmac.compare_digest(hashlib.sha256(content).digest(), batch.file_sha256):
        raise IntegrityFailure(detail="decrypted payment file does not match the batch digest")
    return content


def signature_document(context: WorkflowContext, public_id: str) -> dict[str, Any]:
    with context.database.connection() as conn:
        batch = get_batch(conn, public_id)
    body = parse_manifest(batch.manifest)
    if body is None:
        raise IntegrityFailure(detail="stored manifest is not canonical JSON")
    return {
        "manifest": body,
        "signature_b64": base64.b64encode(batch.signature).decode("ascii"),
        "public_key_b64": base64.b64encode(export_public_key(context.keyring, batch.signing_key_id)).decode("ascii"),
    }
