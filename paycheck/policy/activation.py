"""Signed mandate activations (security review finding F1; threats T03, T09, T35; invariant DB-8; migration 0006).

A mandate becomes payable only through an **activation statement** signed by the person - or, for the owner-run
ledger import, the key ring - that activated it. The statement is canonical JSON signed under the domain
``b"PAYCHECK-MANDATE-ACTIVATION-V1"``:

================  ==============================================================================================
``v`` / ``type``  ``1`` / ``"paycheck.mandate-activation"``
``mandate``       mandate public id
``supplier``      supplier public id
``account_mac``   hex HMAC blind index of the account (``bank_mandate.account_bidx``)
``version``       mandate version
``source``        ``INVOICE``, ``MANUAL``, ``ONBOARDING`` or ``HISTORICAL_IMPORT``
``proposer``      proposer public id (``null`` for an import)
``activator``     activator public id, or ``"ledger-import"``
``evidence``      stage 2 of an invoice: ``{"invoice", "stage2_statement_sha256"}``; the supplier page:
                  ``{"callbacks": [...]}`` (the live, authentic CONFIRMED call-backs recorded against the mandate -
                  usually none, which is why policy P-2 holds its first payment for two call-backs); an import:
                  ``{"import": ...}``
``activated_at``  ISO-8601 UTC with microseconds (identical to ``bank_mandate.activated_at``)
``nonce``         128 random bits
================  ==============================================================================================

:func:`activation_problems` re-verifies a mandate the way export verifies approvals: the stored hash, the
signature (users through :func:`paycheck.policy.signatures.user_signature_valid` - key ownership, validity window,
certificate; imports against the key ring), the statement **rebuilt from the current mandate, supplier and users**
and byte-compared (only nonce and evidence are taken from the stored bytes, and the evidence is then checked
against the database: the invoice, its live stage-2 signature by the activator and the call-backs that stage-2
statement commits to - two independent, authentic confirmations - or the listed call-backs, each authentic).
Export refuses a batch whose payee mandate fails; ingestion treats such a mandate as no verified mandate. A single
UPDATE with the application's database credentials therefore no longer yields a payable mandate: it cannot produce
the signature - neither the activator's nor, since security review round 2 (N1), the call-back performers'.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

import psycopg

from paycheck.auth.signing import MANDATE_ACTIVATION_DOMAIN
from paycheck.canonical import canonical_json
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_one
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice_by_id
from paycheck.policy.records import (
    approvals_for,
    callbacks_for,
    callbacks_for_mandate,
    counts_towards,
    live_approval,
)
from paycheck.policy.signatures import sign_as_user, user_signature_valid
from paycheck.policy.statement import NONCE_RE, committed_callbacks, format_timestamp, new_nonce

ACTIVATION_DOMAIN: Final = MANDATE_ACTIVATION_DOMAIN  # b"PAYCHECK-MANDATE-ACTIVATION-V1" (security core)
ACTIVATION_TYPE: Final = "paycheck.mandate-activation"
ACTIVATION_VERSION: Final = 1
IMPORT_ACTIVATOR: Final = "ledger-import"
IMPORT_SIGNING_PURPOSE: Final = "ledger-import-signing"


@dataclass(frozen=True)
class ActivationRow:
    mandate_id: int
    activator_id: int | None
    signing_key_id: int | None
    import_key_id: str | None
    statement: bytes
    statement_sha256: bytes
    signature: bytes
    activated_at: datetime


def build_statement(*, mandate: repo.MandateRow, supplier_public_id: str, proposer: str | None, activator: str,
                    evidence: dict[str, Any], activated_at: datetime, nonce: str) -> bytes:
    if not NONCE_RE.fullmatch(nonce):
        raise ValueError("activation nonce must be 32 lower-case hex characters")
    return canonical_json({
        "v": ACTIVATION_VERSION,
        "type": ACTIVATION_TYPE,
        "mandate": mandate.public_id,
        "supplier": supplier_public_id,
        "account_mac": mandate.account_bidx.hex(),
        "version": mandate.version,
        "source": mandate.source,
        "proposer": proposer,
        "activator": activator,
        "evidence": evidence,
        "activated_at": format_timestamp(activated_at),
        "nonce": nonce,
    })


def _body(statement: bytes) -> dict[str, Any] | None:
    try:
        body = json.loads(bytes(statement).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (not isinstance(body, dict) or body.get("v") != ACTIVATION_VERSION or body.get("type") != ACTIVATION_TYPE
            or not isinstance(body.get("nonce"), str) or not NONCE_RE.fullmatch(body["nonce"])
            or not isinstance(body.get("evidence"), dict)):
        return None
    return body


def get_activation(conn: psycopg.Connection[Any], mandate_id: int) -> ActivationRow | None:
    row = fetch_one(conn, "SELECT mandate_id, activator_id, signing_key_id, import_key_id, statement, statement_sha256, "
                          "signature, activated_at FROM mandate_activation WHERE mandate_id = %s", (mandate_id,))
    if row is None:
        return None
    return ActivationRow(mandate_id=int(row["mandate_id"]), activator_id=row["activator_id"],
                         signing_key_id=row["signing_key_id"], import_key_id=row["import_key_id"],
                         statement=bytes(row["statement"]), statement_sha256=bytes(row["statement_sha256"]),
                         signature=bytes(row["signature"]), activated_at=row["activated_at"])


def _insert(conn: psycopg.Connection[Any], *, mandate_id: int, activator_id: int | None, signing_key_id: int | None,
            import_key_id: str | None, statement: bytes, signature: bytes, activated_at: datetime) -> None:
    execute(conn, "INSERT INTO mandate_activation (mandate_id, activator_id, signing_key_id, import_key_id, statement, "
                  "statement_sha256, signature, activated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (mandate_id, activator_id, signing_key_id, import_key_id, statement, hashlib.sha256(statement).digest(),
             signature, activated_at))


def _public_id(conn: psycopg.Connection[Any], user_id: int | None) -> str | None:
    if user_id is None:
        return None
    row = fetch_one(conn, "SELECT public_id::text AS id FROM app_user WHERE user_id = %s", (user_id,))
    return str(row["id"]) if row else None


def _supplier_public_id(conn: psycopg.Connection[Any], supplier_id: int) -> str:
    supplier = repo.get_supplier(conn, supplier_id)
    if supplier is None:  # pragma: no cover - FK
        raise IntegrityFailure(detail="mandate without supplier")
    return supplier.public_id


# ------------------------------------------------------------------------------------------------------ signing
def sign_user_activation(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal, *,
                         password: str, mandate: repo.MandateRow, evidence: dict[str, Any], at: datetime) -> str:
    """Sign and store the activation of ``mandate`` by ``principal`` (inside the activation transaction, after
    step-up). Returns the statement's SHA-256 hex for the audit event."""
    statement = build_statement(mandate=mandate, supplier_public_id=_supplier_public_id(conn, mandate.supplier_id),
                                proposer=_public_id(conn, mandate.proposed_by), activator=principal.public_id,
                                evidence=evidence, activated_at=at, nonce=new_nonce())
    signed = sign_as_user(conn, context, principal, password=password, statement=statement, domain=ACTIVATION_DOMAIN)
    _insert(conn, mandate_id=mandate.mandate_id, activator_id=principal.user_id, signing_key_id=signed.signing_key_id,
            import_key_id=None, statement=statement, signature=signed.signature, activated_at=at)
    return hashlib.sha256(statement).hexdigest()


def sign_import_activation(owner_conn: psycopg.Connection[Any], keyring: Keyring, mandate: repo.MandateRow, *,
                           evidence: dict[str, Any]) -> None:
    """Owner-run ledger import: sign an imported mandate's activation with the key ring's import key (DB-9)."""
    if mandate.activated_at is None:
        raise ValueError("only an activated mandate has an activation")
    statement = build_statement(mandate=mandate, supplier_public_id=_supplier_public_id(owner_conn, mandate.supplier_id),
                                proposer=None, activator=IMPORT_ACTIVATOR, evidence=evidence,
                                activated_at=mandate.activated_at, nonce=new_nonce())
    key = keyring.signing_key(IMPORT_SIGNING_PURPOSE)
    signature = crypto_signing.sign(key, ACTIVATION_DOMAIN, statement)
    if not crypto_signing.verify(crypto_signing.public_key_bytes(key), ACTIVATION_DOMAIN, statement, signature):
        raise IntegrityFailure(detail="import activation failed self-verification")  # pragma: no cover
    _insert(owner_conn, mandate_id=mandate.mandate_id, activator_id=None, signing_key_id=None,
            import_key_id=keyring.active_key_id, statement=statement, signature=signature,
            activated_at=mandate.activated_at)


# ------------------------------------------------------------------------------------------------- verification
def _import_signature_valid(keyring: Keyring, key_id: str, statement: bytes, signature: bytes) -> bool:
    try:
        public_key = crypto_signing.public_key_bytes(keyring.signing_key(IMPORT_SIGNING_PURPOSE, key_id))
    except ConfigurationError:  # key id no longer in the key ring
        return False
    return crypto_signing.verify(public_key, ACTIVATION_DOMAIN, statement, signature)


def _invoice_evidence_problems(conn: psycopg.Connection[Any], context: WorkflowContext, mandate: repo.MandateRow,
                               activator_id: int, evidence: dict[str, Any]) -> list[str]:
    """Stage-2 evidence: the invoice pays this mandate, its live stage-2 signature is the activator's and is the one
    named, and the call-backs that stage-2 statement commits to (version 2: the activator's signature over its digest
    fixes them) are two authentic confirmations of this mandate and amount by two independent users - neither the
    uploader nor the activator (security review round 2, N1: a forged call-back row counts for nothing)."""
    if set(evidence) != {"invoice", "stage2_statement_sha256"}:
        return ["activation_evidence"]
    row = fetch_one(conn, "SELECT invoice_id, payee_mandate_id FROM invoice WHERE public_id::text = %s "
                          "AND source = 'UPLOAD'", (str(evidence["invoice"]),))
    if row is None or row["payee_mandate_id"] != mandate.mandate_id:
        return ["activation_evidence"]
    invoice = get_invoice_by_id(conn, int(row["invoice_id"]))
    stage2 = live_approval(approvals_for(conn, invoice.invoice_id), 2)
    if (stage2 is None or stage2.approver_id != activator_id
            or not hmac.compare_digest(stage2.statement_sha256.hex(), str(evidence["stage2_statement_sha256"]))):
        return ["activation_evidence"]
    committed = set(committed_callbacks(stage2.statement) or ())
    # Numbers on file as of the sign-off (a number retired since does not undo a confirmation relied on). Liveness is
    # not required here: after AUTHORISED nothing legitimate invalidates a call-back, and a mandate's activation must
    # not become revocable by whoever can set invalidated_at (the invoice's own export still requires live ones).
    relied = [c for c in callbacks_for(conn, context, invoice.invoice_id)
              if c.statement_digest in committed
              and counts_towards(c, invoice, valid_at=stage2.signed_at, require_live=False)]
    confirmers = {c.performed_by for c in relied}
    if len(confirmers) < 2 or activator_id in confirmers:
        return ["activation_callbacks"]
    return []


def _callback_evidence_problems(conn: psycopg.Connection[Any], context: WorkflowContext, mandate: repo.MandateRow,
                                evidence: dict[str, Any]) -> list[str]:
    """Supplier-page evidence: every listed call-back is an authentic CONFIRMED call-back of this mandate."""
    listed = evidence.get("callbacks")
    if set(evidence) != {"callbacks"} or not isinstance(listed, list) or not all(isinstance(c, str) for c in listed):
        return ["activation_evidence"]
    if not listed:
        return []
    authentic = {c.public_id for c in callbacks_for_mandate(conn, context, mandate.mandate_id)
                 if c.signature_valid and c.outcome == "CONFIRMED"}
    return [] if set(listed) <= authentic else ["activation_evidence"]


def activation_problems(conn: psycopg.Connection[Any], context: WorkflowContext, mandate: repo.MandateRow) -> list[str]:
    """Why ``mandate``'s activation does not verify; empty list = verified (see the module docstring).

    Problem codes (PII-free, for ``security.signature_invalid``): ``activation_missing``, ``activation_hash``,
    ``activation_malformed``, ``activation_signature``, ``activation_mismatch``, ``activation_rules``,
    ``activation_evidence``, ``activation_callbacks``.
    """
    activation = get_activation(conn, mandate.mandate_id)
    if activation is None or mandate.activated_at is None:
        return ["activation_missing"]
    if not hmac.compare_digest(hashlib.sha256(activation.statement).digest(), activation.statement_sha256):
        return ["activation_hash"]
    body = _body(activation.statement)
    if body is None:
        return ["activation_malformed"]
    problems: list[str] = []
    if activation.import_key_id is not None:
        activator = IMPORT_ACTIVATOR
        signed = _import_signature_valid(context.keyring, activation.import_key_id, activation.statement,
                                         activation.signature)
        if mandate.source != "HISTORICAL_IMPORT" or activation.activator_id is not None:
            problems.append("activation_rules")
    else:
        activator = _public_id(conn, activation.activator_id) or ""
        signed = (activation.activator_id is not None and activation.signing_key_id is not None
                  and user_signature_valid(conn, context, user_id=activation.activator_id,
                                           signing_key_id=activation.signing_key_id, statement=activation.statement,
                                           signature=activation.signature, signed_at=activation.activated_at,
                                           domain=ACTIVATION_DOMAIN))
        if (mandate.source == "HISTORICAL_IMPORT" or mandate.proposed_by is None
                or mandate.proposed_by == activation.activator_id or mandate.activated_by != activation.activator_id):
            problems.append("activation_rules")
    if not signed:
        problems.append("activation_signature")
    try:
        expected = build_statement(mandate=mandate, supplier_public_id=_supplier_public_id(conn, mandate.supplier_id),
                                   proposer=_public_id(conn, mandate.proposed_by), activator=activator,
                                   evidence=body["evidence"], activated_at=mandate.activated_at, nonce=body["nonce"])
    except (ValueError, TypeError):
        expected = b""
    if activation.activated_at != mandate.activated_at or not hmac.compare_digest(expected, activation.statement):
        problems.append("activation_mismatch")
    evidence = body["evidence"]
    if activation.import_key_id is not None:
        if set(evidence) != {"import"}:
            problems.append("activation_evidence")
    elif "invoice" in evidence and activation.activator_id is not None:
        problems += _invoice_evidence_problems(conn, context, mandate, activation.activator_id, evidence)
    else:
        problems += _callback_evidence_problems(conn, context, mandate, evidence)
    return sorted(set(problems))


def activation_verified(conn: psycopg.Connection[Any], context: WorkflowContext, mandate: repo.MandateRow) -> bool:
    return not activation_problems(conn, context, mandate)
