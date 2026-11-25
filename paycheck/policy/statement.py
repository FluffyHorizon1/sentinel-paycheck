"""The canonical approval statement - what an approver's Ed25519 signature actually commits to.

The statement is canonical JSON (:func:`paycheck.canonical.canonical_json`: sorted keys, no floats, UTF-8) and is
signed by the security core under the domain ``b"PAYCHECK-APPROVAL-V1"`` (``domain || 0x00 || statement``), so it
can never be replayed as another kind of signature. It binds every payment term an attacker could want to change
after sign-off (threat T10, control C20) and, since version 2, the call-backs the sign-off relied on (security review
round 2, N1):

=====================  ===============================================================================
``v``                  statement format version (``2``; version 1, without ``callbacks``, is no longer accepted)
``type``               ``"paycheck.approval"``
``invoice``            invoice public id
``stage`` / ``decision``  1 or 2 / ``APPROVE`` or ``REJECT``
``supplier``           supplier public id (``null`` if unmatched)
``amount_pence``       amount in integer minor units
``currency``           ISO 4217 code
``payee_mandate``      public id of the bank mandate the money goes to
``payee_account_mac``  hex HMAC blind index of the destination account (``bank_account_index``)
``assessment_id``      the risk assessment the approver saw
``risk_score``         its score (0..100)
``acknowledged``       sorted reason codes the approver explicitly acknowledged
``callbacks``          sorted lower-case hex SHA-256 of the signed call-back statements counted towards the
                       invoice's call-back requirement when the approver signed
                       (:func:`paycheck.policy.records.relied_on_callbacks`; empty when none was required)
``approver``           approver public id
``signed_at``          ISO-8601 UTC timestamp with microseconds (identical to ``approval.signed_at``)
``nonce``              128 random bits (two approvals of identical terms never produce identical statements)
=====================  ===============================================================================

Verification (:mod:`paycheck.policy.verification`: views and payment export) *rebuilds* this statement from the
current database values - taking only the random nonce from the stored bytes; the ``callbacks`` list is recomputed
from the call-backs that count now (numbers on file as of ``signed_at``) - and byte-compares it with the stored
statement, on top of re-verifying the signature. A post-approval change to amount, payee, supplier, acknowledgements
or to the set of call-backs relied on (one added, invalidated or altered) is therefore detected even if the database
triggers were bypassed by a superuser. Export additionally checks that the committed call-backs exist, are live and
authentic and on their own satisfy the requirement (:func:`committed_callbacks`).
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from paycheck.canonical import canonical_json

STATEMENT_VERSION = 2
STATEMENT_TYPE = "paycheck.approval"
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_STATEMENT_BYTES = 8192
MAX_COMMITTED_CALLBACKS = 32


def new_nonce() -> str:
    return secrets.token_hex(16)


def format_timestamp(moment: datetime) -> str:
    """UTC, microsecond precision - PostgreSQL ``timestamptz`` round-trips it exactly."""
    if moment.tzinfo is None:
        raise ValueError("timestamps in statements must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class StatementTerms:
    invoice_public_id: str
    stage: int
    decision: str
    supplier_public_id: str | None
    amount_pence: int | None
    currency: str
    payee_mandate_public_id: str | None
    payee_account_mac: str | None
    assessment_id: int
    risk_score: int | None
    acknowledged: tuple[str, ...]
    callbacks: tuple[str, ...]  # statement digests of the call-backs relied on (version 2)
    approver_public_id: str
    signed_at: datetime
    nonce: str


def build_statement(terms: StatementTerms) -> bytes:
    if not NONCE_RE.fullmatch(terms.nonce):
        raise ValueError("statement nonce must be 32 lower-case hex characters")
    if len(terms.callbacks) > MAX_COMMITTED_CALLBACKS or not all(DIGEST_RE.fullmatch(d) for d in terms.callbacks):
        raise ValueError("committed call-backs must be lower-case hex SHA-256 digests")
    body = {
        "v": STATEMENT_VERSION,
        "type": STATEMENT_TYPE,
        "invoice": terms.invoice_public_id,
        "stage": terms.stage,
        "decision": terms.decision,
        "supplier": terms.supplier_public_id,
        "amount_pence": terms.amount_pence,
        "currency": terms.currency,
        "payee_mandate": terms.payee_mandate_public_id,
        "payee_account_mac": terms.payee_account_mac,
        "assessment_id": terms.assessment_id,
        "risk_score": terms.risk_score,
        "acknowledged": sorted(set(terms.acknowledged)),
        "callbacks": sorted(set(terms.callbacks)),
        "approver": terms.approver_public_id,
        "signed_at": format_timestamp(terms.signed_at),
        "nonce": terms.nonce,
    }
    statement = canonical_json(body)
    if len(statement) > MAX_STATEMENT_BYTES:
        raise ValueError("approval statement too large")
    return statement


def _body(statement: bytes) -> dict[str, Any] | None:
    try:
        body = json.loads(bytes(statement).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(body, dict) or body.get("v") != STATEMENT_VERSION or body.get("type") != STATEMENT_TYPE:
        return None
    return body


def stored_nonce(statement: bytes) -> str | None:
    """The nonce of a stored statement, or ``None`` if the bytes are not a well-formed version-2 statement."""
    body = _body(statement)
    nonce = body.get("nonce") if body is not None else None
    return nonce if isinstance(nonce, str) and NONCE_RE.fullmatch(nonce) else None


def committed_callbacks(statement: bytes) -> tuple[str, ...] | None:
    """The call-back statement digests a stored version-2 statement commits to (sorted, unique, lower-case hex), or
    ``None`` if the statement is not well-formed."""
    body = _body(statement)
    listed = body.get("callbacks") if body is not None else None
    if (not isinstance(listed, list) or len(listed) > MAX_COMMITTED_CALLBACKS
            or not all(isinstance(d, str) and DIGEST_RE.fullmatch(d) for d in listed) or listed != sorted(set(listed))):
        return None
    return tuple(listed)
