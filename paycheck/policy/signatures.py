"""User signatures on workflow statements - approvals and mandate activations (findings F1, F2; T08, T17; C15).

One place signs and one place verifies, so every statement kind follows the same rules; both delegate to the
security core (:class:`~paycheck.auth.signing.ApprovalSigningService`):

* **Signing** (:func:`sign_as_user`): ``sign_statement`` with the user's live, server-certified, password-wrapped
  Ed25519 key, unwrapped with the password the user has just given for step-up (the caller runs step-up first),
  under the statement kind's domain (``domain || 0x00 || statement``), verified again after signing.
* **Verification** (:func:`user_signature_valid`): ``verify_user_signature`` - the key must belong to the claimed
  signer, carry the key ring's certificate for that user and have been valid when the statement was signed
  (``created_at <= signed_at < revoked_at``). A key row planted for an approver with the application's database
  credentials (finding F2) has no certificate, so nothing it signs verifies - neither an approval nor a mandate
  activation.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg

from paycheck.interfaces import Principal, SignedStatement
from paycheck.policy.context import WorkflowContext


def sign_as_user(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal, *, password: str,
                 statement: bytes, domain: bytes) -> SignedStatement:
    """Sign ``statement`` under ``domain`` with the principal's live certified key (after step-up)."""
    return context.signing.sign_statement(conn, user_id=principal.user_id, user_public_id=principal.public_id,
                                          password=password, domain=domain, statement=statement)


def user_signature_valid(conn: psycopg.Connection[Any], context: WorkflowContext, *, user_id: int, signing_key_id: int,
                         statement: bytes, signature: bytes, signed_at: datetime, domain: bytes) -> bool:
    """The signer owns the certified key, it was valid at ``signed_at``, and the signature verifies under ``domain``."""
    return context.signing.verify_user_signature(conn, user_id=user_id, signing_key_id=signing_key_id,
                                                 signed_at=signed_at, domain=domain, statement=statement,
                                                 signature=signature)
