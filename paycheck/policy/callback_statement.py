"""The canonical call-back statement - what a call-back performer's Ed25519 signature commits to (security review
round 2, N1; threats T03, T07, T41; migration 0013).

Every recorded call-back outcome - ``CONFIRMED``, ``DENIED`` and ``NO_ANSWER`` alike - is a signed attestation by the
person who made the call. After step-up the performer signs this statement with their own server-certified,
password-wrapped key (:func:`paycheck.policy.signatures.sign_as_user`) under the domain ``b"PAYCHECK-CALLBACK-V1"``
(``domain || 0x00 || statement``), so it can never be replayed as an approval, an activation or any other kind of
signature. A row written with the application's database credentials alone - which is all a forged call-back is -
carries no signature that verifies, and therefore counts for nothing.

The statement is canonical JSON (:func:`paycheck.canonical.canonical_json`: sorted keys, no floats, UTF-8):

=====================  ===============================================================================
``v``                  statement format version (``1``)
``type``               ``"paycheck.callback"``
``callback``           call-back public id (``callback_verification.public_id``)
``invoice``            invoice public id
``outcome``            ``CONFIRMED``, ``DENIED`` or ``NO_ANSWER``
``supplier``           public id of the supplier phoned (owner of the payee mandate and of the number)
``payee_mandate``      public id of the bank mandate whose details were read back on the call
``payee_account_mac``  hex HMAC blind index of that account (``bank_mandate.account_bidx``)
``amount_pence``       the amount confirmed, integer minor units (``callback_verification.amount_pence``)
``currency``           ISO 4217 code (``callback_verification.currency``)
``contact``            public id of the call-back number dialled (``supplier_contact.public_id``)
``contact_phone_mac``  hex HMAC blind index of that number (``supplier_contact.phone_bidx``)
``checks``             the six checklist items, ``{check_code: bool}`` (keys sorted; ``callback_check`` rows)
``spoke_to_sha256``    hex SHA-256 of the encrypted name of the person spoken to (``spoke_to_ct``)
``notes_sha256``       hex SHA-256 of the encrypted notes (``notes_ct``), ``null`` without notes
``performer``          performer public id
``performed_at``       ISO-8601 UTC with microseconds (identical to ``callback_verification.performed_at``)
``nonce``              128 random bits (two calls with identical facts never produce identical statements)
=====================  ===============================================================================

Verification (:func:`paycheck.policy.records.callbacks_for`, on every load - views, call-back counting, stage 1,
stage 2, activation evidence, export) re-checks the stored hash, the signature (key owned and certified for the
performer, valid at ``performed_at``: :func:`paycheck.policy.signatures.user_signature_valid`) and **rebuilds** the
statement from the current database values - the call-back row, its ``callback_check`` rows, the mandate, the number
and the users; only the nonce is taken from the stored bytes, and the two free-text digests too once the retention
job has purged the ciphertexts (``pii_purged_at``) - and byte-compares it in constant time. A later change to any
column or check of a call-back, even with every trigger disabled, therefore makes it count for nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from paycheck.auth.signing import CALLBACK_DOMAIN as _CALLBACK_DOMAIN
from paycheck.canonical import canonical_json
from paycheck.policy.statement import NONCE_RE, format_timestamp

CALLBACK_DOMAIN: Final = _CALLBACK_DOMAIN  # b"PAYCHECK-CALLBACK-V1" (security core)
CALLBACK_STATEMENT_VERSION: Final = 1
CALLBACK_STATEMENT_TYPE: Final = "paycheck.callback"
CALLBACK_OUTCOMES: Final = frozenset({"CONFIRMED", "DENIED", "NO_ANSWER"})
# The checklist (``callback_check.check_code``; the 0001 CHECK constraint lists the same six codes).
CHECK_CODES: tuple[str, ...] = (
    "USED_NUMBER_ON_FILE",
    "IGNORED_INVOICE_CONTACT_DETAILS",
    "CONFIRMED_SORT_CODE",
    "CONFIRMED_ACCOUNT_NUMBER",
    "CONFIRMED_ACCOUNT_NAME",
    "CONFIRMED_AMOUNT",
)
_CHECK_SET: Final = frozenset(CHECK_CODES)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_STATEMENT_BYTES: Final = 8192


@dataclass(frozen=True)
class CallbackTerms:
    callback_public_id: str
    invoice_public_id: str
    outcome: str
    supplier_public_id: str
    payee_mandate_public_id: str
    payee_account_mac: str
    amount_pence: int
    currency: str
    contact_public_id: str
    contact_phone_mac: str
    checks: Mapping[str, bool]
    spoke_to_sha256: str | None
    notes_sha256: str | None
    performer_public_id: str
    performed_at: datetime
    nonce: str


def ciphertext_digest(blob: bytes | None) -> str | None:
    """Hex SHA-256 of an encrypted free-text column (``None`` stays ``None``)."""
    return None if blob is None else hashlib.sha256(bytes(blob)).hexdigest()


def build_callback_statement(terms: CallbackTerms) -> bytes:
    """The canonical statement bytes (raises :class:`ValueError` for terms outside the format)."""
    if not NONCE_RE.fullmatch(terms.nonce):
        raise ValueError("call-back nonce must be 32 lower-case hex characters")
    if terms.outcome not in CALLBACK_OUTCOMES:
        raise ValueError("unknown call-back outcome")
    if set(terms.checks) != _CHECK_SET or not all(isinstance(v, bool) for v in terms.checks.values()):
        raise ValueError("a call-back statement records exactly the six checklist items")
    for digest in (terms.payee_account_mac, terms.contact_phone_mac, terms.spoke_to_sha256):
        if digest is None or not _HEX64.fullmatch(digest):
            raise ValueError("call-back statement digests must be 64 lower-case hex characters")
    if terms.notes_sha256 is not None and not _HEX64.fullmatch(terms.notes_sha256):
        raise ValueError("call-back statement digests must be 64 lower-case hex characters")
    statement = canonical_json({
        "v": CALLBACK_STATEMENT_VERSION,
        "type": CALLBACK_STATEMENT_TYPE,
        "callback": terms.callback_public_id,
        "invoice": terms.invoice_public_id,
        "outcome": terms.outcome,
        "supplier": terms.supplier_public_id,
        "payee_mandate": terms.payee_mandate_public_id,
        "payee_account_mac": terms.payee_account_mac,
        "amount_pence": terms.amount_pence,
        "currency": terms.currency,
        "contact": terms.contact_public_id,
        "contact_phone_mac": terms.contact_phone_mac,
        "checks": dict(sorted(terms.checks.items())),
        "spoke_to_sha256": terms.spoke_to_sha256,
        "notes_sha256": terms.notes_sha256,
        "performer": terms.performer_public_id,
        "performed_at": format_timestamp(terms.performed_at),
        "nonce": terms.nonce,
    })
    if len(statement) > MAX_STATEMENT_BYTES:
        raise ValueError("call-back statement too large")
    return statement


def parse_callback_statement(statement: bytes | None) -> dict[str, Any] | None:
    """The stored statement as an object, or ``None`` if it is not a well-formed version-1 call-back statement.

    Only the nonce (and, after a retention purge, the two free-text digests) may ever be taken from it: everything
    else is rebuilt from the database and compared byte for byte."""
    if statement is None:
        return None
    try:
        body = json.loads(bytes(statement).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (not isinstance(body, dict) or body.get("v") != CALLBACK_STATEMENT_VERSION
            or body.get("type") != CALLBACK_STATEMENT_TYPE
            or not isinstance(body.get("nonce"), str) or not NONCE_RE.fullmatch(body["nonce"])):
        return None
    for key in ("spoke_to_sha256", "notes_sha256"):
        value = body.get(key)
        if value is not None and (not isinstance(value, str) or not _HEX64.fullmatch(value)):
            return None
    return body
