"""Keyed blind indexes for equality search over encrypted values.

A blind index is ``HMAC-SHA256(k_purpose, canonical_value)``. It allows the ledger to answer "has this
destination account ever been used by a *different* supplier?" (mule-account detection) and "is this
phone number one of the supplier's verified numbers?" without decrypting every row.

Why keyed and not a plain hash: UK account identifiers have tiny entropy (6-digit sort code + 8-digit
account = 10^14 candidates), so an unkeyed SHA-256 could be brute-forced offline from a database dump in
hours on commodity GPUs. With HMAC the attacker also needs the key ring.

Accepted leakage: blind indexes reveal equality (and therefore frequency) between rows. That is exactly
the property the fraud features need; it is documented in the DPIA as a residual risk.
"""

from __future__ import annotations

import hashlib
import hmac

from paycheck.banking import BankDetails
from paycheck.crypto.keys import Keyring
from paycheck.phone import normalise_phone


def _mac(keyring: Keyring, purpose: str, canonical: str) -> bytes:
    key = keyring.subkey(purpose, keyring.blind_index_key_id)
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).digest()


def bank_account_index(keyring: Keyring, details: BankDetails) -> bytes | None:
    """Blind index of the destination account identity (sort code + account, or IBAN)."""
    key = details.canonical_account_key()
    return _mac(keyring, "blind-index/bank-account", key) if key else None


def phone_index(keyring: Keyring, raw_phone: str) -> bytes | None:
    e164 = normalise_phone(raw_phone)
    return _mac(keyring, "blind-index/phone", e164) if e164 else None
