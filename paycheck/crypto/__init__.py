"""Cryptographic primitives. See docs/SECURITY.md for the key hierarchy and threat analysis.

Only well-reviewed constructions from ``cryptography`` (OpenSSL 3) and ``argon2-cffi`` are used:
AES-256-GCM, HKDF-SHA256, HMAC-SHA256, Ed25519, Argon2id. No custom primitives.
"""

from paycheck.crypto.aead import FieldContext, decrypt_field, encrypt_field
from paycheck.crypto.blind_index import bank_account_index, phone_index
from paycheck.crypto.keys import Keyring

__all__ = ["FieldContext", "Keyring", "bank_account_index", "decrypt_field", "encrypt_field", "phone_index"]
