"""Tests for canonical JSON and the cryptographic primitives (field AEAD, blind indexes, signing keys)."""

from __future__ import annotations

import base64

import pytest
from hypothesis import given
from hypothesis import strategies as st

from paycheck.banking import BankDetails
from paycheck.canonical import CanonicalEncodingError, canonical_json
from paycheck.config import settings_for_tests
from paycheck.crypto import signing
from paycheck.crypto.aead import FieldContext, ciphertext_key_id, decrypt_field, encrypt_field, reencrypt_field
from paycheck.crypto.blind_index import bank_account_index, phone_index
from paycheck.crypto.keys import Keyring
from paycheck.errors import ConfigurationError, IntegrityFailure, InvalidCredentials

K1, K2 = b"\x11" * 32, b"\x22" * 32


@pytest.fixture
def ring() -> Keyring:
    return Keyring(root_keys={"k1": K1, "k2": K2}, active_key_id="k2", blind_index_key_id="k1")


# --- canonical JSON -------------------------------------------------------------------------------

def test_canonical_json_is_order_independent_and_compact():
    assert canonical_json({"b": [1, True, None], "a": "é"}) == canonical_json({"a": "é", "b": [1, True, None]})
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


@pytest.mark.parametrize("bad", [1.5, {"x": float("nan")}, {1: "int key"}, {"": 1}, b"bytes", {"k\n": 1}, 2**63, {"s": "\ud800"}])
def test_canonical_json_rejects_non_canonical_values(bad):
    with pytest.raises(CanonicalEncodingError):
        canonical_json(bad)


def test_canonical_json_depth_bound():
    nested: object = 1
    for _ in range(40):
        nested = [nested]
    with pytest.raises(CanonicalEncodingError):
        canonical_json(nested)


json_values = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-(2**63), max_value=2**63 - 1) | st.text(max_size=20),
    lambda children: st.lists(children, max_size=4)
    | st.dictionaries(st.text(alphabet="abcxyz_", min_size=1, max_size=8), children, max_size=4),
    max_leaves=20,
)


@given(json_values)
def test_canonical_json_is_deterministic_and_round_trips(value):
    import json

    encoded = canonical_json(value)
    assert canonical_json(json.loads(encoded)) == encoded


# --- key ring --------------------------------------------------------------------------------------

def test_subkeys_are_separated_by_purpose_and_key_id(ring):
    keys = {ring.subkey(p) for p in ("field-encryption", "blind-index/bank-account", "totp-secret", "signing-key-wrap")}
    assert len(keys) == 4
    # Authentication state keys (auth round 2): session tokens, login throttling and device cookies each have their
    # own HKDF purpose - none is derived from another's key.
    auth_keys = {p: ring.subkey(p) for p in ("session-token-mac", "login-throttle", "device-cookie")}
    assert len(set(auth_keys.values())) == 3
    assert ring.subkey("field-encryption", "k1") != ring.subkey("field-encryption", "k2")
    with pytest.raises(ConfigurationError):
        ring.subkey("unregistered-purpose")
    with pytest.raises(ConfigurationError):
        ring.subkey("field-encryption", "k9")
    assert "\\x11" not in repr(ring) and "k1" in repr(ring)


# --- field encryption -----------------------------------------------------------------------------

def test_field_encryption_round_trip_and_rotation(ring):
    ctx = FieldContext("bank_mandate", "account_number_ct", "0b7c-uuid")
    blob = encrypt_field(ring, "31926819", ctx)
    assert ciphertext_key_id(blob) == "k2" and decrypt_field(ring, blob, ctx) == "31926819"
    old_ring = Keyring(root_keys={"k1": K1}, active_key_id="k1", blind_index_key_id="k1")
    legacy = encrypt_field(old_ring, "31926819", ctx)
    rotated = reencrypt_field(ring, legacy, ctx)
    assert ciphertext_key_id(rotated) == "k2" and decrypt_field(ring, rotated, ctx) == "31926819"
    assert encrypt_field(ring, "31926819", ctx) != blob  # random nonce


@pytest.mark.security
@pytest.mark.parametrize("other", [
    FieldContext("bank_mandate", "sort_code_ct", "0b7c-uuid"),       # column swap
    FieldContext("bank_mandate", "account_number_ct", "ffff-uuid"),  # row swap (another supplier's mandate)
    FieldContext("supplier_contact", "account_number_ct", "0b7c-uuid"),  # table swap
])
def test_ciphertext_cannot_be_moved(ring, other):
    blob = encrypt_field(ring, "31926819", FieldContext("bank_mandate", "account_number_ct", "0b7c-uuid"))
    with pytest.raises(IntegrityFailure):
        decrypt_field(ring, blob, other)


@pytest.mark.security
def test_ciphertext_tampering_detected(ring):
    ctx = FieldContext("t", "c", "o")
    blob = bytearray(encrypt_field(ring, "secret", ctx))
    for index in (len(blob) - 1, len(blob) // 2):
        tampered = bytearray(blob)
        tampered[index] ^= 0x01
        with pytest.raises(IntegrityFailure):
            decrypt_field(ring, bytes(tampered), ctx)
    for broken in (b"", b"PCE1", b"XXXX" + bytes(blob[4:]), bytes(blob[:20])):
        with pytest.raises((IntegrityFailure, ConfigurationError)):
            decrypt_field(ring, broken, ctx)


def test_field_context_rejects_ambiguous_parts():
    with pytest.raises(ValueError):
        FieldContext("a|b", "c", "d").aad()


# --- blind indexes --------------------------------------------------------------------------------

def test_blind_index_equates_presentations_and_is_keyed(ring):
    domestic = BankDetails.from_raw(sort_code="60-16-13", account_number="31926819")
    iban = BankDetails.from_raw(iban="GB29NWBK60161331926819")
    assert bank_account_index(ring, domestic) == bank_account_index(ring, iban)
    other_ring = Keyring(root_keys={"k1": K2}, active_key_id="k1", blind_index_key_id="k1")
    assert bank_account_index(other_ring, domestic) != bank_account_index(ring, domestic)
    assert bank_account_index(ring, BankDetails()) is None
    assert phone_index(ring, "01632 960123") == phone_index(ring, "+44 (0)1632 960123")
    assert phone_index(ring, "garbage") is None


def test_blind_index_is_stable_across_active_key_rotation(ring):
    rotated = Keyring(root_keys={"k1": K1, "k2": K2, "k3": b"\x33" * 32}, active_key_id="k3", blind_index_key_id="k1")
    details = BankDetails.from_raw(sort_code="601613", account_number="31926819")
    assert bank_account_index(rotated, details) == bank_account_index(ring, details)


# --- signatures and per-user signing keys ----------------------------------------------------------

def test_signature_domain_separation():
    key = signing.Ed25519PrivateKey.generate()
    pub = signing.public_key_bytes(key)
    sig = signing.sign(key, b"PAYCHECK-APPROVAL-V1", b"statement")
    assert signing.verify(pub, b"PAYCHECK-APPROVAL-V1", b"statement", sig)
    assert not signing.verify(pub, b"PAYCHECK-PAYMENT-BATCH-V1", b"statement", sig)
    assert not signing.verify(pub, b"PAYCHECK-APPROVAL-V1", b"statement!", sig)
    assert not signing.verify(pub[:31], b"PAYCHECK-APPROVAL-V1", b"statement", sig)
    with pytest.raises(ValueError):
        signing.sign(key, b"UNREGISTERED", b"x")


@pytest.mark.security
def test_user_signing_key_is_bound_to_password_user_and_server_key(ring):
    params = settings_for_tests().signing_key_kdf
    wrapped = signing.generate_signing_key(password="correct horse battery", user_ref="user-a", keyring=ring, params=params)
    key = signing.unwrap_signing_key(wrapped, password="correct horse battery", user_ref="user-a", keyring=ring)
    assert signing.public_key_bytes(key) == wrapped.public_key
    with pytest.raises(InvalidCredentials):
        signing.unwrap_signing_key(wrapped, password="wrong", user_ref="user-a", keyring=ring)
    with pytest.raises(IntegrityFailure):  # envelope copied onto another user's row
        signing.unwrap_signing_key(wrapped, password="correct horse battery", user_ref="user-b", keyring=ring)
    stolen_ring = Keyring(root_keys={"k2": b"\x99" * 32}, active_key_id="k2", blind_index_key_id="k2")
    with pytest.raises(IntegrityFailure):  # database dump without the server key ring
        signing.unwrap_signing_key(wrapped, password="correct horse battery", user_ref="user-a", keyring=stolen_ring)


def test_rewrap_keeps_key_pair(ring):
    params = settings_for_tests().signing_key_kdf
    wrapped = signing.generate_signing_key(password="old password 1", user_ref="u", keyring=ring, params=params)
    rewrapped = signing.rewrap_signing_key(wrapped, old_password="old password 1", new_password="new password 2",
                                           user_ref="u", keyring=ring, params=params)
    assert rewrapped.public_key == wrapped.public_key
    signing.unwrap_signing_key(rewrapped, password="new password 2", user_ref="u", keyring=ring)
    with pytest.raises(InvalidCredentials):
        signing.unwrap_signing_key(rewrapped, password="old password 1", user_ref="u", keyring=ring)


def test_key_fingerprint_format():
    fp = signing.key_fingerprint(base64.b64decode("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="))
    assert len(fp) == 19 and fp.count(":") == 3


def test_production_validation_fails_closed():
    from paycheck.config import Settings

    with pytest.raises(ConfigurationError):
        Settings(env="prod").validate_for_production()
