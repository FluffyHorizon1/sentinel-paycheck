"""Field ciphertext can move onto the active root key, and that key id cannot be dropped early (#45)."""

from __future__ import annotations

import pytest

from paycheck.crypto.aead import FieldContext, ciphertext_key_id, decrypt_field, encrypt_field
from paycheck.crypto.field_rotation import drop_root_key, reencrypt_to_active
from paycheck.crypto.keys import Keyring
from paycheck.errors import ConfigurationError, IntegrityFailure

K1, K2, K3 = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32
CONTEXT = FieldContext("supplier_mandate", "account_number", "11111111-1111-1111-1111-111111111111")


def _ring(*ids: str, active: str, blind: str = "k1") -> Keyring:
    material = {"k1": K1, "k2": K2, "k3": K3}
    return Keyring(root_keys={kid: material[kid] for kid in ids}, active_key_id=active, blind_index_key_id=blind)


def _detail(exc: ConfigurationError) -> str:
    return exc.detail or ""


def test_a_field_moves_to_the_active_key_and_the_old_id_can_then_be_dropped() -> None:
    old = _ring("k1", "k2", active="k2")
    blob = encrypt_field(old, "55779911", CONTEXT)
    assert ciphertext_key_id(blob) == "k2"
    rotated = _ring("k1", "k2", "k3", active="k3")
    moved = reencrypt_to_active(rotated, blob, CONTEXT)
    assert ciphertext_key_id(moved) == "k3"
    assert moved != blob
    without_old = drop_root_key(rotated, "k2", [moved])
    assert decrypt_field(without_old, moved, CONTEXT) == "55779911"
    assert "k2" not in without_old.root_keys


def test_a_blob_already_on_the_active_key_is_unchanged() -> None:
    ring = _ring("k1", "k3", active="k3")
    blob = encrypt_field(ring, "55779911", CONTEXT)
    assert reencrypt_to_active(ring, blob, CONTEXT) == blob


@pytest.mark.security
def test_the_old_id_cannot_be_dropped_while_a_field_still_names_it() -> None:
    old = _ring("k1", "k2", active="k2")
    blob = encrypt_field(old, "55779911", CONTEXT)
    rotated = _ring("k1", "k2", "k3", active="k3")
    with pytest.raises(ConfigurationError) as info:
        drop_root_key(rotated, "k2", [blob])
    assert "still names" in _detail(info.value)
    with pytest.raises(ConfigurationError):
        decrypt_field(_ring("k1", "k3", active="k3"), blob, CONTEXT)


def test_the_active_id_and_the_blind_index_id_cannot_be_dropped() -> None:
    ring = _ring("k1", "k2", "k3", active="k3")
    with pytest.raises(ConfigurationError) as active:
        drop_root_key(ring, "k3", [])
    with pytest.raises(ConfigurationError) as blind:
        drop_root_key(ring, "k1", [])
    assert "cannot be dropped" in _detail(active.value)
    assert "cannot be dropped" in _detail(blind.value)


def test_an_unknown_id_is_refused() -> None:
    ring = _ring("k1", "k3", active="k3")
    with pytest.raises(ConfigurationError) as info:
        drop_root_key(ring, "k9", [])
    assert "unknown key id" in _detail(info.value)


def test_reencryption_refuses_a_swapped_context() -> None:
    ring = _ring("k1", "k2", active="k2")
    blob = encrypt_field(_ring("k1", active="k1"), "55779911", CONTEXT)
    other = FieldContext("supplier_mandate", "sort_code", CONTEXT.owner_id)
    with pytest.raises(IntegrityFailure):
        reencrypt_to_active(ring, blob, other)
