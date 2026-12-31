"""Move field ciphertext onto the active root key (#45, field step only).

Payment files, key certificates, checkpoints and audit-event MACs are not rewritten here. An old key id
therefore still has to stay in a deployment ring after this step (OPERATIONS §3.3).
"""

from __future__ import annotations

from collections.abc import Sequence

from paycheck.crypto.aead import FieldContext, ciphertext_key_id, reencrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.errors import ConfigurationError


def reencrypt_to_active(keyring: Keyring, blob: bytes, context: FieldContext) -> bytes:
    """Return ``blob`` unchanged when it already names the active key, otherwise re-encrypt it under that key."""
    if ciphertext_key_id(blob) == keyring.active_key_id:
        return bytes(blob)
    return reencrypt_field(keyring, blob, context)


def drop_root_key(keyring: Keyring, key_id: str, field_blobs: Sequence[bytes]) -> Keyring:
    """Return a ring without ``key_id``.

    Refuses the active id, the blind-index id, an unknown id, and any id that a field blob still names.
    """
    if key_id == keyring.active_key_id or key_id == keyring.blind_index_key_id:
        raise ConfigurationError(detail="the active key and the blind-index key cannot be dropped")
    if key_id not in keyring.root_keys:
        raise ConfigurationError(detail=f"unknown key id {key_id!r}")
    if any(ciphertext_key_id(blob) == key_id for blob in field_blobs):
        raise ConfigurationError(detail=f"field ciphertext still names key id {key_id!r}")
    roots = {kid: material for kid, material in keyring.root_keys.items() if kid != key_id}
    return Keyring(
        root_keys=roots,
        active_key_id=keyring.active_key_id,
        blind_index_key_id=keyring.blind_index_key_id,
    )
