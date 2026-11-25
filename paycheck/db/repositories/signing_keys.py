"""``user_signing_key`` repository (per-user Ed25519 approval keys, private half password-wrapped)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

from paycheck.crypto.signing import WrappedSigningKey
from paycheck.db.repositories import execute, fetch_one


@dataclass(frozen=True)
class SigningKeyRow:
    signing_key_id: int
    user_id: int
    public_key: bytes
    wrapped_private_key: bytes = field(repr=False)
    kdf_salt: bytes = field(repr=False)
    kdf_params: str
    wrap_key_id: str
    created_at: datetime
    revoked_at: datetime | None

    def envelope(self) -> WrappedSigningKey:
        return WrappedSigningKey(
            public_key=self.public_key,
            wrapped_private_key=self.wrapped_private_key,
            kdf_salt=self.kdf_salt,
            kdf_params=self.kdf_params,
            wrap_key_id=self.wrap_key_id,
        )


def _row(row: dict[str, Any] | None) -> SigningKeyRow | None:
    if row is None:
        return None
    return SigningKeyRow(
        signing_key_id=row["signing_key_id"],
        user_id=row["user_id"],
        public_key=bytes(row["public_key"]),
        wrapped_private_key=bytes(row["wrapped_private_key"]),
        kdf_salt=bytes(row["kdf_salt"]),
        kdf_params=row["kdf_params"],
        wrap_key_id=row["wrap_key_id"],
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
    )


def get_active(conn: psycopg.Connection[Any], user_id: int) -> SigningKeyRow | None:
    return _row(
        fetch_one(
            conn,
            "SELECT signing_key_id, user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
            "created_at, revoked_at FROM user_signing_key WHERE user_id = %s AND revoked_at IS NULL",
            (user_id,),
        )
    )


def get(conn: psycopg.Connection[Any], signing_key_id: int) -> SigningKeyRow | None:
    """Any key, revoked or not (signature verification of historical approvals needs revoked keys too)."""
    return _row(
        fetch_one(
            conn,
            "SELECT signing_key_id, user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
            "created_at, revoked_at FROM user_signing_key WHERE signing_key_id = %s",
            (signing_key_id,),
        )
    )


def insert(conn: psycopg.Connection[Any], user_id: int, wrapped: WrappedSigningKey) -> int:
    row = fetch_one(
        conn,
        "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id) "
        "VALUES (%s, %s, %s, %s, %s, %s) RETURNING signing_key_id",
        (user_id, wrapped.public_key, wrapped.wrapped_private_key, wrapped.kdf_salt, wrapped.kdf_params, wrapped.wrap_key_id),
    )
    if row is None:  # pragma: no cover
        raise RuntimeError("signing key insert returned no row")
    return int(row["signing_key_id"])


def update_wrapping(conn: psycopg.Connection[Any], signing_key_id: int, wrapped: WrappedSigningKey) -> bool:
    """Re-wrap (password change / KDF or server-key rotation). The key pair itself never changes."""
    return (
        execute(
            conn,
            "UPDATE user_signing_key SET wrapped_private_key = %s, kdf_salt = %s, kdf_params = %s, wrap_key_id = %s "
            "WHERE signing_key_id = %s AND revoked_at IS NULL",
            (wrapped.wrapped_private_key, wrapped.kdf_salt, wrapped.kdf_params, wrapped.wrap_key_id, signing_key_id),
        )
        == 1
    )


def revoke_active(conn: psycopg.Connection[Any], user_id: int, *, now: datetime) -> int | None:
    """Revoke the user's live key (if any) and return its id. The public key stays for verification."""
    row = fetch_one(
        conn,
        "UPDATE user_signing_key SET revoked_at = %s WHERE user_id = %s AND revoked_at IS NULL RETURNING signing_key_id",
        (now, user_id),
    )
    return None if row is None else int(row["signing_key_id"])
