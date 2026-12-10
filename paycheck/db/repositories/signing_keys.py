"""``user_signing_key`` repository (per-user Ed25519 approval keys, private half password-wrapped).

Since migration 0011 every live key carries a server certificate (``certificate``, ``cert_key_id``); the
``signing_key_guard`` trigger keeps ``user_id``, ``public_key``, ``created_at`` and the certificate immutable and
makes revocation final. ``created_at`` is written explicitly (the application clock, which the certificate
covers) rather than left to the column default.
"""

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
    certificate: bytes | None = field(default=None, repr=False)
    cert_key_id: str | None = None
    owner_public_id: str | None = None  # app_user.public_id of user_id - the identity the certificate names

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
        certificate=bytes(row["certificate"]) if row["certificate"] is not None else None,
        cert_key_id=row["cert_key_id"],
        owner_public_id=row["owner_public_id"],
    )


def get_active(conn: psycopg.Connection[Any], user_id: int) -> SigningKeyRow | None:
    return _row(
        fetch_one(
            conn,
            "SELECT k.signing_key_id, k.user_id, k.public_key, k.wrapped_private_key, k.kdf_salt, k.kdf_params, "
            "k.wrap_key_id, k.created_at, k.revoked_at, k.certificate, k.cert_key_id, u.public_id::text AS owner_public_id "
            "FROM user_signing_key k JOIN app_user u ON u.user_id = k.user_id "
            "WHERE k.user_id = %s AND k.revoked_at IS NULL",
            (user_id,),
        )
    )


def get(conn: psycopg.Connection[Any], signing_key_id: int) -> SigningKeyRow | None:
    """Any key, revoked or not (signature verification of historical approvals needs revoked keys too)."""
    return _row(
        fetch_one(
            conn,
            "SELECT k.signing_key_id, k.user_id, k.public_key, k.wrapped_private_key, k.kdf_salt, k.kdf_params, "
            "k.wrap_key_id, k.created_at, k.revoked_at, k.certificate, k.cert_key_id, u.public_id::text AS owner_public_id "
            "FROM user_signing_key k JOIN app_user u ON u.user_id = k.user_id "
            "WHERE k.signing_key_id = %s",
            (signing_key_id,),
        )
    )


def owner_public_id(conn: psycopg.Connection[Any], user_id: int) -> str | None:
    row = fetch_one(conn, "SELECT public_id::text AS public_id FROM app_user WHERE user_id = %s", (user_id,))
    return None if row is None else str(row["public_id"])


def insert(
    conn: psycopg.Connection[Any],
    user_id: int,
    wrapped: WrappedSigningKey,
    *,
    created_at: datetime,
    certificate: bytes,
    cert_key_id: str,
) -> int:
    row = fetch_one(
        conn,
        "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
        "created_at, certificate, cert_key_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING signing_key_id",
        (user_id, wrapped.public_key, wrapped.wrapped_private_key, wrapped.kdf_salt, wrapped.kdf_params,
         wrapped.wrap_key_id, created_at, certificate, cert_key_id),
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


def swap_server_layer(conn: psycopg.Connection[Any], signing_key_id: int, *, old: WrappedSigningKey,
                      new: WrappedSigningKey) -> bool:
    """Root-key retirement (#45, owner role): replace the outer envelope of a key (revoked keys included) only if it is
    still ``old``.
    The inner layer, salt, parameters and key pair are unchanged (:func:`paycheck.crypto.signing.rewrap_server_layer`)."""
    return (
        execute(
            conn,
            "UPDATE user_signing_key SET wrapped_private_key = %s, wrap_key_id = %s "
            "WHERE signing_key_id = %s AND wrap_key_id = %s AND wrapped_private_key = %s",
            (new.wrapped_private_key, new.wrap_key_id, signing_key_id, old.wrap_key_id, old.wrapped_private_key),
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
