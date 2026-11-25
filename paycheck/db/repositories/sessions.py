"""``user_session`` repository.

Only keyed MACs are stored - ``HMAC-SHA-256(k, token)`` and ``HMAC-SHA-256(k, "csrf|" + csrf_token)`` with
``k = keyring.subkey("session-token-mac")`` (:mod:`paycheck.auth.sessions`): a database reader can neither replay
a session nor forge a CSRF header, and a database writer cannot insert a session row that any token opens.
``created_at`` and ``absolute_expires_at`` are written once at insert time and are not updatable by
``paycheck_app`` (column GRANTs), so a compromised application cannot extend a session's absolute lifetime after
the fact.

``mfa_verified_at`` (migration 0010) records when the second factor was completed *in this session*. It is
set-once: :func:`rotate` only ever fills it (``COALESCE``), never clears or moves it, and the CHECK constraint
``user_session_mfa_before_verified`` refuses a ``mfa_verified`` row without it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

from paycheck.db.repositories import execute, fetch_one


@dataclass(frozen=True)
class SessionRow:
    session_id: int
    user_id: int
    stage: str
    csrf_token_hash: bytes = field(repr=False)
    created_at: datetime
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    client_hash: bytes | None = field(repr=False)
    revoked_at: datetime | None
    revoke_reason: str | None
    mfa_verified_at: datetime | None


def _row(row: dict[str, Any] | None) -> SessionRow | None:
    if row is None:
        return None
    return SessionRow(
        session_id=row["session_id"],
        user_id=row["user_id"],
        stage=row["stage"],
        csrf_token_hash=bytes(row["csrf_token_hash"]),
        created_at=row["created_at"],
        last_seen_at=row["last_seen_at"],
        idle_expires_at=row["idle_expires_at"],
        absolute_expires_at=row["absolute_expires_at"],
        client_hash=bytes(row["client_hash"]) if row["client_hash"] is not None else None,
        revoked_at=row["revoked_at"],
        revoke_reason=row["revoke_reason"],
        mfa_verified_at=row["mfa_verified_at"],
    )


def insert(
    conn: psycopg.Connection[Any],
    *,
    token_hash: bytes,
    user_id: int,
    stage: str,
    csrf_token_hash: bytes,
    now: datetime,
    idle_expires_at: datetime,
    absolute_expires_at: datetime,
    client_hash: bytes | None,
    mfa_verified_at: datetime | None = None,
) -> int:
    row = fetch_one(
        conn,
        "INSERT INTO user_session (token_hash, user_id, stage, csrf_token_hash, created_at, last_seen_at, "
        "idle_expires_at, absolute_expires_at, client_hash, mfa_verified_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING session_id",
        (token_hash, user_id, stage, csrf_token_hash, now, now, idle_expires_at, absolute_expires_at, client_hash,
         mfa_verified_at),
    )
    if row is None:  # pragma: no cover
        raise RuntimeError("session insert returned no row")
    return int(row["session_id"])


def get_by_token_hash(conn: psycopg.Connection[Any], token_hash: bytes, *, for_update: bool = False) -> SessionRow | None:
    """Look a session up by the hash of its token.

    A B-tree lookup on ``HMAC(k, token)`` gives an attacker no usable timing oracle about the token itself
    (they cannot choose hash prefixes), so a constant-time comparison is unnecessary here (ASVS 3.2.2 relies on
    the token's 256-bit entropy). ``for_update`` row-locks the session so concurrent requests cannot both
    rotate or revoke it.
    """
    query = (
        "SELECT session_id, user_id, stage, csrf_token_hash, created_at, last_seen_at, idle_expires_at, "
        "absolute_expires_at, client_hash, revoked_at, revoke_reason, mfa_verified_at "
        "FROM user_session WHERE token_hash = %s FOR UPDATE"
        if for_update
        else "SELECT session_id, user_id, stage, csrf_token_hash, created_at, last_seen_at, idle_expires_at, "
        "absolute_expires_at, client_hash, revoked_at, revoke_reason, mfa_verified_at "
        "FROM user_session WHERE token_hash = %s"
    )
    return _row(fetch_one(conn, query, (token_hash,)))


def touch(conn: psycopg.Connection[Any], session_id: int, *, now: datetime, idle_expires_at: datetime) -> None:
    """Sliding idle expiry."""
    execute(
        conn,
        "UPDATE user_session SET last_seen_at = %s, idle_expires_at = %s WHERE session_id = %s AND revoked_at IS NULL",
        (now, idle_expires_at, session_id),
    )


def rotate(
    conn: psycopg.Connection[Any],
    session_id: int,
    *,
    old_token_hash: bytes,
    token_hash: bytes,
    csrf_token_hash: bytes,
    stage: str,
    now: datetime,
    idle_expires_at: datetime,
    mfa_verified_at: datetime | None = None,
) -> bool:
    """Replace token and CSRF hashes (and possibly the stage) of a live session. The old token dies at once.

    The update is conditional on the *old* token hash, so of two concurrent rotations of the same session only
    one succeeds (compare-and-swap); the loser must treat its request as unauthenticated. ``mfa_verified_at``
    records the completion of the second factor; a stored value is never overwritten or cleared.
    """
    return (
        execute(
            conn,
            "UPDATE user_session SET token_hash = %s, csrf_token_hash = %s, stage = %s, last_seen_at = %s, "
            "idle_expires_at = %s, mfa_verified_at = COALESCE(mfa_verified_at, %s::timestamptz) "
            "WHERE session_id = %s AND token_hash = %s AND revoked_at IS NULL",
            (token_hash, csrf_token_hash, stage, now, idle_expires_at, mfa_verified_at, session_id, old_token_hash),
        )
        == 1
    )


def revoke(conn: psycopg.Connection[Any], session_id: int, *, reason: str, now: datetime) -> bool:
    return (
        execute(
            conn,
            "UPDATE user_session SET revoked_at = %s, revoke_reason = %s WHERE session_id = %s AND revoked_at IS NULL",
            (now, reason[:64], session_id),
        )
        == 1
    )


def revoke_all_for_user(
    conn: psycopg.Connection[Any], user_id: int, *, reason: str, now: datetime, except_session_id: int | None = None
) -> int:
    if except_session_id is None:
        return execute(
            conn,
            "UPDATE user_session SET revoked_at = %s, revoke_reason = %s WHERE user_id = %s AND revoked_at IS NULL",
            (now, reason[:64], user_id),
        )
    return execute(
        conn,
        "UPDATE user_session SET revoked_at = %s, revoke_reason = %s "
        "WHERE user_id = %s AND revoked_at IS NULL AND session_id <> %s",
        (now, reason[:64], user_id, except_session_id),
    )


def count_live_for_user(conn: psycopg.Connection[Any], user_id: int, *, now: datetime) -> int:
    row = fetch_one(
        conn,
        "SELECT count(*) AS n FROM user_session WHERE user_id = %s AND revoked_at IS NULL "
        "AND idle_expires_at > %s AND absolute_expires_at > %s",
        (user_id, now, now),
    )
    return int(row["n"]) if row else 0


def delete_older_than(conn: psycopg.Connection[Any], cutoff: datetime) -> int:
    """Retention (data class ``session``): delete sessions that ended before ``cutoff``.

    A session has ended when it was revoked or when its absolute lifetime elapsed.
    """
    return execute(
        conn,
        "DELETE FROM user_session WHERE (revoked_at IS NOT NULL AND revoked_at < %s) OR absolute_expires_at < %s",
        (cutoff, cutoff),
    )

