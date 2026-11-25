"""``mfa_totp`` repository (RFC 6238 authenticator per user, secret encrypted at rest)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

from paycheck.db.repositories import execute, fetch_one


@dataclass(frozen=True)
class TotpRow:
    user_id: int
    secret_ct: bytes = field(repr=False)
    confirmed_at: datetime | None
    last_used_step: int


def get(conn: psycopg.Connection[Any], user_id: int) -> TotpRow | None:
    row = fetch_one(
        conn, "SELECT user_id, secret_ct, confirmed_at, last_used_step FROM mfa_totp WHERE user_id = %s", (user_id,)
    )
    if row is None:
        return None
    return TotpRow(
        user_id=row["user_id"],
        secret_ct=bytes(row["secret_ct"]),
        confirmed_at=row["confirmed_at"],
        last_used_step=int(row["last_used_step"]),
    )


def insert_unconfirmed(conn: psycopg.Connection[Any], user_id: int, secret_ct: bytes, *, now: datetime) -> bool:
    """Create an unconfirmed authenticator. Returns ``False`` if the user already has one (concurrent request)."""
    return (
        execute(
            conn,
            "INSERT INTO mfa_totp (user_id, secret_ct, created_at) VALUES (%s, %s, %s) ON CONFLICT (user_id) DO NOTHING",
            (user_id, secret_ct, now),
        )
        == 1
    )


def consume_step(conn: psycopg.Connection[Any], user_id: int, step: int) -> bool:
    """Replay protection for a *confirmed* authenticator.

    ``UPDATE ... WHERE last_used_step < step`` is atomic: of two concurrent requests presenting the same code,
    exactly one sees ``rowcount == 1``. Codes from any step at or before the last accepted one are rejected, so
    a code can be used once only even inside the +/-1 step acceptance window (RFC 6238 s5.2).
    """
    return (
        execute(
            conn,
            "UPDATE mfa_totp SET last_used_step = %s "
            "WHERE user_id = %s AND last_used_step < %s AND confirmed_at IS NOT NULL",
            (step, user_id, step),
        )
        == 1
    )


def confirm_with_step(conn: psycopg.Connection[Any], user_id: int, step: int, *, now: datetime) -> bool:
    """Confirm enrolment and consume the step in one atomic statement."""
    return (
        execute(
            conn,
            "UPDATE mfa_totp SET last_used_step = %s, confirmed_at = %s "
            "WHERE user_id = %s AND last_used_step < %s AND confirmed_at IS NULL",
            (step, now, user_id, step),
        )
        == 1
    )


def delete(conn: psycopg.Connection[Any], user_id: int) -> bool:
    return execute(conn, "DELETE FROM mfa_totp WHERE user_id = %s", (user_id,)) == 1
