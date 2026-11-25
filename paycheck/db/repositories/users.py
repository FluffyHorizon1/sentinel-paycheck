"""``app_user`` / ``user_role`` repository (identity, roles and the per-account failure counter)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg
from psycopg import sql

from paycheck.contracts import Role
from paycheck.db.repositories import execute, fetch_all, fetch_one

_USER_COLUMNS = sql.SQL(
    """
    u.user_id, u.public_id::text AS public_id, u.username, u.display_name, u.password_hash,
    u.password_changed_at, u.is_active, u.failed_login_count, u.locked_until, u.created_at, u.must_change_password,
    COALESCE((SELECT array_agg(r.role_code ORDER BY r.role_code) FROM user_role r WHERE r.user_id = u.user_id),
             '{}'::text[]) AS roles,
    EXISTS (SELECT 1 FROM mfa_totp m WHERE m.user_id = u.user_id AND m.confirmed_at IS NOT NULL) AS mfa_enrolled
    """
)
_BY_USERNAME = sql.SQL("SELECT {cols} FROM app_user u WHERE u.username = %s").format(cols=_USER_COLUMNS)
_BY_ID = sql.SQL("SELECT {cols} FROM app_user u WHERE u.user_id = %s").format(cols=_USER_COLUMNS)
_BY_PUBLIC_ID = sql.SQL("SELECT {cols} FROM app_user u WHERE u.public_id = %s::uuid").format(cols=_USER_COLUMNS)
_ALL = sql.SQL("SELECT {cols} FROM app_user u ORDER BY u.username").format(cols=_USER_COLUMNS)


@dataclass(frozen=True)
class UserRecord:
    user_id: int
    public_id: str
    username: str
    display_name: str
    password_hash: str = field(repr=False)
    password_changed_at: datetime
    is_active: bool
    failed_login_count: int
    locked_until: datetime | None
    created_at: datetime
    roles: frozenset[Role]
    mfa_enrolled: bool
    must_change_password: bool = False  # administrator-set password: must be replaced at the next login

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and self.locked_until > now


def _record(row: dict[str, Any] | None) -> UserRecord | None:
    if row is None:
        return None
    known = {role.value: role for role in Role}
    # Unknown role codes (a role present in the database but not in paycheck.contracts) grant nothing:
    # deny by default rather than fail open.
    roles = frozenset(known[code] for code in row["roles"] if code in known)
    return UserRecord(
        user_id=row["user_id"],
        public_id=row["public_id"],
        username=row["username"],
        display_name=row["display_name"],
        password_hash=row["password_hash"],
        password_changed_at=row["password_changed_at"],
        is_active=row["is_active"],
        failed_login_count=row["failed_login_count"],
        locked_until=row["locked_until"],
        created_at=row["created_at"],
        roles=roles,
        mfa_enrolled=row["mfa_enrolled"],
        must_change_password=row["must_change_password"],
    )


def get_by_username(conn: psycopg.Connection[Any], username: str) -> UserRecord | None:
    return _record(fetch_one(conn, _BY_USERNAME, (username,)))


def get_by_id(conn: psycopg.Connection[Any], user_id: int) -> UserRecord | None:
    return _record(fetch_one(conn, _BY_ID, (user_id,)))


def get_by_public_id(conn: psycopg.Connection[Any], public_id: str) -> UserRecord | None:
    return _record(fetch_one(conn, _BY_PUBLIC_ID, (public_id,)))


def list_all(conn: psycopg.Connection[Any]) -> list[UserRecord]:
    return [record for record in (_record(row) for row in fetch_all(conn, _ALL)) if record is not None]


def lock_row(conn: psycopg.Connection[Any], user_id: int) -> bool:
    """``SELECT ... FOR UPDATE`` on the user row; serialises role changes and other administrative edits.

    The ``user_role_guard`` trigger checks toxic role pairs against the rows visible to its own snapshot, so
    two concurrent grants (e.g. SYSTEM_ADMIN and FINANCE_APPROVER by two administrators) could each pass.
    Holding the user row lock for the whole role change closes that race at the application layer.
    """
    return fetch_one(conn, "SELECT user_id FROM app_user WHERE user_id = %s FOR UPDATE", (user_id,)) is not None


def insert(
    conn: psycopg.Connection[Any],
    *,
    username: str,
    display_name: str,
    password_hash: str,
    created_by: int | None,
    now: datetime,
    must_change_password: bool,
) -> int:
    row = fetch_one(
        conn,
        "INSERT INTO app_user (username, display_name, password_hash, password_changed_at, created_at, created_by, "
        "must_change_password) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING user_id",
        (username, display_name, password_hash, now, now, created_by, must_change_password),
    )
    if row is None:  # pragma: no cover - INSERT ... RETURNING always yields a row
        raise RuntimeError("user insert returned no row")
    return int(row["user_id"])


def grant_role(conn: psycopg.Connection[Any], user_id: int, role: Role, *, granted_by: int | None, now: datetime) -> None:
    execute(
        conn,
        "INSERT INTO user_role (user_id, role_code, granted_by, granted_at) VALUES (%s, %s, %s, %s)",
        (user_id, role.value, granted_by, now),
    )


def revoke_role(conn: psycopg.Connection[Any], user_id: int, role: Role) -> bool:
    return execute(conn, "DELETE FROM user_role WHERE user_id = %s AND role_code = %s", (user_id, role.value)) == 1


def set_password_hash(conn: psycopg.Connection[Any], user_id: int, password_hash: str, *, changed_at: datetime | None) -> None:
    """Store a new hash. ``changed_at`` is ``None`` for a transparent rehash of the *same* password."""
    if changed_at is None:
        execute(conn, "UPDATE app_user SET password_hash = %s WHERE user_id = %s", (password_hash, user_id))
    else:
        execute(
            conn,
            "UPDATE app_user SET password_hash = %s, password_changed_at = %s WHERE user_id = %s",
            (password_hash, changed_at, user_id),
        )


def set_must_change_password(conn: psycopg.Connection[Any], user_id: int, required: bool) -> None:
    execute(conn, "UPDATE app_user SET must_change_password = %s WHERE user_id = %s", (required, user_id))


def set_active(conn: psycopg.Connection[Any], user_id: int, active: bool) -> None:
    execute(conn, "UPDATE app_user SET is_active = %s WHERE user_id = %s", (active, user_id))


# --- in-session failure budget (policy: paycheck.auth.lockout.AccountLockout) -----------------------------------
# Spent only from inside a session (second factor after the password, step-up, password change) - never by anonymous
# login attempts, which have their own throttle in memory (review round 2, B1). Progressive: the counter is not
# restarted when a block expires; the policy object decides the block, these statements only read and store it.


@dataclass(frozen=True)
class FailureState:
    failures: int
    locked_until: datetime | None


def lock_failure_state(conn: psycopg.Connection[Any], user_id: int) -> FailureState | None:
    """The account's failure counter, row-locked (``SELECT ... FOR UPDATE``) until the caller's transaction ends:
    concurrent reservations for one user serialise, so N parallel guesses consume exactly N attempts."""
    row = fetch_one(conn, "SELECT failed_login_count, locked_until FROM app_user WHERE user_id = %s FOR UPDATE",
                    (user_id,))
    return None if row is None else FailureState(int(row["failed_login_count"]), row["locked_until"])


def store_failure_state(
    conn: psycopg.Connection[Any], user_id: int, *, failures: int, locked_until: datetime | None
) -> None:
    """Write the reserved attempt (count, and the block it places provisionally) under the row lock."""
    execute(conn, "UPDATE app_user SET failed_login_count = %s, locked_until = %s WHERE user_id = %s",
            (failures, locked_until, user_id))


def release_reserved_failure(
    conn: psycopg.Connection[Any], user_id: int, *, placed: datetime | None, previous: datetime | None
) -> None:
    """Take back one reserved attempt that never ran (e.g. ``503`` from the Argon2 gate): one failure fewer, and the
    previous block restored if the current one is still the block this reservation placed."""
    execute(
        conn,
        "UPDATE app_user SET failed_login_count = GREATEST(failed_login_count - 1, 0), "
        "locked_until = CASE WHEN locked_until IS NOT DISTINCT FROM %(placed)s THEN %(previous)s ELSE locked_until END "
        "WHERE user_id = %(uid)s",
        {"uid": user_id, "placed": placed, "previous": previous},
    )


def reset_failures(conn: psycopg.Connection[Any], user_id: int) -> None:
    execute(conn, "UPDATE app_user SET failed_login_count = 0, locked_until = NULL WHERE user_id = %s", (user_id,))
