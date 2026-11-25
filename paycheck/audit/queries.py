"""Read side of the audit chain: filtered, paged event listings and API views.

Used by ``GET /api/audit/events`` and reusable by the invoice router for ``GET /api/invoices/{id}/audit``
(:func:`events_for_object`). The actor's display name is joined from ``app_user`` at read time - it is never
part of the immutable payload, so renaming or pseudonymising a user (GDPR) is reflected immediately.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg
from psycopg import sql

from paycheck.api.schemas import AuditEventView, UserRef
from paycheck.auth.clock import utc
from paycheck.db.repositories import fetch_all, fetch_one

MAX_PAGE_SIZE = 100

_SELECT = sql.SQL(
    "SELECT e.seq, e.occurred_at, e.action, e.object_type, e.object_id, e.payload, e.prev_hash, e.hash, "
    "u.public_id::text AS actor_public_id, u.display_name AS actor_display_name "
    "FROM audit_event e LEFT JOIN app_user u ON u.user_id = e.actor_user_id "
)
# One fixed WHERE clause with NULL-able parameters: no dynamic SQL, every value bound.
_WHERE = sql.SQL(
    "WHERE (%(action)s::text IS NULL OR e.action = %(action)s) "
    "AND (%(object_type)s::text IS NULL OR e.object_type = %(object_type)s) "
    "AND (%(object_id)s::text IS NULL OR e.object_id = %(object_id)s) "
    "AND (%(actor)s::uuid IS NULL OR u.public_id = %(actor)s::uuid) "
    "AND (%(since)s::timestamptz IS NULL OR e.occurred_at >= %(since)s) "
    "AND (%(until)s::timestamptz IS NULL OR e.occurred_at < %(until)s) "
)
_COUNT = sql.SQL(
    "SELECT count(*) AS n FROM audit_event e LEFT JOIN app_user u ON u.user_id = e.actor_user_id {where}"
).format(where=_WHERE)
_PAGE = sql.SQL("{select}{where}ORDER BY e.seq DESC LIMIT %(limit)s OFFSET %(offset)s").format(select=_SELECT, where=_WHERE)
_FOR_OBJECT = sql.SQL("{select}WHERE e.object_type = %s AND e.object_id = %s ORDER BY e.seq LIMIT %s").format(
    select=_SELECT
)


@dataclass(frozen=True)
class EventFilter:
    action: str | None = None
    object_type: str | None = None
    object_id: str | None = None
    actor_public_id: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def _params(flt: EventFilter) -> dict[str, Any]:
    return {
        "action": flt.action,
        "object_type": flt.object_type,
        "object_id": flt.object_id,
        "actor": flt.actor_public_id,
        "since": utc(flt.since) if flt.since else None,
        "until": utc(flt.until) if flt.until else None,
    }


def event_view(row: dict[str, Any]) -> AuditEventView:
    body = json.loads(bytes(row["payload"]))
    actor = (
        UserRef(id=row["actor_public_id"], display_name=row["actor_display_name"])
        if row.get("actor_public_id")
        else None
    )
    return AuditEventView(
        seq=int(row["seq"]),
        occurred_at=row["occurred_at"],
        actor=actor,
        action=row["action"],
        object_type=row["object_type"],
        object_id=row["object_id"],
        details=body.get("details", {}) if isinstance(body, dict) else {},
        hash=bytes(row["hash"]).hex(),
        prev_hash=bytes(row["prev_hash"]).hex(),
    )


def list_events(
    conn: psycopg.Connection[Any], flt: EventFilter, *, page: int = 1, page_size: int = 50
) -> tuple[list[AuditEventView], int]:
    """Newest first. Returns ``(items, total)``."""
    if page < 1 or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise ValueError("invalid paging parameters")
    params = _params(flt)
    count = fetch_one(conn, _COUNT, params)
    rows = fetch_all(conn, _PAGE, {**params, "limit": page_size, "offset": (page - 1) * page_size})
    return [event_view(row) for row in rows], int(count["n"]) if count else 0


def events_for_object(
    conn: psycopg.Connection[Any], object_type: str, object_id: str, *, limit: int = 500
) -> list[AuditEventView]:
    """Chronological events about one object (e.g. ``("invoice", <public_id>)``)."""
    rows = fetch_all(conn, _FOR_OBJECT, (object_type, object_id, limit))
    return [event_view(row) for row in rows]
