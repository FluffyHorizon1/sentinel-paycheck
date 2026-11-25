"""Collect a business transaction's audit events and append them *last* (docs/handoff/security-core.md s2.3).

``ChainedAuditLog.append`` takes the global chain lock (``pg_advisory_xact_lock``) and holds it until the
transaction ends, serialising every auditing transaction from that point on (threat T32). Services therefore
gather their events while they work and call :meth:`AuditEvents.flush` as the final statement of the
transaction: the change and its audit record still commit (or roll back) atomically - there is no action without
its audit event - but the lock is held only for the commit itself.

Details must satisfy the audit PII guard (identifiers, enums, counts, digests only; no whitespace in strings).
A violation raises ``ValueError`` at flush time, i.e. inside the transaction, which then rolls back: a
programming error can never commit a change whose audit record was refused.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

from paycheck.interfaces import AuditLog, AuditValue


@dataclass(frozen=True)
class PendingEvent:
    action: str
    actor_user_id: int | None
    object_type: str | None
    object_id: str | None
    details: dict[str, AuditValue]
    occurred_at: datetime | None


@dataclass
class AuditEvents:
    events: list[PendingEvent] = field(default_factory=list)

    def add(
        self,
        action: str,
        *,
        actor_user_id: int | None,
        object_type: str | None = None,
        object_id: str | None = None,
        details: dict[str, AuditValue] | None = None,
        occurred_at: datetime | None = None,
    ) -> None:
        self.events.append(PendingEvent(action, actor_user_id, object_type, object_id, dict(details or {}), occurred_at))

    def flush(self, conn: psycopg.Connection[Any], audit: AuditLog) -> int:
        """Append every pending event in order; returns the number appended."""
        count = 0
        for event in self.events:
            audit.append(
                conn,
                action=event.action,
                actor_user_id=event.actor_user_id,
                object_type=event.object_type,
                object_id=event.object_id,
                details=event.details,
                occurred_at=event.occurred_at,
            )
            count += 1
        self.events.clear()
        return count
