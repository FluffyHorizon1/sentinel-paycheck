"""``/api/audit/*`` - audit chain browsing, verification and checkpoints for SECURITY_AUDITOR."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from paycheck.api.deps import core_of, require_permission
from paycheck.api.schemas import AuditEventView, ChainVerificationView, CheckpointAnomaly, CheckpointView, Page
from paycheck.audit.checkpoints import Checkpoint, checkpoint_signature_problem, list_checkpoints
from paycheck.audit.queries import MAX_PAGE_SIZE, EventFilter, list_events
from paycheck.audit.verify import verify_chain
from paycheck.auth.rbac import Permission
from paycheck.crypto.keys import Keyring
from paycheck.interfaces import Principal

router = APIRouter(prefix="/audit", tags=["audit"])

Reader = Annotated[Principal, Depends(require_permission(Permission.AUDIT_READ))]
Verifier = Annotated[Principal, Depends(require_permission(Permission.AUDIT_VERIFY))]
Checkpointer = Annotated[Principal, Depends(require_permission(Permission.AUDIT_CHECKPOINT))]

_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


def _aware(moment: datetime | None) -> datetime | None:
    """Query timestamps without an offset are interpreted as UTC."""
    if moment is None:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def checkpoint_view(checkpoint: Checkpoint, keyring: Keyring) -> CheckpointView:
    authentic = checkpoint_signature_problem(keyring, checkpoint) is None
    # A row whose signature fails was written by someone else (the application role may INSERT): its claimed
    # segment and anomaly list are never shown - nor can a malformed one break this listing.
    anomalies = [CheckpointAnomaly(first_seq=first, last_seq=last, kind=kind)  # type: ignore[arg-type]
                 for first, last, kind in checkpoint.anomalies or ()] if authentic else []
    return CheckpointView(
        seq=checkpoint.seq,
        head_hash=checkpoint.head_hash.hex(),
        created_at=checkpoint.created_at,
        key_fingerprint=checkpoint.key_fingerprint,
        signature_valid=authentic,
        version=checkpoint.version,
        since=checkpoint.since if authentic else None,
        anomalies=anomalies,
    )


@router.get("/events", response_model=Page[AuditEventView])
def audit_events(
    request: Request,
    principal: Reader,
    action: Annotated[str | None, Query(pattern=r"^[a-z][a-z0-9_.]{2,63}$")] = None,
    object_type: Annotated[str | None, Query(pattern=r"^[a-z_]{2,32}$")] = None,
    object_id: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    actor: Annotated[str | None, Query(pattern=_UUID_PATTERN)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 50,
) -> Page[AuditEventView]:
    core = core_of(request)
    flt = EventFilter(action=action, object_type=object_type, object_id=object_id, actor_public_id=actor,
                      since=_aware(since), until=_aware(until))
    with core.database.connection() as conn:
        items, total = list_events(conn, flt, page=page, page_size=page_size)
    return Page[AuditEventView](items=items, total=total, page=page, page_size=page_size)


@router.get("/verify", response_model=ChainVerificationView)
def audit_verify(request: Request, principal: Verifier) -> ChainVerificationView:
    """Full recomputation of the chain, every checkpoint and the witness file; the run itself is audited."""
    core = core_of(request)
    with core.database.connection() as conn:
        report = verify_chain(conn, core.keyring, witness_path=core.audit.witness_path, clock=core.clock)
    with core.database.transaction() as conn:
        core.audit.append(
            conn,
            action="audit.verified",
            actor_user_id=principal.user_id,
            details={"ok": report.ok, "events_checked": report.events_checked, "problems": report.problems_total,
                     "head_seq": report.head_seq, "structural": report.structural_total,
                     "unrecorded": report.unrecorded_total},
        )
    return report.to_view()


@router.get("/checkpoints", response_model=list[CheckpointView])
def audit_checkpoints(request: Request, principal: Reader) -> list[CheckpointView]:
    core = core_of(request)
    with core.database.connection() as conn:
        checkpoints = list_checkpoints(conn)
    return [checkpoint_view(checkpoint, core.keyring) for checkpoint in checkpoints]


@router.post("/checkpoints", response_model=CheckpointView, status_code=201)
def create_audit_checkpoint(request: Request, principal: Checkpointer) -> CheckpointView:
    """Sign the committed chain head now (also appended to the witness file)."""
    core = core_of(request)
    with core.database.transaction() as conn:
        checkpoint, created = core.audit.create_checkpoint(conn)
        core.audit.append(
            conn,
            action="audit.checkpoint.created",
            actor_user_id=principal.user_id,
            details={"seq": checkpoint.seq, "key_id": checkpoint.key_id, "created": created},
        )
    return checkpoint_view(checkpoint, core.keyring)
