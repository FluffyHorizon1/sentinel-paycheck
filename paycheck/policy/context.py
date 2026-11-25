"""The workflow's composition root: every service the ingestion/approval/export code needs, built once per app.

:class:`WorkflowContext` bundles the security core's services (database, key ring, audit log, approval signing,
step-up, clock) with the workflow's own long-lived resources: the signed ML model (loaded **once**, at start-up),
the DNS resolver and domain registry used for e-mail provenance, and the two analysers (sandboxed document
parser, provenance analyser) - injectable so tests can count or cache calls without monkeypatching.

Model loading policy (threat T13, C25/C26; workflow round 2, finding B7):

* no bundle deployed (``models/CURRENT`` absent) -> **rules-only** mode (hard rules R1..Rn still apply: monotone
  safety, C53), audited ``security.model_absent`` at every start;
* a deployed bundle that fails verification (``IntegrityFailure``: bad signature, hash, schema, rollback
  allow-list) or cannot be verified (``ConfigurationError``: no public key) -> rules-only mode, audited
  ``security.model_rejected``. It never scores with an unverified model and never retries silently;
* **strict** deployments - a rollback allow-list is configured (``model_allowed_sha256``: the operator has said
  exactly which signed model must run) or ``env`` is ``prod`` - refuse to start in either case
  (:class:`~paycheck.errors.ConfigurationError`): deleting ``models/CURRENT`` must not silently downgrade
  scoring. Only the explicit break-glass setting ``model_break_glass`` (``PAYCHECK_MODEL_BREAK_GLASS``) lets a strict
  deployment run rules-only - with a CRITICAL log line and ``security.model_break_glass`` at every start.

The model is loaded by the invoices router's lifespan at application start-up; :func:`workflow_for_app` builds
the context lazily (once, under a lock) for ASGI hosts that do not run lifespans (e.g. a ``TestClient`` used
outside a ``with`` block), so both paths yield exactly one load per application.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal, cast

from paycheck.errors import ConfigurationError, IntegrityFailure

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI

    from paycheck.auth.clock import Clock
    from paycheck.auth.core import SecurityCore
    from paycheck.auth.signing import ApprovalSigningService
    from paycheck.config import Settings
    from paycheck.crypto.keys import Keyring
    from paycheck.db import Database
    from paycheck.interfaces import AuditLog, DnsResolver, DomainRegistry, LoadedModel, StepUpVerifier

logger = logging.getLogger("paycheck.workflow")

ModelState = Literal["loaded", "absent", "rejected"]


@dataclass
class WorkflowContext:
    settings: Settings
    database: Database
    keyring: Keyring
    audit: AuditLog
    signing: ApprovalSigningService
    step_up: StepUpVerifier
    clock: Clock
    model: LoadedModel | None
    model_state: ModelState
    resolver: DnsResolver
    registry: DomainRegistry
    document_analyser: Callable[..., Any]
    message_analyser: Callable[..., Any]
    # Reveal policy (T21/C32), from Settings: at most ``reveal_limit`` audited reveals per user per rolling
    # ``reveal_window``; a reveal keeps the values (console) and the unredacted page previews available for ``reveal_ttl``.
    reveal_limit: int
    reveal_window: timedelta
    reveal_ttl: timedelta
    caches: dict[str, Any] = field(default_factory=dict)  # analytics results (bounded, short-lived)

    @property
    def default_hold_threshold(self) -> int:
        return self.settings.hold_score_threshold

    @property
    def hold_threshold(self) -> int:
        """The threshold the deployed model applies (manifest), else the configured default."""
        return int(self.model.hold_threshold) if self.model is not None else self.settings.hold_score_threshold

    @classmethod
    def from_core(cls, core: SecurityCore, *, load_model: bool = True, **overrides: Any) -> WorkflowContext:
        """Build the context from the security core; ``overrides`` replace any field (tests, replay)."""
        from paycheck.document import analyse_document
        from paycheck.provenance import analyse_message
        from paycheck.provenance.dns import resolver_from_settings
        from paycheck.provenance.registry import registry_from_settings

        settings = core.settings
        if "model" in overrides:
            model = overrides.pop("model")
            state: ModelState = overrides.pop("model_state", "loaded" if model is not None else "absent")
        elif load_model:
            model, state = load_model_once(core)
        else:
            model, state = None, "absent"
        context = cls(
            settings=settings,
            database=core.database,
            keyring=core.keyring,
            audit=core.audit,
            signing=core.signing,
            step_up=core.step_up,
            clock=core.clock,
            model=model,
            model_state=state,
            resolver=overrides.pop("resolver", None) or resolver_from_settings(settings),
            registry=overrides.pop("registry", None) or registry_from_settings(settings),
            document_analyser=overrides.pop("document_analyser", None) or analyse_document,
            message_analyser=overrides.pop("message_analyser", None) or analyse_message,
            reveal_limit=settings.reveal_limit,
            reveal_window=timedelta(minutes=settings.reveal_window_minutes),
            reveal_ttl=timedelta(seconds=settings.reveal_ttl_seconds),
        )
        context = replace(context, **overrides) if overrides else context
        # Security review round 2, C: a revoked signing key invalidates its sign-offs on unpaid invoices at once.
        from paycheck.policy.revocation import register_revocation_listener

        register_revocation_listener(context)
        return context


def load_model_once(core: SecurityCore) -> tuple[LoadedModel | None, ModelState]:
    """Load the signed model selected by ``models/CURRENT`` (see the module docstring for the failure policy)."""
    from paycheck.ml.serving import load_current_model

    try:
        model = load_current_model(core.settings)
    except (IntegrityFailure, ConfigurationError) as exc:
        reason = "integrity" if isinstance(exc, IntegrityFailure) else "configuration"
        logger.error("model bundle rejected (%s): %s", reason, exc.detail or "-")
        _audit_model(core, "security.model_rejected", {"reason": reason, "mode": "rules-only"})
        return None, _rules_only(core, "rejected")
    if model is None:
        logger.warning("no model bundle deployed (models/CURRENT absent)")
        _audit_model(core, "security.model_absent", {"mode": "rules-only"})
        return None, _rules_only(core, "absent")
    logger.info("model %s loaded (scorer=%s, hold threshold %d)", model.model_id, model.scorer_kind, model.hold_threshold)
    return cast("LoadedModel", model), "loaded"


def model_required(settings: Settings) -> bool:
    """Strict deployments must run the signed model: a rollback allow-list names it, or this is production."""
    return bool(settings.model_allowed_sha256) or settings.env == "prod"


def _rules_only(core: SecurityCore, state: ModelState) -> ModelState:
    """Rules-only mode for a missing or rejected model - refused for a strict deployment unless break-glass is on."""
    settings = core.settings
    if not model_required(settings):
        logger.info("running in rules-only mode (model %s)", state)
        return state
    if not settings.model_break_glass:
        raise ConfigurationError(f"The signed risk model is required and is {state}.",
                                 detail=f"model {state} while an allow-list is configured or env is prod; refusing to "
                                        "start (PAYCHECK_MODEL_BREAK_GLASS=true runs rules-only, audited)")
    logger.critical("BREAK-GLASS: the required signed model is %s; running rules-only "
                    "(PAYCHECK_MODEL_BREAK_GLASS is set)", state)
    _audit_model(core, "security.model_break_glass", {"model_state": state, "mode": "rules-only",
                                                      "severity": "critical"})
    return state


def _audit_model(core: SecurityCore, action: str, details: dict[str, Any]) -> None:
    with core.database.transaction() as conn:
        core.audit.append(conn, action=action, actor_user_id=None, details=details)


_BUILD_LOCK = threading.Lock()


def workflow_for_app(app: FastAPI) -> WorkflowContext:
    """The application's single :class:`WorkflowContext` (built on first use if the lifespan did not run)."""
    context: WorkflowContext | None = getattr(app.state, "workflow", None)
    if context is not None:
        return context
    with _BUILD_LOCK:
        context = getattr(app.state, "workflow", None)
        if context is None:
            context = WorkflowContext.from_core(app.state.security)
            app.state.workflow = context
    return context


@asynccontextmanager
async def workflow_lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Router lifespan (merged into the application's by FastAPI): load the model once at start-up."""
    workflow_for_app(app)
    yield
