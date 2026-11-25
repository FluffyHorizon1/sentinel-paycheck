"""Corpus tooling: ``paycheck seed`` (:mod:`paycheck.replay.seed`) and ``paycheck replay``
(:mod:`paycheck.replay.simulate`); CLI registration in :mod:`paycheck.replay.cli`.

:func:`run_replay` is the programmatic entry point (tests, notebooks)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from paycheck.auth.clock import ManualClock
from paycheck.config import Settings
from paycheck.db import Database
from paycheck.replay.simulate import ReplaySummary, Simulator, load_manifest, load_users, rekey_users, write_outputs

__all__ = ["ReplaySummary", "run_replay"]


def run_replay(settings: Settings, database: Database, *, corpus_dir: Path, users_file: Path, out_dir: Path,
               limit: int | None = None, **workflow_overrides: Any) -> tuple[ReplaySummary, dict[str, str]]:
    """Replay ``corpus_dir`` (first ``limit`` rows) into ``database`` and write the outputs to ``out_dir``."""
    from paycheck.auth.core import SecurityCore
    from paycheck.policy.context import WorkflowContext

    rows = load_manifest(corpus_dir, limit=limit)
    if not rows:
        raise ValueError("the corpus manifest is empty")
    clock = ManualClock(rows[0].submitted_at - timedelta(hours=1))
    # The simulated humans pay on Fridays: the production first-payment cooling-off (workflow round 2, G) would only
    # shift simulated payments by a week, so the replay - like the test suite - runs without it.
    settings = settings.model_copy(update={"new_payee_cooling_off_hours": 0})
    core = SecurityCore.build(settings, database, clock=clock)
    context = WorkflowContext.from_core(core, **workflow_overrides)
    users = load_users(context, users_file)
    rekey_users(context, users)  # signatures must be made within their key's validity (F2)
    summary = Simulator(context, clock, users, rows).run()
    return summary, write_outputs(context, summary, corpus_dir, out_dir)
