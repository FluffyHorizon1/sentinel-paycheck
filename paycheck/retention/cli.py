"""``paycheck retention run [--dry-run]`` and ``paycheck retention purge-rejected-mandates [--dry-run]``."""

from __future__ import annotations

import argparse
import json

from paycheck.cli import EXIT_OK, CliContext, CommandRegistry
from paycheck.retention.service import purge_rejected_mandates, run_retention


def _dry_run(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--dry-run", action="store_true", help="report what would be purged; change nothing")


def register(registry: CommandRegistry) -> None:
    registry.group("retention", "retention schedule (UK GDPR Art. 5(1)(e))")

    @registry.command("retention", "run", help="apply the retention schedule (application role)", configure=_dry_run)
    def retention_run(args: argparse.Namespace, ctx: CliContext) -> int:
        core = ctx.core()
        report = run_retention(core.database, core.settings, core.audit, core.clock, dry_run=args.dry_run)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK

    @registry.command("retention", "purge-rejected-mandates", configure=_dry_run,
                      help="remove plaintext of old REJECTED mandates (owner role via PAYCHECK_ADMIN_DSN)")
    def retention_purge_mandates(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.auth.clock import SystemClock
        from paycheck.ledger.owner import owner_connection

        core = ctx.core()
        with owner_connection() as conn:
            purged = purge_rejected_mandates(conn, core.audit, SystemClock(), dry_run=args.dry_run)
        ctx.out(json.dumps({"rejected_mandates": purged, "dry_run": args.dry_run}))
        return EXIT_OK
