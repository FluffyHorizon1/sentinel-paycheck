"""``paycheck rekey plan|run|check --retire KEY_ID`` (owner role via ``PAYCHECK_ADMIN_DSN``; issue #45).

Run with the ring that will be kept *plus* the id being retired, and ``PAYCHECK_ACTIVE_KEY_ID`` already switched to
the new id (docs/OPERATIONS.md section 3.2). Output is JSON on standard output: counts and key ids only, never a
plaintext or a ciphertext. ``check`` exits 3 while anything still needs the retiring id; ``run`` and ``cleanup``
exit 3 while files they should have removed are still in storage.
"""

from __future__ import annotations

import argparse
import json

from paycheck.cli import EXIT_INTEGRITY, EXIT_OK, CliContext, CommandRegistry
from paycheck.crypto.keys import Keyring


def _retire(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--retire", required=True, metavar="KEY_ID", help="the root key id to retire")


def _retire_run(parser: argparse.ArgumentParser) -> None:
    _retire(parser)
    parser.add_argument("--dry-run", action="store_true", help="decrypt and count everything; write nothing")


def _retire_cleanup(parser: argparse.ArgumentParser) -> None:
    from paycheck.rekey.service import CLEANUP_MIN_AGE_SECONDS

    _retire_run(parser)
    parser.add_argument("--min-age-seconds", type=float, default=float(CLEANUP_MIN_AGE_SECONDS),
                        help="keep unreferenced files not under the retiring id until they are this old")


def register(registry: CommandRegistry) -> None:
    registry.group("rekey", "root-key retirement: re-encrypt and re-wrap under the active key id (#45)")

    @registry.command("rekey", "plan", configure=_retire,
                      help="count what still names the key id: what 'run' moves and what blocks retirement")
    def rekey_plan(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.ledger.owner import owner_connection
        from paycheck.rekey.service import inventory

        settings = ctx.settings()
        with owner_connection() as conn:
            report = inventory(conn, Keyring.from_settings(settings), args.retire, exports_dir=settings.exports_dir)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK

    @registry.command("rekey", "run", configure=_retire_run,
                      help="re-encrypt field values and payment files and re-wrap approval keys under the active id")
    def rekey_run(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.ledger.owner import owner_connection
        from paycheck.rekey.service import run

        core = ctx.core()
        with owner_connection() as conn:
            report = run(conn, core.keyring, args.retire, exports_dir=core.settings.exports_dir, audit=core.audit,
                         dry_run=args.dry_run)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK if report.complete else EXIT_INTEGRITY

    @registry.command("rekey", "cleanup", configure=_retire_cleanup,
                      help="remove payment files no batch references (superseded files at once, others after a minimum age)")
    def rekey_cleanup(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.ledger.owner import owner_connection
        from paycheck.rekey.service import cleanup

        settings = ctx.settings()
        with owner_connection() as conn:
            report = cleanup(conn, Keyring.from_settings(settings), args.retire, exports_dir=settings.exports_dir,
                             min_age_seconds=args.min_age_seconds, dry_run=args.dry_run)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK if report.complete else EXIT_INTEGRITY

    @registry.command("rekey", "check", configure=_retire,
                      help="verify everything opens without the key id (exit 3 while anything still needs it)")
    def rekey_check(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.ledger.owner import owner_connection
        from paycheck.rekey.service import check

        settings = ctx.settings()
        with owner_connection() as conn:
            report = check(conn, Keyring.from_settings(settings), args.retire, exports_dir=settings.exports_dir)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK if report.ok else EXIT_INTEGRITY
