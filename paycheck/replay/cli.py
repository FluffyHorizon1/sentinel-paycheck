"""``paycheck seed`` and ``paycheck replay`` (registered through ``paycheck.cli.EXTENSION_MODULES``)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from paycheck.cli import EXIT_OK, CliContext, CommandRegistry


def _configure_seed(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ledger", type=Path, default=Path("data/fixtures/ledger_seed.json"),
                        help="ledger seed JSON (docs/specs/FIXTURES.md)")
    parser.add_argument("--users-out", type=Path, default=None,
                        help="new 0600 file for the generated development credentials (default <data_dir>/seed-users.json)")


def _configure_replay(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--corpus", type=Path, default=Path("data/corpus"), help="corpus directory (manifest.jsonl)")
    parser.add_argument("--limit", type=int, default=None, help="replay only the first N manifest rows")
    parser.add_argument("--users", type=Path, default=None,
                        help="credentials file written by 'paycheck seed' (default <data_dir>/seed-users.json)")
    parser.add_argument("--out", type=Path, default=Path("reports"),
                        help="output directory for replay_invoice_map.csv, features.csv and replay_summary.json")


def register(registry: CommandRegistry) -> None:
    @registry.command("seed", help="load the synthetic supplier ledger and development users", configure=_configure_seed)
    def seed(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.ledger.owner import owner_connection
        from paycheck.replay.seed import seed_ledger

        core = ctx.core()
        users_out = args.users_out or core.settings.data_dir / "seed-users.json"
        with owner_connection() as owner:
            report = seed_ledger(core, owner, ledger_path=args.ledger, users_out=users_out)
        ctx.out(json.dumps(report.as_dict(), sort_keys=True))
        return EXIT_OK

    @registry.command("replay", help="replay the corpus through the workflow (oracle-simulated humans)",
                      configure=_configure_replay)
    def replay(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.db import Database
        from paycheck.replay import run_replay

        settings = ctx.settings()
        database = Database(settings.database_url, min_size=1, max_size=4)
        try:
            summary, outputs = run_replay(settings, database, corpus_dir=args.corpus,
                                          users_file=args.users or settings.data_dir / "seed-users.json",
                                          out_dir=args.out, limit=args.limit)
        finally:
            database.close()
        report = summary.as_dict()
        report.pop("decisions_at_analysis")
        ctx.out(json.dumps({"summary": report, "outputs": outputs}, sort_keys=True))
        return EXIT_OK
