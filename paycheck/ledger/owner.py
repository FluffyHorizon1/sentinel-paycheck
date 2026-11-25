"""Owner-role database access for the two ledger operations the web application must never perform.

* historical imports (``source = HISTORICAL_IMPORT`` invoices and mandates - DB-9: owner only), used by
  ``paycheck seed``;
* removal of plaintext from REJECTED mandates (``mandate_guard``: owner only), used by
  ``paycheck retention purge-rejected-mandates``.

The connection is opened from ``PAYCHECK_ADMIN_DSN`` (or ``PAYCHECK_ADMIN_DSN_FILE``, preferred: no secret in the
process environment listing), switched to ``paycheck_owner`` with ``SET ROLE`` and pinned to the ``paycheck``
schema. The DSN is never logged or echoed.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

from paycheck.errors import ConfigurationError


def admin_dsn() -> str:
    path = os.environ.get("PAYCHECK_ADMIN_DSN_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    dsn = os.environ.get("PAYCHECK_ADMIN_DSN")
    if not dsn:
        raise ConfigurationError("Set PAYCHECK_ADMIN_DSN (or PAYCHECK_ADMIN_DSN_FILE) for owner-role operations.")
    return dsn


@contextmanager
def owner_connection(dsn: str | None = None) -> Iterator[psycopg.Connection[Any]]:
    """Autocommit connection acting as ``paycheck_owner`` (callers open explicit transactions)."""
    conn = psycopg.connect(dsn or admin_dsn(), autocommit=True, row_factory=dict_row)
    try:
        conn.execute("SET ROLE paycheck_owner")
        conn.execute("SET search_path = paycheck, pg_temp")
        yield conn
    finally:
        conn.close()
