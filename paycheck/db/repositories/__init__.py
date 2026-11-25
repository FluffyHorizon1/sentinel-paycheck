"""Repositories: the only modules that contain SQL for their tables.

Conventions (see also :mod:`paycheck.db`):

* Every statement is parameterised (``%s`` / ``%(name)s`` placeholders). No string-built SQL.
* Functions take an open ``psycopg.Connection`` and never commit, roll back or open transactions themselves;
  the caller owns the transaction boundary (one business operation = one transaction).
* Results are returned as frozen dataclasses rather than raw rows, and cursors are created with an explicit
  ``dict_row`` factory so the functions work with any connection (pool, CLI, test fixtures).
* Columns the ``paycheck_app`` role may not update (see the column-level GRANTs in ``0001_core.sql``) are never
  written here, so a privilege error always indicates a programming error rather than a policy decision.

Security-core repositories: :mod:`.users`, :mod:`.sessions`, :mod:`.mfa`, :mod:`.signing_keys`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, LiteralString

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

Params = Sequence[Any] | Mapping[str, Any] | None
Query = LiteralString | bytes | sql.SQL | sql.Composed


def fetch_one(conn: psycopg.Connection[Any], query: Query, params: Params = None) -> dict[str, Any] | None:
    """Execute ``query`` and return the first row as a dict (or ``None``)."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(query, params)
        return cur.fetchone()


def fetch_all(conn: psycopg.Connection[Any], query: Query, params: Params = None) -> list[dict[str, Any]]:
    """Execute ``query`` and return every row as a dict."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(query, params)
        return cur.fetchall()


def execute(conn: psycopg.Connection[Any], query: Query, params: Params = None) -> int:
    """Execute a data-modifying statement and return the affected row count."""
    with conn.cursor() as cur:
        cur.execute(query, params)
        return cur.rowcount
