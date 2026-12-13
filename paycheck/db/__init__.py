"""Database access (PostgreSQL 16 via psycopg 3).

Rules for every module that touches the database:

* Parameterised queries only (``%s`` placeholders). Never build SQL with f-strings or ``%`` formatting;
  identifiers that must be dynamic go through ``psycopg.sql.Identifier``.
* One business operation = one transaction (``with db.transaction() as conn``). Audit events are appended
  inside the same transaction as the change they describe, so there is no action without its audit record.
* Workflow updates use ``SELECT ... FOR UPDATE`` on the invoice row plus the ``state_version`` check to make
  concurrent approvals and double-submits fail closed with :class:`paycheck.errors.StateConflict`.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


class Database:
    """Thin wrapper around a psycopg connection pool bound to the ``paycheck`` schema."""

    def __init__(self, dsn: str, *, min_size: int = 1, max_size: int = 10) -> None:
        self._pool = ConnectionPool(
            dsn,
            min_size=min_size,
            max_size=max_size,
            kwargs={
                "options": "-c search_path=paycheck,pg_temp -c statement_timeout=15000 "
                "-c idle_in_transaction_session_timeout=30000",
                "row_factory": dict_row,
                "autocommit": True,  # explicit transactions only, via Database.transaction()
            },
            open=True,
        )

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection]:
        with self._pool.connection() as conn, conn.transaction():
            yield conn

    @contextmanager
    def connection(self, *, timeout: float | None = None) -> Iterator[psycopg.Connection]:
        """A pooled connection; ``timeout`` bounds the wait for a free one (``psycopg_pool.PoolTimeout``), the
        pool's default (30 s) otherwise."""
        with self._pool.connection(timeout=timeout) as conn:
            yield conn

    def close(self) -> None:
        self._pool.close()
