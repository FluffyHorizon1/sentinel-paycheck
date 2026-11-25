"""Extension hooks of the security core: signing-key revocation listeners.

Other components react when a user's approval signing key is revoked - the workflow, for instance, may invalidate
approvals that key signed on invoices that are not paid yet (paycheck.auth.signing, "Key lifecycle"). They register
a listener once, at import or application start-up::

    from paycheck.auth.hooks import register_signing_key_revocation_listener

    def on_revoked(conn, *, user_id, signing_key_id, reason, revoked_at):
        ...  # SQL on ``conn`` only; no commit/rollback

    unregister = register_signing_key_revocation_listener(on_revoked)

Contract
--------
* **Single source.** Every revocation - deactivation, MFA reset, password reset, replacement of an uncertified or
  undecryptable key at login / password change, and any other caller - goes through
  :meth:`paycheck.auth.signing.ApprovalSigningService.revoke`, which calls :func:`notify_signing_key_revoked`
  right after the ``UPDATE ... SET revoked_at`` and only when a live key was actually revoked.
* **Same transaction.** ``fn(conn, *, user_id, signing_key_id, reason, revoked_at)`` runs on the revoking
  connection, inside its open transaction: whatever the listener writes commits or rolls back together with the
  revocation. Listeners must not commit, roll back or change the transaction's isolation; to tolerate an error of
  their own they open a savepoint (``with conn.transaction():``) and decide inside it.
* **Fail closed.** An exception raised by a listener propagates out of ``revoke``; the caller's transaction is
  rolled back - the key stays live and nothing the revoking operation did persists (the request fails with 500).
  A listener that cannot do its job therefore never leaves a revocation without its consequences.
* **Arguments.** ``user_id`` (``app_user.user_id``), ``signing_key_id`` (``user_signing_key``), ``reason`` (a
  short code: ``deactivated``, ``mfa_reset``, ``password_reset``, ``certificate_invalid``, ``unwrap_failed``,
  ``integrity_failure``, ``unspecified``), ``revoked_at`` (aware UTC, the stored value).
* **Order and identity.** Listeners run in registration order; registering the same callable twice is a no-op.
  The registry is process-wide and thread-safe; :func:`register_signing_key_revocation_listener` returns a
  function that unregisters (tests use :func:`signing_key_revocation_listener` as a context manager).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Protocol

import psycopg

logger = logging.getLogger("paycheck.auth")

REVOCATION_REASONS = frozenset(
    {"deactivated", "mfa_reset", "password_reset", "certificate_invalid", "unwrap_failed", "integrity_failure",
     "unspecified"}
)


class SigningKeyRevocationListener(Protocol):
    def __call__(self, conn: psycopg.Connection[Any], *, user_id: int, signing_key_id: int, reason: str,
                 revoked_at: datetime) -> None: ...


_lock = threading.Lock()
_listeners: list[SigningKeyRevocationListener] = []


def register_signing_key_revocation_listener(fn: SigningKeyRevocationListener) -> Callable[[], None]:
    """Register ``fn`` (idempotent) and return a function that unregisters it."""
    if not callable(fn):
        raise TypeError("a revocation listener must be callable")
    with _lock:
        if fn not in _listeners:
            _listeners.append(fn)

    def unregister() -> None:
        unregister_signing_key_revocation_listener(fn)

    return unregister


def unregister_signing_key_revocation_listener(fn: SigningKeyRevocationListener) -> None:
    with _lock:
        if fn in _listeners:
            _listeners.remove(fn)


def registered_signing_key_revocation_listeners() -> tuple[SigningKeyRevocationListener, ...]:
    with _lock:
        return tuple(_listeners)


@contextmanager
def signing_key_revocation_listener(fn: SigningKeyRevocationListener) -> Iterator[SigningKeyRevocationListener]:
    """Register ``fn`` for the duration of a ``with`` block (tests, tools)."""
    unregister = register_signing_key_revocation_listener(fn)
    try:
        yield fn
    finally:
        unregister()


def notify_signing_key_revoked(conn: psycopg.Connection[Any], *, user_id: int, signing_key_id: int, reason: str,
                               revoked_at: datetime) -> None:
    """Run every listener inside the caller's transaction; the first exception aborts (and propagates)."""
    if reason not in REVOCATION_REASONS:
        raise ValueError(f"unknown signing-key revocation reason {reason!r}")
    for listener in registered_signing_key_revocation_listeners():
        try:
            listener(conn, user_id=user_id, signing_key_id=signing_key_id, reason=reason, revoked_at=revoked_at)
        except Exception:
            logger.exception("signing-key revocation listener failed; the revocation is rolled back "
                             "signing_key_id=%d reason=%s", signing_key_id, reason)
            raise
