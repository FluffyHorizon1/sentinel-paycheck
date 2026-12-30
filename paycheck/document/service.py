"""Parser service: sandboxed document analysis over a Unix socket (``Settings.sandbox_mode == "unix-socket"``).

Run as::

    python -I -m paycheck.document.service --socket /run/paycheck/parser.sock [--concurrency 2]

Why a service: the API process is multi-threaded, where ``fork`` + ``preexec_fn`` carries a (small) deadlock
risk and every fork briefly duplicates a large address space. The service is a small, single-purpose process -
ideally its own container/user with no database credentials and no keys - that spawns one sandboxed worker
per request with exactly the limits of subprocess mode (:func:`paycheck.document.sandbox.run_worker`).

Controls
--------
* Socket created under ``umask 0o117`` and then ``chmod 0660``: only the service user and its group (the API)
  can connect. A pre-existing path is replaced only if it *is* a socket; the parent directory must not be
  world-writable (CWE-379).
* Peer authentication with ``SO_PEERCRED`` (defence in depth on top of the file mode): only the uids in
  ``Settings.parser_service_allowed_uids`` (CLI ``--allowed-uid``, repeatable) may submit documents; an empty
  setting means the service's own uid only. Other peers receive a protocol error without the document being read.
* Requests are length-prefixed and bounded by ``Settings.max_upload_bytes``; reading has a deadline
  (slow-loris defence); at most ``concurrency`` requests are served at once (fixed acceptor pool; further
  connections wait in the bounded listen backlog).
* The service validates the worker output itself before replying (defence in depth); the API client then
  validates it **again** against its own SHA-256 - the service is not trusted either.
* Errors are reported as a one-byte status + a :class:`~paycheck.document.protocol.FailureReason` value: never
  worker text, never a traceback.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import os
import signal
import socket
import stat
import struct
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Final

from paycheck.document.limits import MAX_WORKER_OUTPUT_BYTES
from paycheck.document.protocol import (
    DocumentSandboxFailure,
    FailureReason,
    ProtocolError,
    recv_service_request,
    send_service_response,
)
from paycheck.errors import ConfigurationError, PayloadTooLarge, UnsupportedMediaType

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings

SERVICE_STATUS_OK: Final = 0
SERVICE_STATUS_ERROR: Final = 1
REQUEST_READ_TIMEOUT_S: Final = 15.0
_PEERCRED: Final = struct.Struct("3i")


def reason_for_status(status: int, payload: bytes) -> FailureReason:
    """Map an error response to a reason; anything outside the vocabulary is a protocol violation."""
    if status != SERVICE_STATUS_ERROR or len(payload) > 64:
        return FailureReason.SERVICE_PROTOCOL
    try:
        return FailureReason(payload.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return FailureReason.SERVICE_PROTOCOL


def _peer_uid(conn: socket.socket) -> int | None:
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        _pid, uid, _gid = _PEERCRED.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))
    except OSError:
        return None
    return uid


def bind_socket(path: Path, *, backlog: int) -> socket.socket:
    """Create the listening socket with 0660 permissions, refusing unsafe locations."""
    parent = path.parent.resolve()
    parent_mode = os.stat(parent).st_mode
    if parent_mode & stat.S_IWOTH:
        raise ConfigurationError(detail="parser socket directory must not be world-writable")
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode):
            raise ConfigurationError(detail="refusing to replace a non-socket at the parser socket path")
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o117)
    try:
        sock.bind(os.fspath(path))
    finally:
        os.umask(old_umask)
    os.chmod(path, 0o660)  # owner + API group may connect; least privilege for a socket  # nosec B103
    sock.listen(backlog)
    return sock


class ParserService:
    """A bounded pool of acceptor threads, each serving one request at a time."""

    def __init__(
        self,
        socket_path: Path,
        *,
        settings: Settings,
        concurrency: int | None = None,
        allowed_uids: Iterable[int] | None = None,
    ) -> None:
        concurrency = settings.parser_concurrency if concurrency is None else concurrency
        if not 1 <= concurrency <= 16:
            raise ConfigurationError(detail="parser service concurrency must be within 1..16")
        self.socket_path = Path(socket_path)
        self.concurrency = concurrency
        uids = tuple(settings.parser_service_allowed_uids) if allowed_uids is None else tuple(allowed_uids)
        self.allowed_uids: frozenset[int] = frozenset(uids) if uids else frozenset({os.getuid()})
        self.settings = settings.model_copy(
            update={"sandbox_mode": "subprocess", "parser_concurrency": concurrency, "parser_service_allowed_uids": uids}
        )
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._sock = bind_socket(self.socket_path, backlog=self.concurrency * 4)
        self._sock.settimeout(0.25)
        for n in range(self.concurrency):
            thread = threading.Thread(target=self._accept_loop, name=f"paycheck-parser-{n}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=self.settings.parser_timeout_s + 5)
        if self._sock is not None:
            self._sock.close()
        with contextlib.suppress(FileNotFoundError):
            if stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                os.unlink(self.socket_path)

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stop.wait(0.5):
                pass
        finally:
            self.stop()

    def _accept_loop(self) -> None:
        sock = self._sock
        if sock is None:  # pragma: no cover - start() always sets it
            return
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            with conn:
                self._serve(conn)

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(REQUEST_READ_TIMEOUT_S)
        if _peer_uid(conn) not in self.allowed_uids:  # unknown peer (None) is refused too: fail closed
            self._reply_error(conn, FailureReason.SERVICE_PROTOCOL)
            return
        try:
            data = recv_service_request(
                conn, max_bytes=self.settings.max_upload_bytes, deadline=time.monotonic() + REQUEST_READ_TIMEOUT_S
            )
        except (ProtocolError, TimeoutError, OSError):
            self._reply_error(conn, FailureReason.SERVICE_PROTOCOL)
            return
        try:
            raw = analyse_raw(data, settings=self.settings)
        except DocumentSandboxFailure as exc:
            self._reply_error(conn, exc.reason)
            return
        except (UnsupportedMediaType, PayloadTooLarge):
            self._reply_error(conn, FailureReason.UNSUPPORTED_MEDIA)
            return
        except Exception:  # never let one request kill an acceptor thread
            self._reply_error(conn, FailureReason.INTERNAL)
            return
        conn.settimeout(max(1.0, self.settings.parser_timeout_s))
        with contextlib.suppress(OSError):
            send_service_response(conn, SERVICE_STATUS_OK, raw)

    @staticmethod
    def _reply_error(conn: socket.socket, reason: FailureReason) -> None:
        with contextlib.suppress(OSError):
            send_service_response(conn, SERVICE_STATUS_ERROR, reason.value.encode("ascii"))


def analyse_raw(data: bytes, *, settings: Settings) -> bytes:
    """Sniff, hash, run one sandboxed worker and validate its output; return the validated raw JSON."""
    from paycheck.document.sandbox import check_exit, run_worker
    from paycheck.document.sniff import sniff_media_type
    from paycheck.document.validate import validate_worker_output

    media_type = sniff_media_type(data, max_bytes=settings.max_upload_bytes)
    digest = hashlib.sha256(data).hexdigest()
    run = run_worker(data, settings=settings)
    check_exit(run)
    if len(run.stdout) > MAX_WORKER_OUTPUT_BYTES:  # pragma: no cover - run_worker already bounds it
        raise DocumentSandboxFailure(FailureReason.OUTPUT_TOO_LARGE)
    validate_worker_output(
        run.stdout, expected_sha256=digest, media_type=media_type, size_bytes=len(data), max_pages=settings.max_pages
    )
    return run.stdout


def main(argv: list[str] | None = None) -> int:
    from paycheck.config import settings_from_env

    parser = argparse.ArgumentParser(prog="python -I -m paycheck.document.service", description=__doc__.splitlines()[0])
    parser.add_argument("--socket", required=True, type=Path, help="path of the Unix socket to create (0660)")
    parser.add_argument("--concurrency", type=int, default=None,
                        help="requests served in parallel, 1..16 (default: PAYCHECK_PARSER_CONCURRENCY or 2)")
    parser.add_argument("--allowed-uid", dest="allowed_uids", type=int, action="append", default=None, metavar="UID",
                        help="peer uid allowed to connect (SO_PEERCRED); repeatable; default: settings, else own uid")
    args = parser.parse_args(argv)
    from paycheck.document import ocr

    try:
        ocr.require()
    except ocr.OcrUnavailable as exc:  # fail closed (#127): no document is analysed without the visual check
        print(f"parser service: OCR engine unavailable ({exc}); refusing to start", file=sys.stderr)
        return 3
    service = ParserService(args.socket, settings=settings_from_env(), concurrency=args.concurrency,
                            allowed_uids=args.allowed_uids)

    def _terminate(signum: int, _frame: object) -> None:
        service._stop.set()

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    service.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
