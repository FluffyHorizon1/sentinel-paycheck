"""Parent side of the document sandbox: :func:`analyse_document` (implements ``paycheck.interfaces.AnalyseDocument``).

The API process does exactly three things with untrusted document bytes - size check, magic-byte sniff,
SHA-256 - and hands everything else to a separate, resource-limited worker process
(:mod:`paycheck.document.worker`), then validates the worker's output as untrusted
(:mod:`paycheck.document.validate`).

Isolation layers applied to every worker (subprocess mode) and what each one defends against
------------------------------------------------------------------------------------------------
=====================================  ==========================================================================
Layer                                  Defends against
=====================================  ==========================================================================
separate process, ``python -I``        parser memory corruption/RCE reaching API memory, keys and DB sessions;
                                       ``-I`` ignores ``PYTHON*`` env vars, user site-packages and the cwd on
                                       ``sys.path`` (no module planting via the private temp dir)
scrubbed env, private 0700 temp cwd    secret leakage through ``environ`` (DSNs, keys); temp-file races with
                                       other users (CWE-377/379)
``close_fds``                          inherited descriptors (DB sockets, key files) reachable from the worker
``RLIMIT_AS`` / ``RLIMIT_CPU``         memory and CPU exhaustion (decompression bombs, pathological layouts)
``RLIMIT_NOFILE`` / ``RLIMIT_FSIZE``   descriptor exhaustion; disk filling through temp files
``RLIMIT_CORE = 0``                    document contents/secrets persisted in core dumps
``PR_SET_NO_NEW_PRIVS``                privilege gain through setuid/setcap binaries after a compromise
``CLONE_NEWNET`` (best effort)         exfiltration / SSRF / C2 from a compromised parser (no interfaces)
uid/gid ``nobody`` when root           reading or modifying the application's files, keys and code
``PR_SET_PDEATHSIG`` + new session     orphaned workers; the whole process group (incl. tesseract) is killed
                                       on timeout
wall-clock timeout, bounded pipes      hangs; unbounded output exhausting the parent (stdout capped at 40 MiB,
                                       stderr counted and capped, never logged or returned)
no files read back                     symlink/hard-link attacks on the parent (CWE-59): results only via pipe
=====================================  ==========================================================================

What this module does *not* provide: a seccomp syscall filter, Landlock, or cgroup limits (``pids.max``,
memory accounting). Those belong to the container profile (seccomp default profile, read-only root
filesystem, ``pids`` limit) - see ``docs/handoff/document.md``.

``preexec_fn`` caveat: CPython documents that ``preexec_fn`` is not safe in the presence of threads (the child
could deadlock on a lock held by another parent thread at fork time). The hook here only calls
async-signal-safe-equivalent primitives (``setrlimit``, ``unshare``, ``prctl``, ``set*id``) on values computed
before ``fork``, imports nothing and allocates almost nothing; for heavily threaded API servers the
``unix-socket`` mode (:mod:`paycheck.document.service`) moves spawning into a dedicated single-purpose process.
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
import hashlib
import os
import pwd
import resource
import selectors
import shutil
import signal
import socket
import subprocess  # only fixed argv lists are ever executed, never a shell  # nosec B404
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from paycheck.contracts import MediaType
from paycheck.document.limits import (
    HARD_MAX_PAGES,
    MAX_WORKER_OUTPUT_BYTES,
    MAX_WORKER_STDERR_BYTES,
    SANDBOX_FSIZE_BYTES,
    SANDBOX_NOFILE,
    SANDBOX_PATH,
)
from paycheck.document.protocol import (
    EXIT_REASONS,
    DocumentSandboxFailure,
    FailureReason,
    ProtocolError,
    WorkerRequest,
    encode_worker_request,
    recv_service_response,
    send_service_request,
)
from paycheck.document.sniff import sniff_media_type
from paycheck.document.validate import validate_worker_output
from paycheck.errors import ConfigurationError
from paycheck.interfaces import DocumentAnalysis

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings

PR_SET_PDEATHSIG: Final = 1
PR_SET_NO_NEW_PRIVS: Final = 38
_STDERR_KEEP: Final = MAX_WORKER_STDERR_BYTES
_SLOTS_LOCK: Final = threading.Lock()
_SLOTS: dict[int, threading.BoundedSemaphore] = {}


def worker_slots(concurrency: int) -> threading.BoundedSemaphore:
    """Process-wide semaphore bounding simultaneous sandbox workers (``Settings.parser_concurrency``).

    One semaphore per configured value, shared by every caller in the process (API threads, service acceptors),
    so a burst of uploads queues instead of forking one 1 GiB worker per request (CWE-770).
    """
    with _SLOTS_LOCK:
        if concurrency not in _SLOTS:
            _SLOTS[concurrency] = threading.BoundedSemaphore(max(1, concurrency))
        return _SLOTS[concurrency]
_SERVICE_MARGIN_S: Final = 5.0
_BOOTSTRAP: Final = (
    "import sys, runpy; sys.path.insert(0, sys.argv[1]); "
    "runpy.run_module('paycheck.document.worker', run_name='__main__', alter_sys=True)"
)


def _load_prctl() -> Callable[..., int] | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        prctl = ctypes.CDLL(None, use_errno=True).prctl
    except (OSError, AttributeError):
        return None
    prctl.restype = ctypes.c_int
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    return prctl


_PRCTL: Final = _load_prctl()  # resolved before any fork: the child must not dlopen/import


@dataclass(frozen=True, slots=True)
class ChildPlan:
    """Everything the ``preexec_fn`` needs, computed in the parent before ``fork``."""

    rlimits: tuple[tuple[int, int, int], ...]
    address_space: int
    isolate_network: bool
    no_new_privs: bool
    drop_to: tuple[int, int] | None
    parent_pid: int


def _clamp(res: int, value: int) -> int:
    _, hard = resource.getrlimit(res)
    return value if hard == resource.RLIM_INFINITY else min(value, hard)


def plan_for(settings: Settings) -> ChildPlan:
    cpu = _clamp(resource.RLIMIT_CPU, max(1, settings.parser_cpu_s))
    nofile = _clamp(resource.RLIMIT_NOFILE, SANDBOX_NOFILE)
    fsize = _clamp(resource.RLIMIT_FSIZE, SANDBOX_FSIZE_BYTES)
    rlimits = (
        (resource.RLIMIT_CORE, 0, 0),
        (resource.RLIMIT_CPU, cpu, _clamp(resource.RLIMIT_CPU, cpu + 1)),
        (resource.RLIMIT_NOFILE, nofile, nofile),
        (resource.RLIMIT_FSIZE, fsize, fsize),
    )
    drop_to: tuple[int, int] | None = None
    if os.geteuid() == 0:
        try:
            entry = pwd.getpwnam("nobody")
            drop_to = (entry.pw_uid, entry.pw_gid)
        except KeyError:
            drop_to = (65534, 65534)
    return ChildPlan(
        rlimits=rlimits,
        address_space=_clamp(resource.RLIMIT_AS, settings.parser_memory_mb * 1024 * 1024),
        isolate_network=hasattr(os, "unshare") and hasattr(os, "CLONE_NEWNET"),
        no_new_privs=_PRCTL is not None,
        drop_to=drop_to,
        parent_pid=os.getpid(),
    )


def make_preexec(plan: ChildPlan) -> Callable[[], None]:
    """Return the hook run in the forked child just before ``exec``.

    Order matters: network unsharing needs ``CAP_SYS_ADMIN`` so it precedes the uid drop; the parent-death
    signal is cleared by credential changes so it follows it; ``RLIMIT_AS`` is applied last because the forked
    child still has the (possibly large) parent address space and must not need to allocate afterwards.
    """
    prctl = _PRCTL

    def preexec() -> None:
        for res, soft, hard in plan.rlimits:
            resource.setrlimit(res, (soft, hard))
        if plan.isolate_network:
            with contextlib.suppress(OSError):  # best effort; the worker reports the missing isolation
                os.unshare(os.CLONE_NEWNET)
        if plan.no_new_privs and prctl is not None and prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError("PR_SET_NO_NEW_PRIVS failed")
        if plan.drop_to is not None:
            uid, gid = plan.drop_to
            os.setgroups([])
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
                raise OSError("privilege drop failed")
        if prctl is not None:
            prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
            if os.getppid() != plan.parent_pid:
                os._exit(125)  # the parent died before PDEATHSIG was armed
        resource.setrlimit(resource.RLIMIT_AS, (plan.address_space, plan.address_space))

    return preexec


def sandbox_env(private_dir: str) -> dict[str, str]:
    """The worker's complete environment (nothing is inherited from the API process)."""
    env = {
        "PATH": SANDBOX_PATH,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": private_dir,
        "TMPDIR": private_dir,
        "OMP_THREAD_LIMIT": "1",
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
    }
    tessdata = os.environ.get("TESSDATA_PREFIX")  # deployment configuration of the OCR engine, if any
    if tessdata and os.path.isabs(tessdata) and os.path.isdir(tessdata):
        env["TESSDATA_PREFIX"] = tessdata
    return env


@functools.cache
def worker_command() -> tuple[str, ...]:
    """``python -I -m paycheck.document.worker`` when the isolated interpreter resolves this very package,
    else an equivalent fixed bootstrap that puts the package root (and nothing else) on ``sys.path``."""
    import paycheck

    origin = Path(paycheck.__file__).resolve()
    root = origin.parent.parent
    probe = [sys.executable, "-I", "-c", "import importlib.util as u; s = u.find_spec('paycheck'); print(s.origin if s else '')"]
    env = {"PATH": SANDBOX_PATH, "LANG": "C.UTF-8"}
    try:
        # fixed argv, no shell, no untrusted input
        completed = subprocess.run(  # noqa: S603  # nosec B603
            probe, capture_output=True, timeout=30, cwd="/", env=env, check=False
        )
        found = completed.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        found = ""
    if found and Path(found).resolve() == origin:
        return (sys.executable, "-I", "-m", "paycheck.document.worker")
    return (sys.executable, "-I", "-c", _BOOTSTRAP, str(root))


def _parent_netns() -> int | None:
    try:
        return os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return None


def build_request(settings: Settings, plan: ChildPlan) -> WorkerRequest:
    return WorkerRequest(
        max_bytes=settings.max_upload_bytes,
        max_pages=max(1, min(settings.max_pages, HARD_MAX_PAGES)),
        ocr_dpi=settings.ocr_dpi,
        budget_s=max(0.05, settings.parser_timeout_s * 0.85),
        parent_netns=_parent_netns() if plan.isolate_network else None,
        expect_no_new_privs=plan.no_new_privs,
        expect_unprivileged=plan.drop_to is not None,
        expect_rlimit_as=plan.address_space,
    )


# ---------------------------------------------------------------------------------------------------------------
# Running the worker
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WorkerRun:
    stdout: bytes
    returncode: int
    stderr_bytes: int
    stderr_digest: str  # SHA-256 prefix of the captured stderr: correlates crashes without exposing content
    elapsed_s: float


class _Timeout(Exception):
    pass


class _Oversize(Exception):
    pass


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)


def _exited(proc: subprocess.Popen[bytes]) -> bool:
    """Has the worker exited? Uses ``WNOWAIT`` so it is not reaped yet (``Popen.poll`` would reap it, after which
    its process-group id could in principle be recycled before the group is killed)."""
    try:
        return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None
    except ChildProcessError:
        return True


def _wait_exited(proc: subprocess.Popen[bytes], deadline: float) -> None:
    """Wait (without reaping, so the pgid cannot be recycled) until the worker exits or the deadline passes."""
    while True:
        if _exited(proc):
            return
        if time.monotonic() >= deadline:
            raise _Timeout
        time.sleep(0.005)


def _pump(proc: subprocess.Popen[bytes], payload: bytes, deadline: float, out_cap: int) -> tuple[bytes, int, bytes]:
    if proc.stdin is None or proc.stdout is None or proc.stderr is None:  # pragma: no cover - Popen(PIPE x3)
        raise DocumentSandboxFailure(FailureReason.SANDBOX_SETUP, detail="worker pipes missing")
    stdin_fd, out_fd, err_fd = proc.stdin.fileno(), proc.stdout.fileno(), proc.stderr.fileno()
    os.set_blocking(stdin_fd, False)
    sel = selectors.DefaultSelector()
    view = memoryview(payload)
    out = bytearray()
    err_kept = bytearray()
    err_total = 0
    try:
        sel.register(stdin_fd, selectors.EVENT_WRITE)
        sel.register(out_fd, selectors.EVENT_READ)
        sel.register(err_fd, selectors.EVENT_READ)
        reading = {out_fd, err_fd}
        while out_fd in reading or (err_fd in reading and not _exited(proc)):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _Timeout
            for key, _ in sel.select(timeout=min(remaining, 0.25)):
                fd = key.fd
                if fd == stdin_fd:
                    try:
                        written = os.write(stdin_fd, view[:65536])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        written = len(view)
                    view = view[written:]
                    if not view:
                        sel.unregister(stdin_fd)
                        proc.stdin.close()
                    continue
                chunk = os.read(fd, 65536)
                if not chunk:
                    sel.unregister(fd)
                    reading.discard(fd)
                elif fd == out_fd:
                    out += chunk
                    if len(out) > out_cap:
                        raise _Oversize
                else:
                    err_total += len(chunk)
                    if len(err_kept) < _STDERR_KEEP:
                        err_kept += chunk[: _STDERR_KEEP - len(err_kept)]
    finally:
        sel.close()
        if not proc.stdin.closed:
            with contextlib.suppress(OSError):
                proc.stdin.close()
    return bytes(out), err_total, bytes(err_kept)


def run_worker(data: bytes, *, settings: Settings, command: Sequence[str] | None = None) -> WorkerRun:
    """Spawn one sandboxed worker, feed it ``data``, return its raw (still untrusted) stdout.

    ``command`` exists so the test-suite can exercise the spawning and bounding machinery with a stand-in
    program; production callers never pass it.
    """
    plan = plan_for(settings)
    request = build_request(settings, plan)
    payload = encode_worker_request(request, data)
    timeout = settings.parser_timeout_s
    slots = worker_slots(settings.parser_concurrency)
    if not slots.acquire(timeout=max(0.0, timeout)):
        raise DocumentSandboxFailure(FailureReason.BUSY, detail="all worker slots in use")
    private_dir = tempfile.mkdtemp(prefix="paycheck-doc-")
    started = time.monotonic()
    proc: subprocess.Popen[bytes] | None = None
    try:
        if plan.drop_to is not None:
            os.chown(private_dir, plan.drop_to[0], plan.drop_to[1])
        argv = list(command or worker_command())
        try:
            # fixed argv, no shell; the untrusted document travels only through stdin
            proc = subprocess.Popen(  # noqa: S603  # nosec B603
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=private_dir,
                env=sandbox_env(private_dir),
                close_fds=True,
                start_new_session=True,
                preexec_fn=make_preexec(plan),  # see the module docstring for the thread-safety caveat
                bufsize=0,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise DocumentSandboxFailure(FailureReason.SANDBOX_SETUP, detail=type(exc).__name__) from exc
        deadline = started + timeout
        try:
            stdout, err_total, err_kept = _pump(proc, payload, deadline, MAX_WORKER_OUTPUT_BYTES)
            _wait_exited(proc, deadline)
        except _Timeout as exc:
            raise DocumentSandboxFailure(FailureReason.TIMEOUT, detail=f"exceeded {timeout:.3f}s") from exc
        except _Oversize as exc:
            detail = f"stdout > {MAX_WORKER_OUTPUT_BYTES} bytes"
            raise DocumentSandboxFailure(FailureReason.OUTPUT_TOO_LARGE, detail=detail) from exc
        except OSError as exc:  # pipe/selector failure: fail closed as a sandbox error, not a 500
            raise DocumentSandboxFailure(FailureReason.INTERNAL, detail=type(exc).__name__) from exc
        finally:
            _kill_group(proc)  # leader not yet reaped -> its pgid cannot have been recycled
            proc.wait()
        return WorkerRun(
            stdout=stdout,
            returncode=proc.returncode,
            stderr_bytes=err_total,
            stderr_digest=hashlib.sha256(err_kept).hexdigest()[:16],
            elapsed_s=time.monotonic() - started,
        )
    finally:
        slots.release()
        shutil.rmtree(private_dir, ignore_errors=True)  # fd-based on Linux: immune to symlink swaps


def check_exit(run: WorkerRun) -> None:
    if run.returncode == 0:
        return
    diag = f"exit={run.returncode}; stderr_bytes={run.stderr_bytes}; stderr_sha256={run.stderr_digest}"
    if run.returncode < 0:
        raise DocumentSandboxFailure(FailureReason.CRASHED, detail=f"signal {signal.Signals(-run.returncode).name}; {diag}")
    raise DocumentSandboxFailure(EXIT_REASONS.get(run.returncode, FailureReason.NONZERO_EXIT), detail=diag)


# ---------------------------------------------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------------------------------------------


def _via_service(data: bytes, settings: Settings) -> bytes:
    from paycheck.document.service import SERVICE_STATUS_OK, reason_for_status

    path = settings.parser_socket
    if path is None:
        raise ConfigurationError(detail="sandbox_mode is unix-socket but parser_socket is not set")
    deadline = time.monotonic() + settings.parser_timeout_s + _SERVICE_MARGIN_S
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            sock.connect(os.fspath(path))
            send_service_request(sock, data)
            status, payload = recv_service_response(sock, max_bytes=MAX_WORKER_OUTPUT_BYTES, deadline=deadline)
    except (FileNotFoundError, ConnectionRefusedError) as exc:
        raise DocumentSandboxFailure(FailureReason.SERVICE_UNAVAILABLE, detail=type(exc).__name__) from exc
    except TimeoutError as exc:
        raise DocumentSandboxFailure(FailureReason.TIMEOUT, detail="parser service did not answer in time") from exc
    except (ProtocolError, OSError) as exc:
        raise DocumentSandboxFailure(FailureReason.SERVICE_PROTOCOL, detail=type(exc).__name__) from exc
    if status != SERVICE_STATUS_OK:
        raise DocumentSandboxFailure(reason_for_status(status, payload), detail="reported by parser service")
    return payload


def analyse_document(data: bytes, *, settings: Settings) -> DocumentAnalysis:
    """Analyse an uploaded invoice (PDF/PNG/JPEG) in the sandbox; see :class:`paycheck.interfaces.AnalyseDocument`.

    Raises:
        PayloadTooLarge / UnsupportedMediaType: rejected by the parent before any parsing.
        SandboxFailure: the worker failed, timed out or produced output that failed validation
            (:class:`~paycheck.document.protocol.DocumentSandboxFailure` carries the server-side reason).
    """
    blob = bytes(data)
    media_type: MediaType = sniff_media_type(blob, max_bytes=settings.max_upload_bytes)
    digest = hashlib.sha256(blob).hexdigest()
    started = time.monotonic()
    if settings.sandbox_mode == "unix-socket":
        raw = _via_service(blob, settings)
    else:
        run = run_worker(blob, settings=settings)
        check_exit(run)
        raw = run.stdout
    analysis = validate_worker_output(
        raw, expected_sha256=digest, media_type=media_type, size_bytes=len(blob), max_pages=settings.max_pages
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return DocumentAnalysis(
        extraction=analysis.extraction.model_copy(update={"duration_ms": elapsed_ms}),
        page_images=analysis.page_images,
        redacted_page_images=analysis.redacted_page_images,
    )
