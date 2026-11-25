"""Process-wide bound on concurrent Argon2id work (review round 2, finding B3).

Every Argon2id computation allocates its full memory cost (``m`` KiB, 64 MiB with the production parameters) for
its whole duration. Unbounded, a burst of logins - or of dummy verifications for unknown usernames - multiplies
that by the size of the request thread pool (40) and the API's 1 GiB container is OOM-killed (review PoC: 12
concurrent logins -> +705 MiB RSS). The :class:`Argon2Gate` is a **weighted, FIFO, fail-fast semaphore** over a
memory budget:

* :meth:`Argon2Gate.admit` reserves the computation's memory cost before it starts and returns it afterwards,
  so the sum of the costs of the computations running at once never exceeds ``Settings.argon2_memory_budget_mib``
  (default 256 MiB = four production-cost computations; see docs/handoff/auth-round2.md for the sizing);
* waiters queue in arrival order (a large request cannot be starved by small ones); at most
  ``Settings.argon2_max_waiting`` wait, each for at most ``Settings.argon2_wait_seconds`` - beyond either bound the
  request fails at once with :class:`Argon2Busy` (``503 SERVICE_BUSY`` + ``Retry-After``). Nothing ever queues
  unboundedly and a waiting request holds no memory;
* admissions are **re-entrant per thread**: a flow that admits the largest cost it will need (login: password
  verification, then perhaps signing-key work and a rehash) runs every nested computation inside that one
  reservation, so a request never holds part of the budget while waiting for more (no hold-and-wait deadlock);
* the gate is process-wide (:func:`process_gate`); :class:`paycheck.auth.core.SecurityCore` configures it from
  ``Settings``. Memory is a per-process resource, so two cores in one process (tests, tools) share one budget.

:func:`memory_budget_problems` compares the budget, plus the temp-file space of in-flight uploads, with the
container's cgroup memory limit at start-up (production refuses to start when they exceed half of it).
:func:`allocator_warnings` logs a warning for Argon2 costs that glibc would serve from per-thread malloc arenas
(:func:`arena_retention_risk`: by default at most 32 MiB, or below ``MALLOC_MMAP_THRESHOLD_`` when that is set)
unless ``MALLOC_ARENA_MAX`` or a small ``MALLOC_MMAP_THRESHOLD_`` is configured: freed blocks would stay resident
and RSS would follow the number of threads rather than the gate. (A warning, not a refusal: it is specific to the
allocator.)

Callers that compute with parameters read from the database (stored password hashes, signing-key envelopes) must
check them against :func:`within_ceiling` first: a database writer could otherwise plant ``m=4 GiB`` and turn one
login into an OOM. Such parameters are refused (fail closed), never admitted.
"""

from __future__ import annotations

import logging
import math
import os
import shutil
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from paycheck.auth.ratelimit import RateLimitExceeded
from paycheck.config import Settings
from paycheck.errors import ConfigurationError

logger = logging.getLogger("paycheck.auth")

MIB = 1024 * 1024
KIB_PER_MIB = 1024
# glibc returns a freed block to the OS only if it was mmap()ed. By default blocks above the *dynamic* mmap threshold
# are, and that threshold only ever rises to the size of a freed mmapped block, capped at 32 MiB on 64-bit: so a
# repeated Argon2 allocation of at most 32 MiB ends up in the worker thread's malloc arena and stays resident after
# free(), and RSS follows the number of threads that ever hashed, whatever the gate admits at once. Setting
# MALLOC_MMAP_THRESHOLD_=T fixes the threshold at T (blocks below T stay in arenas); MALLOC_ARENA_MAX bounds the
# number of arenas and so the retained memory. Measured (glibc 2.39, MALLOC_MMAP_THRESHOLD_=64 MiB in the
# environment): 8 threads x 48 MiB, two admitted at a time, +384 MiB that never came back; 64 MiB blocks returned to
# baseline after every computation. The production cost (64 MiB) is mmapped under every setting short of a larger T.
GLIBC_DYNAMIC_MMAP_MAX = 32 * MIB
# Parameters read from the database above these are refused outright (fail closed, never computed).
MAX_TIME_COST = 10
MAX_PARALLELISM = 16
_CGROUP_LIMIT_FILES = ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")


class Argon2Busy(RateLimitExceeded):
    """``503 SERVICE_BUSY`` with ``Retry-After``: the Argon2 budget is fully used and the wait would be too long.

    A subclass of :class:`~paycheck.auth.ratelimit.RateLimitExceeded` so the API error handler emits the
    ``Retry-After`` header; the status and code are its own."""

    code = "SERVICE_BUSY"
    http_status = 503
    public_message = "The service is busy. Please try again in a moment."


class Argon2Gate:
    """Weighted FIFO semaphore over a memory budget in KiB (see the module docstring)."""

    def __init__(self, *, budget_kib: int, max_waiting: int, wait_seconds: float) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._queue: deque[object] = deque()
        self._local = threading.local()
        self._in_use = 0
        self.peak_kib = 0  # high-water mark of admitted cost (observability, tests)
        self.refused = 0  # Argon2Busy raised so far
        self._budget = 0
        self._max_waiting = 0
        self._wait_seconds = 0.0
        self.configure(budget_kib=budget_kib, max_waiting=max_waiting, wait_seconds=wait_seconds)

    # ------------------------------------------------------------------ configuration
    def configure(self, *, budget_kib: int, max_waiting: int, wait_seconds: float) -> None:
        """(Re)configure the limits. Admissions in progress keep their reservation; new ones see the new limits."""
        if budget_kib < 1 or max_waiting < 0 or wait_seconds <= 0:
            raise ConfigurationError(detail="invalid Argon2 gate limits")
        with self._cond:
            self._budget = budget_kib
            self._max_waiting = max_waiting
            self._wait_seconds = wait_seconds
            self._cond.notify_all()

    @property
    def budget_kib(self) -> int:
        return self._budget

    @property
    def in_use_kib(self) -> int:
        with self._cond:
            return self._in_use

    @property
    def waiting(self) -> int:
        with self._cond:
            return len(self._queue)

    def retry_after_seconds(self) -> int:
        return max(1, math.ceil(self._wait_seconds))

    # ------------------------------------------------------------------ admission
    @contextmanager
    def admit(self, cost_kib: int) -> Iterator[None]:
        """Run the body with ``cost_kib`` of the budget reserved (re-entrant: nested admissions of at most the
        enclosing cost are free; a larger nested cost reserves only the difference)."""
        if cost_kib < 1:
            raise ValueError("an Argon2 cost is at least 1 KiB")
        held: int = getattr(self._local, "held", 0)
        if cost_kib <= held:
            yield
            return
        extra = cost_kib - held
        self._acquire(extra)
        self._local.held = cost_kib
        try:
            yield
        finally:
            self._local.held = held
            self._release(extra)

    def _acquire(self, extra: int) -> None:
        with self._cond:
            if extra > self._budget:
                # Can never run: a configuration error (production validation refuses it) or parameters from the
                # database that bypassed within_ceiling. Fail closed.
                raise ConfigurationError(detail="an Argon2 computation exceeds the whole memory budget")
            if not self._queue and self._in_use + extra <= self._budget:
                self._take(extra)
                return
            if len(self._queue) >= self._max_waiting:
                self._refuse("queue full")
            ticket = object()
            self._queue.append(ticket)
            deadline = time.monotonic() + self._wait_seconds
            try:
                while not (self._queue[0] is ticket and self._in_use + extra <= self._budget):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._refuse("wait timed out")
                    self._cond.wait(remaining)
                self._queue.popleft()
                self._take(extra)
            finally:
                if ticket in self._queue:  # timed out or interrupted: leave the queue, let the next one try
                    self._queue.remove(ticket)
                self._cond.notify_all()

    def _take(self, extra: int) -> None:
        self._in_use += extra
        self.peak_kib = max(self.peak_kib, self._in_use)

    def _refuse(self, why: str) -> None:
        self.refused += 1
        logger.warning("argon2 gate refused a computation (%s) in_use_kib=%d budget_kib=%d waiting=%d",
                       why, self._in_use, self._budget, len(self._queue))
        raise Argon2Busy(self.retry_after_seconds())

    def _release(self, extra: int) -> None:
        with self._cond:
            self._in_use -= extra
            self._cond.notify_all()


def within_ceiling(gate: Argon2Gate, *, memory_kib: int, time_cost: int, parallelism: int) -> bool:
    """Whether parameters *read from storage* may be computed at all (memory within the whole budget, time and
    lanes within fixed sanity bounds). ``False`` means: refuse, fail closed."""
    return 1 <= memory_kib <= gate.budget_kib and 1 <= time_cost <= MAX_TIME_COST and 1 <= parallelism <= MAX_PARALLELISM


_PROCESS_GATE = Argon2Gate(budget_kib=256 * KIB_PER_MIB, max_waiting=16, wait_seconds=2.0)


def process_gate() -> Argon2Gate:
    """The one gate of this process (memory is a per-process resource)."""
    return _PROCESS_GATE


def configure_process_gate(settings: Settings) -> Argon2Gate:
    _PROCESS_GATE.configure(budget_kib=settings.argon2_memory_budget_mib * KIB_PER_MIB,
                            max_waiting=settings.argon2_max_waiting, wait_seconds=settings.argon2_wait_seconds)
    return _PROCESS_GATE


# ---------------------------------------------------------------------------------------------- start-up checks
def container_memory_limit_bytes() -> int | None:
    """The cgroup (v2, then v1) memory limit of this process, or ``None`` when unlimited or unknown."""
    for name in _CGROUP_LIMIT_FILES:
        try:
            text = Path(name).read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            continue
        if text == "max":
            return None
        try:
            value = int(text)
        except ValueError:
            continue
        return value if 0 < value < (1 << 60) else None  # cgroup v1 reports ~2^63 when unlimited
    return None


def arena_retention_risk(cost_bytes: int, environ: dict[str, str] | None = None) -> bool:
    """Whether glibc would keep freed Argon2 blocks of ``cost_bytes`` resident per thread (see GLIBC_DYNAMIC_MMAP_MAX).
    Tiny costs (< 1 MiB, the test parameters) are irrelevant."""
    env = os.environ if environ is None else environ
    if cost_bytes < MIB or env.get("MALLOC_ARENA_MAX"):
        return False
    raw = env.get("MALLOC_MMAP_THRESHOLD_")
    if raw is not None:
        try:
            return cost_bytes < int(raw)
        except ValueError:
            pass
    return cost_bytes <= GLIBC_DYNAMIC_MMAP_MAX


def allocator_warnings(settings: Settings, environ: dict[str, str] | None = None) -> list[str]:
    """Advisory (logged, never fatal: allocator-specific): configured Argon2 costs glibc would keep resident."""
    costs = (settings.password_hash.memory_cost_kib * 1024, settings.signing_key_kdf.memory_cost_kib * 1024)
    if any(arena_retention_risk(cost, environ) for cost in costs):
        return ["an Argon2 memory cost would be served from glibc's per-thread malloc arenas and stay resident, so "
                "RSS could exceed the gate's budget: set MALLOC_MMAP_THRESHOLD_=131072 (or at least "
                "MALLOC_ARENA_MAX=2) for the API process, or keep the cost above 32 MiB"]
    return []


def upload_spool_bytes(settings: Settings) -> int:
    """Worst-case temp-file space of the multipart bodies the middleware lets in at once."""
    return settings.upload_max_concurrent * (settings.max_upload_bytes + settings.max_eml_bytes + MIB)


def memory_budget_problems(settings: Settings, *, limit_bytes: int | None = None,
                           temp_dir: str | None = None) -> list[str]:
    """Start-up sizing checks (docs/handoff/auth-round2.md): the Argon2 budget plus the upload spool (tmpfs pages
    count against the container's memory) must stay within half of the cgroup memory limit, and the temp
    directory must hold the upload spool."""
    problems: list[str] = []
    limit = limit_bytes if limit_bytes is not None else container_memory_limit_bytes()
    need = settings.argon2_memory_budget_mib * MIB + upload_spool_bytes(settings)
    if limit is not None and need > limit // 2:
        problems.append(f"Argon2 budget + upload spool ({need // MIB} MiB) exceed half of the container memory "
                        f"limit ({limit // MIB} MiB)")
    directory = temp_dir or tempfile.gettempdir()
    try:
        total = shutil.disk_usage(directory).total
    except OSError:
        total = None
    if total is not None and total < upload_spool_bytes(settings):
        problems.append(f"the temp directory ({total // MIB} MiB) cannot hold {settings.upload_max_concurrent} "
                        "concurrent uploads")
    return problems
