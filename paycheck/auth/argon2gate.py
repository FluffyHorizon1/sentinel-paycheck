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

Two lanes (review round 3, B3-1)
--------------------------------
One queue for everything let anybody on the Internet starve the people who approve payments: anonymous logins with
throw-away usernames are fresh throttle keys, each pays the dummy verification, and a modest flood kept every slot
and every waiting place taken - step-ups answered ``503``. So work is admitted in one of two lanes:

* :data:`LANE_ANONYMOUS` - password checks of logins that present no valid device cookie (real or unknown
  username alike). At most ``Settings.argon2_anonymous_share_percent`` (50 %) of the budget, its own short queue
  (``Settings.argon2_anonymous_max_waiting``, 4) - a flood beyond that is refused at once, **before any Argon2
  work**, and can occupy neither the rest of the budget nor more than a handful of worker threads;
* :data:`LANE_SESSION` (the default) - session-bound work: step-up, signing-key unwrap, password change, logins from
  a trusted device, administration. It may use the whole budget, so at least the other half is always its own,
  and its waiters go first: an anonymous computation is never admitted while session work is waiting.

One admission per sign-off: :meth:`Argon2Gate.request_scope` (entered by the API middleware around every request)
lets step-up *keep* its reservation when it succeeds (``admit(..., carry=True)``); the signature that follows in
the same request - :meth:`ApprovalSigningService.sign_statement`, once or twice - runs inside that reservation
and can no longer meet a full gate after the TOTP step was consumed. The reservation returns when the response
starts (a slow reader of the response holds nothing).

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
from contextvars import ContextVar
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


LANE_SESSION = "session"  # step-up, signing, password change, trusted-device logins, administration (default)
LANE_ANONYMOUS = "anonymous"  # password checks of logins without a valid device cookie
_LANES = (LANE_SESSION, LANE_ANONYMOUS)
REFUSAL_LOG_INTERVAL_SECONDS = 10  # one warning per lane per interval, carrying the running total


class RequestScope:
    """The reservation one request keeps between its Argon2 computations (:meth:`Argon2Gate.request_scope`).

    All fields are guarded by the gate's lock. ``pins`` counts the admissions currently running inside the carried
    reservation: it is returned to the budget only when the scope is closed *and* nothing runs in it any more, so
    the sum of running computations never exceeds the budget whatever the interleaving."""

    __slots__ = ("carried_kib", "closed", "gate", "lane", "pins")

    def __init__(self, gate: Argon2Gate) -> None:
        self.gate = gate
        self.carried_kib = 0
        self.lane = LANE_SESSION
        self.pins = 0
        self.closed = False

    def release(self) -> None:
        """Return the carried reservation and stop carrying (idempotent; later admissions are ordinary ones)."""
        self.gate._close(self)


_REQUEST_SCOPE: ContextVar[RequestScope | None] = ContextVar("paycheck_argon2_request_scope", default=None)


class Argon2Gate:
    """Weighted FIFO semaphore over a memory budget in KiB, with two lanes (see the module docstring)."""

    def __init__(self, *, budget_kib: int, max_waiting: int, wait_seconds: float,
                 anonymous_share_percent: int = 50, anonymous_max_waiting: int = 4) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._queues: dict[str, deque[object]] = {lane: deque() for lane in _LANES}
        self._local = threading.local()
        self._in_use: dict[str, int] = dict.fromkeys(_LANES, 0)
        self.peak_kib = 0  # high-water mark of reserved memory, both lanes (observability, tests)
        self.peak_anonymous_kib = 0  # ... of the anonymous lane alone
        self.refused = 0  # Argon2Busy raised so far
        self.refused_by_lane: dict[str, int] = dict.fromkeys(_LANES, 0)
        self._logged_at: dict[str, float] = dict.fromkeys(_LANES, float("-inf"))
        self._budget = 0
        self._anonymous_budget = 0
        self._max_waiting: dict[str, int] = dict.fromkeys(_LANES, 0)
        self._wait_seconds = 0.0
        self.configure(budget_kib=budget_kib, max_waiting=max_waiting, wait_seconds=wait_seconds,
                       anonymous_share_percent=anonymous_share_percent, anonymous_max_waiting=anonymous_max_waiting)

    # ------------------------------------------------------------------ configuration
    def configure(self, *, budget_kib: int, max_waiting: int, wait_seconds: float,
                  anonymous_share_percent: int = 50, anonymous_max_waiting: int = 4) -> None:
        """(Re)configure the limits. Admissions in progress keep their reservation; new ones see the new limits."""
        if (budget_kib < 1 or max_waiting < 0 or anonymous_max_waiting < 0 or wait_seconds <= 0
                or not 1 <= anonymous_share_percent <= 99):
            raise ConfigurationError(detail="invalid Argon2 gate limits")
        with self._cond:
            self._budget = budget_kib
            self._anonymous_budget = max(1, budget_kib * anonymous_share_percent // 100)
            self._max_waiting = {LANE_SESSION: max_waiting, LANE_ANONYMOUS: anonymous_max_waiting}
            self._wait_seconds = wait_seconds
            self._cond.notify_all()

    @property
    def budget_kib(self) -> int:
        return self._budget

    @property
    def anonymous_budget_kib(self) -> int:
        """The most the anonymous lane may hold; the rest of the budget is reserved for session-bound work."""
        return self._anonymous_budget

    @property
    def ceiling_kib(self) -> int:
        """Largest single computation every lane can admit (what parameters read from storage may ask for)."""
        return min(self._budget, self._anonymous_budget)

    @property
    def in_use_kib(self) -> int:
        with self._cond:
            return sum(self._in_use.values())

    def in_use_in(self, lane: str) -> int:
        with self._cond:
            return self._in_use[lane]

    @property
    def waiting(self) -> int:
        with self._cond:
            return sum(len(queue) for queue in self._queues.values())

    def waiting_in(self, lane: str) -> int:
        with self._cond:
            return len(self._queues[lane])

    def retry_after_seconds(self) -> int:
        return max(1, math.ceil(self._wait_seconds))

    def refuse_if_saturated(self, lane: str) -> None:
        """Raise :class:`Argon2Busy` when the lane's waiting room is full - the same refusal :meth:`admit` would
        give, available before the caller has done any work at all (the login path asks before it touches the
        database). No-op while there is room, or when the lane does not queue."""
        with self._cond:
            queue = self._queues[lane]
            if queue and len(queue) >= self._max_waiting[lane]:
                self._refuse(lane, "queue full")

    # ------------------------------------------------------------------ admission
    @contextmanager
    def admit(self, cost_kib: int, *, lane: str = LANE_SESSION, carry: bool = False) -> Iterator[None]:
        """Run the body with ``cost_kib`` of the budget reserved in ``lane``.

        Re-entrant: an admission of at most what this thread - or this request (:meth:`request_scope`) - already
        holds is free, and a larger one reserves only the difference, in the lane already in use. With
        ``carry=True`` a body that completes without raising leaves its reservation with the request, to be reused
        by the later computations of the same request and returned when the request is answered; outside a
        request scope, or nested in another admission, ``carry`` has no effect."""
        if cost_kib < 1 or lane not in _LANES:
            raise ValueError("an Argon2 admission needs a cost of at least 1 KiB and a known lane")
        held: int = getattr(self._local, "held", 0)
        if cost_kib <= held:  # nested in this thread's own, larger admission
            yield
            return
        held_lane: str = getattr(self._local, "lane", lane)
        scope = _REQUEST_SCOPE.get() if not held else None  # an outer admission already accounts for the scope
        if scope is not None and scope.gate is not self:
            scope = None
        carried = self._pin(scope) if scope is not None else 0
        pinned = carried > 0
        active_lane = held_lane if held else (scope.lane if scope is not None and pinned else lane)
        covered = max(held, carried)
        extra = max(0, cost_kib - covered)
        kept = False
        try:
            if extra:
                self._acquire(active_lane, extra)
            self._local.held, self._local.lane = max(cost_kib, covered), active_lane
            try:
                yield
                if carry and extra and scope is not None and not held:
                    kept = self._carry(scope, cost_kib, active_lane)
            finally:
                self._local.held, self._local.lane = held, held_lane
                if extra and not kept:
                    self._release(active_lane, extra)
        finally:
            if pinned and scope is not None:
                self._unpin(scope)

    @contextmanager
    def request_scope(self) -> Iterator[RequestScope]:
        """Scope of one request: a reservation made with ``carry=True`` inside it is kept until the scope is
        released - by the caller (the API middleware does so when the response starts) or at the end of the block.
        Context variables follow a request into the worker thread that runs its endpoint, so the endpoint's
        admissions find the scope."""
        scope = RequestScope(self)
        token = _REQUEST_SCOPE.set(scope)
        try:
            yield scope
        finally:
            _REQUEST_SCOPE.reset(token)
            self._close(scope)

    def _pin(self, scope: RequestScope) -> int:
        """What the scope carries, pinned for the caller's body (0, unpinned, when it carries nothing)."""
        with self._cond:
            if scope.closed or not scope.carried_kib:
                return 0
            scope.pins += 1
            return scope.carried_kib

    def _unpin(self, scope: RequestScope) -> None:
        with self._cond:
            scope.pins -= 1
            if scope.closed and scope.pins == 0:
                self._drop(scope)

    def _carry(self, scope: RequestScope, cost_kib: int, lane: str) -> bool:
        with self._cond:
            if scope.closed:
                return False
            scope.carried_kib, scope.lane = cost_kib, lane
            return True

    def _close(self, scope: RequestScope) -> None:
        with self._cond:
            scope.closed = True  # nothing can be parked here any more
            if scope.pins == 0:
                self._drop(scope)

    def _drop(self, scope: RequestScope) -> None:
        """Lock held: return what the scope carries."""
        carried, scope.carried_kib = scope.carried_kib, 0
        if carried:
            self._in_use[scope.lane] -= carried
            self._cond.notify_all()

    def _fits(self, lane: str, extra: int) -> bool:
        """Lock held. Session-bound work may use the whole budget; anonymous work only its share, and never while
        session-bound work is waiting."""
        if sum(self._in_use.values()) + extra > self._budget:
            return False
        if lane == LANE_ANONYMOUS:
            return self._in_use[LANE_ANONYMOUS] + extra <= self._anonymous_budget and not self._queues[LANE_SESSION]
        return True

    def _acquire(self, lane: str, extra: int) -> None:
        with self._cond:
            if extra > (self._anonymous_budget if lane == LANE_ANONYMOUS else self._budget):
                # Can never run: a configuration error (production validation refuses it) or parameters from the
                # database that bypassed within_ceiling. Fail closed.
                raise ConfigurationError(detail="an Argon2 computation exceeds the memory budget of its lane")
            queue = self._queues[lane]
            if not queue and self._fits(lane, extra):
                self._take(lane, extra)
                return
            if len(queue) >= self._max_waiting[lane]:
                self._refuse(lane, "queue full")
            ticket = object()
            queue.append(ticket)
            deadline = time.monotonic() + self._wait_seconds
            try:
                while not (queue[0] is ticket and self._fits(lane, extra)):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._refuse(lane, "wait timed out")
                    self._cond.wait(remaining)
                queue.popleft()
                self._take(lane, extra)
            finally:
                if ticket in queue:  # timed out or interrupted: leave the queue, let the next one try
                    queue.remove(ticket)
                self._cond.notify_all()

    def _take(self, lane: str, extra: int) -> None:
        self._in_use[lane] += extra
        self.peak_kib = max(self.peak_kib, sum(self._in_use.values()))
        if lane == LANE_ANONYMOUS:
            self.peak_anonymous_kib = max(self.peak_anonymous_kib, self._in_use[lane])

    def _refuse(self, lane: str, why: str) -> None:
        """Lock held."""
        self.refused += 1
        self.refused_by_lane[lane] += 1
        now = time.monotonic()
        if now - self._logged_at[lane] >= REFUSAL_LOG_INTERVAL_SECONDS:  # a flood must not become a log flood
            self._logged_at[lane] = now
            logger.warning("argon2 gate is refusing computations lane=%s (%s) in_use_kib=%d budget_kib=%d waiting=%d "
                           "refused_in_lane=%d (logged at most every %d s per lane)", lane, why,
                           sum(self._in_use.values()), self._budget, len(self._queues[lane]),
                           self.refused_by_lane[lane], REFUSAL_LOG_INTERVAL_SECONDS)
        raise Argon2Busy(self.retry_after_seconds())

    def _release(self, lane: str, extra: int) -> None:
        with self._cond:
            self._in_use[lane] -= extra
            self._cond.notify_all()


def within_ceiling(gate: Argon2Gate, *, memory_kib: int, time_cost: int, parallelism: int) -> bool:
    """Whether parameters *read from storage* may be computed at all (memory within what every lane can admit,
    time and lanes within fixed sanity bounds). ``False`` means: refuse, fail closed."""
    return 1 <= memory_kib <= gate.ceiling_kib and 1 <= time_cost <= MAX_TIME_COST and 1 <= parallelism <= MAX_PARALLELISM


_PROCESS_GATE = Argon2Gate(budget_kib=256 * KIB_PER_MIB, max_waiting=16, wait_seconds=2.0)


def process_gate() -> Argon2Gate:
    """The one gate of this process (memory is a per-process resource)."""
    return _PROCESS_GATE


def configure_process_gate(settings: Settings) -> Argon2Gate:
    """Configure the process-wide gate from ``Settings`` (every entry point does, via ``SecurityCore.build``).

    Refuses - in every environment - a configuration in which the anonymous lane could not hold one computation:
    every sign-in from a browser without a device cookie runs there, so none could ever be admitted. Better not to
    start than to answer each login with an error."""
    budget_kib = settings.argon2_memory_budget_mib * KIB_PER_MIB
    largest_kib = max(settings.password_hash.memory_cost_kib, settings.signing_key_kdf.memory_cost_kib)
    if budget_kib * settings.argon2_anonymous_share_percent // 100 < largest_kib:
        raise ConfigurationError(
            detail="argon2_anonymous_share_percent of argon2_memory_budget_mib is smaller than one Argon2id "
                   "computation: no sign-in could run (raise the budget or the share)")
    _PROCESS_GATE.configure(budget_kib=budget_kib,
                            max_waiting=settings.argon2_max_waiting, wait_seconds=settings.argon2_wait_seconds,
                            anonymous_share_percent=settings.argon2_anonymous_share_percent,
                            anonymous_max_waiting=settings.argon2_anonymous_max_waiting)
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
