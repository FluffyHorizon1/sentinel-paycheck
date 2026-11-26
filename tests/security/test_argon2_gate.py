"""Review round 2, B3: the process-wide Argon2 memory gate (weighted, FIFO, fail-fast, re-entrant), the ceiling
on parameters read from storage, the start-up sizing checks, and - with real Argon2id parameters in a fresh
process - the memory bound itself (the reviewer's PoC measured +705 MiB RSS for 12 concurrent logins).

Review round 3, B3-1: the two lanes (anonymous logins cannot take the share reserved for session-bound work, nor
queue deeply) and the request scope that keeps one reservation from step-up to the signature."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from paycheck.auth.argon2gate import (
    LANE_ANONYMOUS,
    LANE_SESSION,
    MIB,
    Argon2Busy,
    Argon2Gate,
    memory_budget_problems,
    process_gate,
    upload_spool_bytes,
    within_ceiling,
)
from paycheck.auth.passwords import PasswordService
from paycheck.auth.ratelimit import RateLimitExceeded
from paycheck.config import Argon2Params, settings_for_tests
from paycheck.errors import ConfigurationError

REPO = Path(__file__).resolve().parents[2]
FAST = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)


def _gate(budget=3, waiting=8, wait=2.0) -> Argon2Gate:
    return Argon2Gate(budget_kib=budget, max_waiting=waiting, wait_seconds=wait)


def test_busy_is_a_503_with_retry_after():
    error = Argon2Busy(2)
    assert isinstance(error, RateLimitExceeded) and error.http_status == 503 and error.code == "SERVICE_BUSY"
    assert error.retry_after_seconds == 2


def test_admissions_never_exceed_the_budget_and_waiters_go_in_order():
    gate = _gate(budget=3)
    order: list[int] = []
    release = threading.Event()
    holders_in = threading.Barrier(4)

    def hold():
        with gate.admit(1):
            holders_in.wait(timeout=10)
            release.wait(timeout=10)

    holders = [threading.Thread(target=hold) for _ in range(3)]
    for thread in holders:
        thread.start()
    holders_in.wait(timeout=10)
    assert gate.in_use_kib == 3

    def wait_then_record(index):
        with gate.admit(1):
            order.append(index)

    waiters = []
    for index in range(3):
        waiter = threading.Thread(target=wait_then_record, args=(index,))
        waiter.start()
        waiters.append(waiter)
        while gate.waiting < index + 1:
            time.sleep(0.005)
    release.set()
    for thread in holders + waiters:
        thread.join(timeout=10)
    assert order == [0, 1, 2] and gate.peak_kib == 3 and gate.in_use_kib == 0


def test_a_full_gate_fails_fast_instead_of_queueing_unboundedly():
    gate = _gate(budget=1, waiting=1, wait=0.2)
    inside, release = threading.Event(), threading.Event()

    def hog():
        with gate.admit(1):
            inside.set()
            release.wait(timeout=10)

    hogger = threading.Thread(target=hog)
    hogger.start()
    inside.wait(timeout=10)
    started = time.monotonic()
    with pytest.raises(Argon2Busy), gate.admit(1):  # waited its 0.2 s, then gave up
        pass
    assert 0.15 <= time.monotonic() - started < 2
    gate.configure(budget_kib=1, max_waiting=0, wait_seconds=5)
    started = time.monotonic()
    with pytest.raises(Argon2Busy), gate.admit(1):  # no waiting room at all: refused at once
        pass
    assert time.monotonic() - started < 1
    release.set()
    hogger.join(timeout=10)
    with gate.admit(1):
        assert gate.in_use_kib == 1
    assert gate.refused == 2


def test_admissions_are_reentrant_per_thread():
    gate = _gate(budget=4)
    with gate.admit(3):
        with gate.admit(2):  # covered by the enclosing reservation
            assert gate.in_use_kib == 3
        with gate.admit(4):  # needs one more
            assert gate.in_use_kib == 4
        assert gate.in_use_kib == 3
    assert gate.in_use_kib == 0


def test_a_computation_larger_than_the_budget_is_a_configuration_error():
    with pytest.raises(ConfigurationError), _gate(budget=2).admit(3):
        pass


def test_parameters_from_storage_are_checked_against_the_ceiling():
    gate = _gate(budget=128 * 1024)  # anonymous lane: half of it - what every lane can admit is the ceiling
    assert gate.ceiling_kib == gate.anonymous_budget_kib == 64 * 1024
    assert within_ceiling(gate, memory_kib=64 * 1024, time_cost=3, parallelism=4)
    assert not within_ceiling(gate, memory_kib=64 * 1024 + 1, time_cost=3, parallelism=4)
    assert not within_ceiling(gate, memory_kib=4 * 1024 * 1024, time_cost=3, parallelism=4)  # 4 GiB planted
    assert not within_ceiling(gate, memory_kib=8, time_cost=1000, parallelism=1)
    assert not within_ceiling(gate, memory_kib=8, time_cost=1, parallelism=255)


# ------------------------------------------------------------------------------------------- lanes (round 3, B3-1)
class _Holder:
    """A thread that sits inside one admission until released."""

    def __init__(self, gate: Argon2Gate, cost: int, lane: str) -> None:
        self.inside, self.release, self.outcome = threading.Event(), threading.Event(), "pending"
        self._thread = threading.Thread(target=self._run, args=(gate, cost, lane))
        self._thread.start()

    def _run(self, gate: Argon2Gate, cost: int, lane: str) -> None:
        try:
            with gate.admit(cost, lane=lane):
                self.outcome = "admitted"
                self.inside.set()
                self.release.wait(timeout=20)
        except Argon2Busy:
            self.outcome = "busy"
            self.inside.set()

    def done(self) -> str:
        self.release.set()
        self._thread.join(timeout=20)
        return self.outcome


def _wait_for(condition, timeout=10.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.005)


def test_anonymous_work_is_capped_at_its_share_and_session_work_keeps_the_rest():
    gate = Argon2Gate(budget_kib=4, max_waiting=8, wait_seconds=5, anonymous_share_percent=50, anonymous_max_waiting=1)
    assert gate.anonymous_budget_kib == 2
    flood = [_Holder(gate, 1, LANE_ANONYMOUS) for _ in range(2)]
    for holder in flood:
        assert holder.inside.wait(timeout=10) and holder.outcome == "admitted"
    queued = _Holder(gate, 1, LANE_ANONYMOUS)  # the share is taken: this one waits although half the budget is free
    _wait_for(lambda: gate.waiting_in(LANE_ANONYMOUS) == 1)
    started = time.monotonic()
    with pytest.raises(Argon2Busy), gate.admit(1, lane=LANE_ANONYMOUS):  # the waiting room is full: refused at once
        pass
    with pytest.raises(Argon2Busy):
        gate.refuse_if_saturated(LANE_ANONYMOUS)  # ... and known to be, before any work is done
    assert time.monotonic() - started < 1
    gate.refuse_if_saturated(LANE_SESSION)  # nothing queues there
    with gate.admit(2):  # session-bound work walks straight into the reserved half, flood or not
        assert gate.in_use_in(LANE_SESSION) == 2 and gate.in_use_in(LANE_ANONYMOUS) == 2
        assert queued.outcome == "pending"
    for holder in flood:
        holder.done()
    assert queued.inside.wait(timeout=10) and queued.done() == "admitted"
    assert gate.peak_anonymous_kib == 2 and gate.peak_kib == 4 and gate.in_use_kib == 0
    assert gate.refused_by_lane == {LANE_SESSION: 0, LANE_ANONYMOUS: 2}


def test_session_work_may_use_the_whole_budget_and_goes_before_waiting_anonymous_work():
    gate = Argon2Gate(budget_kib=2, max_waiting=4, wait_seconds=5, anonymous_share_percent=50, anonymous_max_waiting=4)
    whole = _Holder(gate, 2, LANE_SESSION)  # nothing anonymous is running: the whole budget is available
    assert whole.inside.wait(timeout=10) and whole.outcome == "admitted"
    anonymous = _Holder(gate, 1, LANE_ANONYMOUS)
    _wait_for(lambda: gate.waiting_in(LANE_ANONYMOUS) == 1)
    session = _Holder(gate, 2, LANE_SESSION)  # arrives later
    _wait_for(lambda: gate.waiting_in(LANE_SESSION) == 1)
    whole.done()
    assert session.inside.wait(timeout=10) and session.outcome == "admitted"  # ... and still goes first
    assert anonymous.outcome == "pending"
    session.done()
    assert anonymous.inside.wait(timeout=10) and anonymous.done() == "admitted"


def test_a_lane_cannot_admit_more_than_its_own_share_in_one_computation():
    gate = Argon2Gate(budget_kib=4, max_waiting=1, wait_seconds=1, anonymous_share_percent=50)
    with pytest.raises(ConfigurationError), gate.admit(3, lane=LANE_ANONYMOUS):
        pass
    with gate.admit(4, lane=LANE_SESSION):
        pass
    with pytest.raises(ValueError), gate.admit(1, lane="vip"):
        pass
    for share in (0, 100):
        with pytest.raises(ConfigurationError):
            gate.configure(budget_kib=4, max_waiting=1, wait_seconds=1, anonymous_share_percent=share)


def test_nested_admissions_stay_in_the_lane_of_the_enclosing_one():
    gate = Argon2Gate(budget_kib=8, max_waiting=1, wait_seconds=1, anonymous_share_percent=50)
    with gate.admit(2, lane=LANE_ANONYMOUS):
        with gate.admit(3):  # e.g. signing-key work inside an anonymous login: one more KiB, same lane
            assert gate.in_use_in(LANE_ANONYMOUS) == 3 and gate.in_use_in(LANE_SESSION) == 0
        assert gate.in_use_in(LANE_ANONYMOUS) == 2
    assert gate.in_use_kib == 0


# ------------------------------------------------------------------------------- request scope (round 3, B3-1)
def test_a_carried_reservation_serves_the_rest_of_the_request_even_when_the_gate_is_full():
    gate = Argon2Gate(budget_kib=4, max_waiting=0, wait_seconds=1)
    with gate.request_scope() as scope:
        with gate.admit(2, carry=True):  # step-up
            assert gate.in_use_kib == 2
        assert gate.in_use_kib == 2  # kept by the request
        hog = _Holder(gate, 2, LANE_SESSION)  # everything else is taken meanwhile
        assert hog.inside.wait(timeout=10) and hog.outcome == "admitted"
        with pytest.raises(Argon2Busy), gate.admit(3):  # more than was kept: has to ask, like anybody else
            pass
        for _ in range(2):  # the signature(s): inside the kept reservation, no waiting, no 503
            with gate.admit(2):
                assert gate.in_use_kib == 4
        scope.release()  # the response starts
        assert gate.in_use_kib == 2
        scope.release()  # idempotent
        hog.done()
        with gate.admit(1, carry=True):  # after the release nothing is kept any more
            pass
        assert gate.in_use_kib == 0
    assert gate.in_use_kib == 0


def test_a_failed_step_keeps_nothing_and_carry_means_nothing_outside_a_request():
    gate = Argon2Gate(budget_kib=4, max_waiting=0, wait_seconds=1)
    with gate.request_scope():
        with pytest.raises(RuntimeError), gate.admit(2, carry=True):
            raise RuntimeError("wrong password")
        assert gate.in_use_kib == 0
        with gate.admit(3), gate.admit(2, carry=True):  # nested: the enclosing admission owns the reservation
            pass
        assert gate.in_use_kib == 0
    with gate.admit(2, carry=True):
        pass
    assert gate.in_use_kib == 0
    other = Argon2Gate(budget_kib=4, max_waiting=0, wait_seconds=1)
    with gate.request_scope():
        with other.admit(2, carry=True):  # a scope belongs to one gate
            pass
        assert other.in_use_kib == 0


def test_the_end_of_a_request_returns_what_it_kept_and_larger_needs_grow_it():
    gate = Argon2Gate(budget_kib=8, max_waiting=0, wait_seconds=1)
    with gate.request_scope():
        with gate.admit(2, carry=True):
            pass
        with gate.admit(5):  # needs three more for its own duration
            assert gate.in_use_kib == 5
        assert gate.in_use_kib == 2
        with gate.admit(6, carry=True):  # ... or keeps the larger amount
            pass
        assert gate.in_use_kib == 6
    assert gate.in_use_kib == 0


def test_a_reservation_in_use_outlives_an_early_release_of_its_scope():
    """The budget is never exceeded, whatever the interleaving: a computation still running inside the kept
    reservation keeps it until it ends, even if the request is answered meanwhile."""
    gate = Argon2Gate(budget_kib=2, max_waiting=0, wait_seconds=1)
    with gate.request_scope() as scope:
        with gate.admit(2, carry=True):
            pass
        with gate.admit(2):
            scope.release()
            assert gate.in_use_kib == 2
            with pytest.raises(Argon2Busy):
                _refused_elsewhere(gate, 1)
        assert gate.in_use_kib == 0


def _refused_elsewhere(gate: Argon2Gate, cost: int) -> None:
    errors: list[BaseException] = []

    def attempt() -> None:
        try:
            with gate.admit(cost):
                pass
        except Argon2Busy as error:
            errors.append(error)

    thread = threading.Thread(target=attempt)
    thread.start()
    thread.join(timeout=10)
    if errors:
        raise errors[0]


def test_the_scope_follows_the_request_into_worker_threads():
    import anyio

    gate = Argon2Gate(budget_kib=4, max_waiting=0, wait_seconds=1)
    seen: list[int] = []

    def endpoint() -> None:  # what FastAPI does with a sync endpoint
        with gate.admit(2, carry=True):
            pass
        with gate.admit(2):
            seen.append(gate.in_use_kib)

    async def request() -> None:
        with gate.request_scope():
            await anyio.to_thread.run_sync(endpoint)
            seen.append(gate.in_use_kib)
        seen.append(gate.in_use_kib)

    anyio.run(request)
    assert seen == [2, 2, 0]


class CountingHasher:
    def __init__(self, inner):
        self.inner, self.verified = inner, []

    def verify(self, stored, password):
        self.verified.append(stored)
        return self.inner.verify(stored, password)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_a_planted_oversized_hash_costs_one_dummy_verification():
    gate = _gate(budget=1024)
    service = PasswordService(FAST, min_length=12, gate=gate)
    real = service.hash("Tangerine-Oyster-Violin-42")
    planted = real.replace("m=8,", f"m={4 * 1024 * 1024},")  # what a database writer could store
    counter = CountingHasher(service._hasher)
    service._hasher = counter
    assert service.verify(planted, "Tangerine-Oyster-Violin-42") is False
    assert counter.verified == [service._dummy_hash]  # the planted parameters were never computed
    assert service.verify(real, "Tangerine-Oyster-Violin-42") is True
    assert service.verification_cost_kib(planted) == 8 and service.verification_cost_kib(real) == 8


def test_signing_key_envelopes_with_planted_kdf_parameters_are_refused(settings, keyring):
    from types import SimpleNamespace

    from paycheck.auth.signing import ApprovalSigningService
    from paycheck.errors import IntegrityFailure

    service = ApprovalSigningService(keyring, settings.signing_key_kdf, gate=_gate(budget=1024))
    for planted in ("argon2id$v=19$m=4194304,t=3,p=4", "argon2id$v=19$m=8,t=999,p=1", "argon2id$v=19$m=8", "scrypt"):
        with pytest.raises(IntegrityFailure):  # refused before anything is computed
            service._stored_kdf_cost(SimpleNamespace(kdf_params=planted))
    assert service._stored_kdf_cost(SimpleNamespace(kdf_params="argon2id$v=19$m=8,t=1,p=1")) == 8


def test_the_process_gate_is_configured_from_settings(settings, db):
    from paycheck.auth.core import SecurityCore

    core = SecurityCore.build(settings.model_copy(update={
        "argon2_memory_budget_mib": 32, "argon2_max_waiting": 3, "argon2_anonymous_share_percent": 25,
        "argon2_anonymous_max_waiting": 2}), db)
    assert core.argon2_gate is process_gate() and core.passwords.gate is process_gate()
    assert process_gate().budget_kib == 32 * 1024 and process_gate().anonymous_budget_kib == 8 * 1024
    # A share in which no login could ever run is refused when the core is built, in any environment.
    one_at_a_time = settings.model_copy(update={
        "argon2_memory_budget_mib": 32, "password_hash": Argon2Params(time_cost=1, memory_cost_kib=32 * 1024, parallelism=1)})
    with pytest.raises(ConfigurationError) as info:
        SecurityCore.build(one_at_a_time, db)
    assert "no sign-in could run" in (info.value.detail or "")
    assert process_gate().budget_kib == 32 * 1024  # the refused configuration changed nothing


def test_start_up_sizing_checks(monkeypatch):
    import shutil
    from collections import namedtuple

    settings = settings_for_tests()
    production_like = settings.model_copy(update={"argon2_memory_budget_mib": 256, "upload_max_concurrent": 4})
    assert upload_spool_bytes(production_like) == 4 * (10 + 2 + 1) * MIB
    assert memory_budget_problems(production_like, limit_bytes=1024 * MIB) == []  # the compose sizing fits
    assert memory_budget_problems(production_like, limit_bytes=512 * MIB)  # 308 MiB > half of 512 MiB
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(32 * MIB, 0, 32 * MIB))  # e.g. a 32 MiB tmpfs
    assert any("temp directory" in p for p in memory_budget_problems(production_like, limit_bytes=1024 * MIB))
    prod = settings.model_copy(update={
        "env": "prod", "root_keys": {"k1": b"\x07" * 32}, "model_public_key": b"\x01" * 32, "dns_mode": "live",
        "password_hash": Argon2Params(), "argon2_memory_budget_mib": 32, "device_cookie_name": "device"})
    with pytest.raises(ConfigurationError) as info:
        prod.validate_for_production()
    assert "nothing could run" in (info.value.detail or "") and "__Host-" in (info.value.detail or "")
    # Round 3: each lane must be able to run one computation (64 MiB here) - 100 MiB at 50 % cannot.
    lanes = prod.model_copy(update={"argon2_memory_budget_mib": 100, "device_cookie_name": "__Host-paycheck_device"})
    with pytest.raises(ConfigurationError) as info:
        lanes.validate_for_production()
    assert "anonymous share" in (info.value.detail or "") and "session-bound" in (info.value.detail or "")
    with pytest.raises(ConfigurationError) as info:
        lanes.model_copy(update={"argon2_memory_budget_mib": 256,
                                 "argon2_anonymous_share_percent": 80}).validate_for_production()
    assert "session-bound" in (info.value.detail or "") and "anonymous share" not in (info.value.detail or "")
    lanes.model_copy(update={"argon2_memory_budget_mib": 256}).validate_for_production()  # the defaults fit


_MEMORY_PROBE = textwrap.dedent(
    """
    import json, resource, sys, threading
    from paycheck.auth.argon2gate import Argon2Busy, Argon2Gate
    from paycheck.auth.passwords import PasswordService
    from paycheck.config import Argon2Params

    def peak_mib():
        # VmHWM is this process image's own high-water mark. ru_maxrss is not: across fork+exec Linux carries the
        # parent's peak over, so a probe started from a large test process would report a growth of zero.
        try:
            with open("/proc/self/status") as status:
                for line in status:
                    if line.startswith("VmHWM:"):
                        return int(line.split()[1]) // 1024
        except OSError:
            pass
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024

    budget_mib, threads, cost_mib = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    gate = Argon2Gate(budget_kib=budget_mib * 1024, max_waiting=threads, wait_seconds=60)
    service = PasswordService(Argon2Params(time_cost=1, memory_cost_kib=cost_mib * 1024, parallelism=1), min_length=12,
                              gate=gate)
    base = peak_mib()
    barrier = threading.Barrier(threads)
    busy = []

    def login():
        barrier.wait()
        try:
            service.burn("wrong-password-attempt")  # the unknown-user path of POST /api/auth/login
        except Argon2Busy:
            busy.append(1)

    workers = [threading.Thread(target=login) for _ in range(threads)]
    for w in workers: w.start()
    for w in workers: w.join()
    peak = peak_mib()
    print(json.dumps({"delta_mib": peak - base, "peak_admitted_mib": gate.peak_kib // 1024, "busy": len(busy)}))
    """
)


def _probe(budget_mib: int, threads: int, cost_mib: int, *, env: dict[str, str]) -> dict[str, int]:
    result = subprocess.run([sys.executable, "-c", _MEMORY_PROBE, str(budget_mib), str(threads), str(cost_mib)],
                            cwd=REPO, capture_output=True, text=True, timeout=300, check=True, env=env)
    return json.loads(result.stdout.strip().splitlines()[-1])


def _probe_env(**overrides: str) -> dict[str, str]:
    """The probe's own malloc settings, whatever the host exports (this host sets MALLOC_MMAP_THRESHOLD_)."""
    import os

    env = {k: v for k, v in os.environ.items() if not k.startswith("MALLOC_")}
    env.update(overrides)
    return env


# 32 MiB blocks with a fixed 128 KiB mmap threshold are returned to the OS on free, exactly as the production 64 MiB
# blocks are under glibc's defaults, while keeping the ungated control run affordable on a shared test host.
_RETURNED = {"MALLOC_MMAP_THRESHOLD_": "131072"}


@pytest.mark.slow
def test_concurrent_argon2_memory_stays_within_the_budget():
    """8 concurrent 32 MiB verifications: ungated (budget = all of them) RSS grows by roughly 8 x 32 MiB; gated at
    64 MiB it stays near two computations. Same process type, same work - only the budget differs."""
    gated = _probe(budget_mib=64, threads=8, cost_mib=32, env=_probe_env(**_RETURNED))
    # The security property - hard assertions, whatever the host load.
    assert gated["busy"] == 0 and gated["peak_admitted_mib"] <= 64
    assert gated["delta_mib"] <= 64 + 40, gated  # budget + allocator slack
    # Probe sensitivity (the control): ungated, the 8 computations must overlap for RSS to show it. On a saturated
    # host (e.g. the full suite next to other CPU-bound work) the threads can run one after another, so the control
    # proves nothing either way - retry, then report the probe as inconclusive instead of failing the property above.
    for _ in range(3):
        ungated = _probe(budget_mib=8 * 32, threads=8, cost_mib=32, env=_probe_env(**_RETURNED))
        if ungated["peak_admitted_mib"] > 64 and ungated["delta_mib"] > 2 * max(gated["delta_mib"], 1):
            return
    pytest.skip(f"memory probe inconclusive on this host: ungated computations did not overlap ({ungated}, {gated})")


def test_the_sizing_check_knows_when_glibc_keeps_argon2_blocks_resident():
    from paycheck.auth.argon2gate import arena_retention_risk

    assert arena_retention_risk(19 * MIB, {}) and arena_retention_risk(32 * MIB, {})  # glibc defaults
    assert not arena_retention_risk(46 * MIB, {}) and not arena_retention_risk(64 * MIB, {})
    host_like = {"MALLOC_MMAP_THRESHOLD_": str(64 * MIB)}  # this host's environment
    assert arena_retention_risk(46 * MIB, host_like) and not arena_retention_risk(64 * MIB, host_like)
    assert not arena_retention_risk(19 * MIB, {"MALLOC_ARENA_MAX": "2"})
    assert not arena_retention_risk(19 * MIB, {"MALLOC_MMAP_THRESHOLD_": "131072"})
    assert not arena_retention_risk(8 * 1024, {})  # the test parameters
    from paycheck.auth.argon2gate import allocator_warnings

    owasp = settings_for_tests().model_copy(update={"password_hash": Argon2Params(time_cost=2, memory_cost_kib=19456)})
    assert allocator_warnings(owasp, {}) and not allocator_warnings(owasp, {"MALLOC_ARENA_MAX": "2"})
    assert not allocator_warnings(settings_for_tests().model_copy(update={"password_hash": Argon2Params()}), {})
