"""Worker guards and the process entry point, without rendering a document."""

from __future__ import annotations

import logging
import os
import resource
import sys
import warnings
from dataclasses import replace

import pytest

from paycheck.document.protocol import WorkerExit, WorkerRequest
from paycheck.document.worker import (
    WorkerError,
    _bounded,
    _scale_for_ocr,
    _write_all,
    analyse_bytes,
    flatten,
    main,
    network_isolated,
    quiet_libraries,
    self_check,
)

REQUEST = WorkerRequest(max_bytes=1024, max_pages=2, ocr_dpi=72, budget_s=5)


def test_self_check_refuses_each_missing_sandbox_promise(monkeypatch) -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, hard))
    try:
        assert self_check(REQUEST) is None
        monkeypatch.setattr(os, "getuid", lambda: 0)
        assert self_check(replace(REQUEST, expect_unprivileged=True)) == "privileged"
        monkeypatch.undo()
        assert self_check(replace(REQUEST, expect_no_new_privs=True)) == "no_new_privs"
        assert self_check(replace(REQUEST, expect_rlimit_as=1)) == "rlimit_as"
        if hard not in (0, resource.RLIM_INFINITY) or hard == resource.RLIM_INFINITY:
            ceiling = hard if hard not in (0, resource.RLIM_INFINITY) else resource.RLIM_INFINITY
            resource.setrlimit(resource.RLIMIT_CORE, (1, ceiling))
            assert self_check(REQUEST) == "rlimit_core"
    finally:
        resource.setrlimit(resource.RLIMIT_CORE, (soft, hard))


def test_network_isolation_is_unknown_when_the_parent_did_not_say(monkeypatch) -> None:
    assert network_isolated(REQUEST) is None
    monkeypatch.setattr(os, "stat", lambda _path: type("Stat", (), {"st_ino": 9})())
    assert network_isolated(replace(REQUEST, parent_netns=9)) is False
    assert network_isolated(replace(REQUEST, parent_netns=4)) is True

    def broken(_path: str) -> None:
        raise OSError("ns")

    monkeypatch.setattr(os, "stat", broken)
    assert network_isolated(replace(REQUEST, parent_netns=4)) is None


def test_bounded_dedupes_and_stops_at_the_limit() -> None:
    assert _bounded(["a", "b", "a", "c"], 2) == ("a", "b")


def test_flatten_and_scale_cover_the_image_modes() -> None:
    from PIL import Image

    grey = Image.new("L", (4, 4), 10)
    assert flatten(grey).mode == "RGB"
    wide = flatten(Image.new("I;16", (2, 2), 256))
    assert wide.mode == "RGB" and wide.getpixel((0, 0)) != (255, 255, 255)
    assert flatten(Image.new("F", (2, 2), 0.5)).mode == "RGB"
    assert flatten(Image.new("RGBA", (2, 2), (0, 0, 0, 0))).getpixel((0, 0)) == (255, 255, 255)
    palette = Image.new("P", (2, 2))
    palette.info["transparency"] = 0
    assert flatten(palette).mode == "RGB"
    same = _scale_for_ocr(Image.new("RGB", (600, 800)), 72)
    assert same.size == (600, 800)
    scaled = _scale_for_ocr(Image.new("RGB", (100, 100)), 300)
    assert scaled.size != (100, 100)


def test_analyse_bytes_rejects_an_unknown_media_type() -> None:
    with pytest.raises(WorkerError) as info:
        analyse_bytes(b"this is not a document", REQUEST)
    assert info.value.code is WorkerExit.UNSUPPORTED_MEDIA


def test_write_all_loops_until_the_buffer_is_drained(monkeypatch) -> None:
    written: list[bytes] = []

    def short(_fd: int, view: memoryview) -> int:
        chunk = bytes(view[:1])
        written.append(chunk)
        return 1

    monkeypatch.setattr(os, "write", short)
    _write_all(1, b"ab")
    assert b"".join(written) == b"ab"


def test_quiet_libraries_blocks_pandas_and_numpy_and_is_restored() -> None:
    import pypdf

    saved = {name: sys.modules.get(name) for name in ("pandas", "numpy")}
    previous = pypdf.get_configuration()
    sys.modules.pop("pandas", None)
    sys.modules.pop("numpy", None)
    try:
        quiet_libraries()
        assert sys.modules["pandas"] is None
        assert sys.modules["numpy"] is None
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        pypdf.overwrite_configuration(**previous.__dict__)
        logging.disable(logging.NOTSET)
        warnings.simplefilter("default")


def test_main_returns_the_worker_exit_for_each_failure(monkeypatch) -> None:
    monkeypatch.setattr("paycheck.document.worker.quiet_libraries", lambda: None)
    monkeypatch.setattr("paycheck.document.worker.isolate_stdout", lambda: os.dup(1))

    def reader(_size: int) -> bytes:
        return b"xxxx"

    def raise_error(error: BaseException):
        def fail(*_args: object, **_kwargs: object) -> dict[str, object]:
            raise error
        return fail

    monkeypatch.setattr("paycheck.document.worker._read_stdin", reader)
    assert main() == WorkerExit.BAD_REQUEST

    request = replace(REQUEST, expect_no_new_privs=True)

    def good_decode(_read: object) -> tuple[WorkerRequest, bytes]:
        return request, b"%PDF"

    monkeypatch.setattr("paycheck.document.worker.decode_worker_request", good_decode)
    assert main() == WorkerExit.SELF_CHECK_FAILED

    monkeypatch.setattr("paycheck.document.worker.self_check", lambda _request: None)
    monkeypatch.setattr("paycheck.document.worker.network_isolated", lambda _request: False)

    def refuse(_data: bytes, _request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, object]:
        assert warnings_in == ["network-isolation-unavailable"]
        raise WorkerError(WorkerExit.OCR_FAILED)

    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", refuse)
    assert main() == WorkerExit.OCR_FAILED
    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", raise_error(MemoryError()))
    assert main() == WorkerExit.RESOURCE_LIMIT
    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", raise_error(RecursionError()))
    assert main() == WorkerExit.MALFORMED
    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", raise_error(RuntimeError("x")))
    assert main() == WorkerExit.INTERNAL

    written: list[bytes] = []
    monkeypatch.setattr("paycheck.document.worker._write_all", lambda _fd, payload: written.append(payload))
    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", lambda *_a, **_k: {"protocol": 1})
    assert main() == WorkerExit.OK
    assert written and written[0].startswith(b"{")

    monkeypatch.setattr("paycheck.document.worker.MAX_WORKER_OUTPUT_BYTES", 4)
    monkeypatch.setattr("paycheck.document.worker.analyse_bytes", lambda *_a, **_k: {"protocol": "too-big"})
    assert main() == WorkerExit.RESOURCE_LIMIT
