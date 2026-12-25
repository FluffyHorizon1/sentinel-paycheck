"""The sandboxed worker itself: self-attestation, stdout hygiene, the request frame and exit statuses.

The parent sandbox is covered in ``test_document_sandbox.py``. These tests drive
:mod:`paycheck.document.worker` in-process (the production entry point is ``python -I``, which coverage does
not follow) and, where the property is the process boundary, in a short subprocess. Documents come from the
synthetic factory. Nothing here relaxes a limit or a fail-closed check.
"""

from __future__ import annotations

import contextlib
import ctypes
import importlib.util
import io
import json
import logging
import os
import resource
import struct
import subprocess
import sys
import time
import warnings
from collections.abc import Callable, Iterator
from dataclasses import replace
from typing import Any

import pypdfium2 as pdfium
import pypdfium2.raw as pdfium_c
import pytest
from PIL import Image
from pypdf import PdfReader, PdfWriter, get_configuration, overwrite_configuration

import paycheck.document.regions as regions
from paycheck.document import glyphs, ocr, textlayer, unaccounted, worker
from paycheck.document.extract import find_candidates
from paycheck.document.glyphs import GlyphCheck
from paycheck.document.layout import PageText
from paycheck.document.limits import MAX_REQUEST_HEADER_BYTES, TRIAGE_MAX_STREAM_DECOMPRESSED
from paycheck.document.pillow_limits import restore_pillow_limits
from paycheck.document.protocol import WORKER_REQUEST_MAGIC, WorkerExit, WorkerRequest, encode_worker_request
from paycheck.document.render import RenderError
from paycheck.document.sandbox import worker_command
from paycheck.document.textlayer import BudgetExceeded, TextLayerError
from paycheck.document.triage import DecompressionBomb

from .factory import image_bytes, make_spec, png_header_only, raw_pdf, render_invoice, text_page_objects

LINES = ("Invoice No: HOS-1001", "Sort Code: 60-16-13", "Account No: 31926819", "Total Due: 100.00")
_MISSING = object()
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")


def one_page(lines: tuple[str, ...] | list[str] | None = None) -> bytes:
    return raw_pdf(text_page_objects(list(lines or LINES)))


def _request(**overrides: Any) -> WorkerRequest:
    fields: dict[str, Any] = {"max_bytes": 1 << 20, "max_pages": 4, "ocr_dpi": 72, "budget_s": 30.0}
    fields.update(overrides)
    return WorkerRequest(**fields)


def _frame(
    header: bytes,
    data: bytes = b"",
    *,
    magic: bytes = WORKER_REQUEST_MAGIC,
    header_len: int | None = None,
    data_len: int | None = None,
) -> bytes:
    return b"".join((
        magic,
        _U32.pack(len(header) if header_len is None else header_len),
        header,
        _U64.pack(len(data) if data_len is None else data_len),
        data,
    ))


def _header(**overrides: Any) -> bytes:
    payload = json.loads(_request().to_json())
    payload.update(overrides)
    return json.dumps(payload).encode("ascii")


class _Clock:
    """Monotonic clock the budget tests can jump forward without sleeping."""

    def __init__(self) -> None:
        self._real = time.monotonic
        self.extra = 0.0

    def __call__(self) -> float:
        return self._real() + self.extra


@contextlib.contextmanager
def _preserved_worker_runtime() -> Iterator[None]:
    """Undo :func:`worker.quiet_libraries` so a test cannot brick later imports or parser limits."""
    saved_filters = warnings.filters[:]
    saved_disable = logging.root.manager.disable
    saved_modules = {name: sys.modules.get(name, _MISSING) for name in ("pandas", "numpy")}
    saved_config = get_configuration()
    try:
        yield
    finally:
        warnings.filters[:] = saved_filters
        logging.disable(saved_disable)
        for name, module in saved_modules.items():
            if module is _MISSING:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        overwrite_configuration(saved_config)
        restore_pillow_limits()


@contextlib.contextmanager
def _core_dumps_disabled() -> Iterator[None]:
    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_CORE, (soft, hard))


def _read_pipe(fd: int) -> bytes:
    os.set_blocking(fd, False)
    chunks: list[bytes] = []
    while True:
        try:
            block = os.read(fd, 1 << 20)
        except BlockingIOError:
            break
        if not block:
            break
        chunks.append(block)
    return b"".join(chunks)


def _close_result_channel(read_out: int) -> None:
    """Close the private result fd ``isolate_stdout`` dup'd from fd 1. Error paths leave it open."""
    try:
        target = os.readlink(f"/proc/self/fd/{read_out}")
    except OSError:
        return
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd <= 2 or fd == read_out:
            continue
        try:
            same = os.readlink(f"/proc/self/fd/{fd}") == target
        except OSError:
            continue
        if same:
            os.close(fd)


def run_main(
    payload: bytes,
    *,
    invoke: Callable[[], int] | None = None,
    disarm_core: bool = True,
) -> tuple[int, bytes, bytes]:
    """Run :func:`worker.main` with stdin/stdout/stderr on pipes, then restore this process."""
    saved_fds = [os.dup(fd) for fd in (0, 1, 2)]
    saved_stdout, saved_stderr = sys.stdout, sys.stderr
    read_out = read_err = -1
    try:
        read_in, write_in = os.pipe()
        os.write(write_in, payload)
        os.close(write_in)
        read_out, write_out = os.pipe()
        read_err, write_err = os.pipe()
        os.dup2(read_in, 0)
        os.close(read_in)
        os.dup2(write_out, 1)
        os.close(write_out)
        os.dup2(write_err, 2)
        os.close(write_err)
        sys.stdout = open(1, "w", closefd=False, buffering=1)  # noqa: SIM115 - fd 1, restored below
        sys.stderr = open(2, "w", closefd=False, buffering=1)  # noqa: SIM115
        core = _core_dumps_disabled() if disarm_core else contextlib.nullcontext()
        with _preserved_worker_runtime(), core:
            code = int((invoke or worker.main)())
        sys.stdout.flush()
        sys.stderr.flush()
        _close_result_channel(read_out)
        return code, _read_pipe(read_out), _read_pipe(read_err)
    finally:
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
        for fd, backup in zip((0, 1, 2), saved_fds, strict=True):
            os.dup2(backup, fd)
            os.close(backup)
        for fd in (read_out, read_err):
            if fd >= 0:
                os.close(fd)


def _spawn(payload: bytes, *, preexec: Callable[[], None] | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        list(worker_command()),
        input=payload,
        capture_output=True,
        timeout=60,
        check=False,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        cwd="/",
        preexec_fn=preexec,
    )


def _ids(monkeypatch: pytest.MonkeyPatch, **values: int) -> None:
    for name in ("getuid", "geteuid", "getgid", "getegid"):
        bound = values.get(name, 1000)

        def current(bound: int = bound) -> int:
            return bound

        monkeypatch.setattr(os, name, current)


def _limits(monkeypatch: pytest.MonkeyPatch, *, address: int = 1 << 20, core: int = 0) -> None:
    def fake(res: int) -> tuple[int, int]:
        if res == resource.RLIMIT_AS:
            return (address, address)
        if res == resource.RLIMIT_CORE:
            return (core, core)
        raise AssertionError(res)

    monkeypatch.setattr(resource, "getrlimit", fake)


def _ocr_stub(monkeypatch: pytest.MonkeyPatch, *, angle: float = 0.0, error: BaseException | None = None) -> None:
    def fake(image: Image.Image, *, index: int, deadline: float) -> tuple[PageText, float]:
        if error is not None:
            raise error
        page = PageText(index=index, width=float(image.width), height=float(image.height), words=(), source="ocr",
                         ocr_confidence=0.5)
        return page, angle

    monkeypatch.setattr(ocr, "ocr_page", fake)


def _analyse(data: bytes, **overrides: Any) -> dict[str, Any]:
    return worker.analyse_bytes(data, _request(**overrides))


def _failure(data: bytes, **overrides: Any) -> WorkerExit:
    with pytest.raises(worker.WorkerError) as info:
        _analyse(data, **overrides)
    return info.value.code


# ---------------------------------------------------------------------------------------------------------------
# Self-attestation. A promised sandbox that is not actually there refuses the document.
# ---------------------------------------------------------------------------------------------------------------


def test_no_new_privs_reads_the_current_flag() -> None:
    assert worker._no_new_privs() in (0, 1)


@pytest.mark.parametrize("error", [OSError, AttributeError])
def test_no_new_privs_is_unknown_when_prctl_cannot_be_loaded(monkeypatch: pytest.MonkeyPatch, error: type[Exception]) -> None:
    def boom(*args: object, **kwargs: object) -> object:
        raise error("prctl unavailable")

    monkeypatch.setattr(ctypes, "CDLL", boom)
    assert worker._no_new_privs() is None


@pytest.mark.security
@pytest.mark.parametrize("which", ["getuid", "geteuid", "getgid", "getegid"])
def test_self_check_refuses_any_privileged_id(monkeypatch: pytest.MonkeyPatch, which: str) -> None:
    _ids(monkeypatch, **{which: 0})
    _limits(monkeypatch)
    assert worker.self_check(_request(expect_unprivileged=True)) == "privileged"
    assert worker.self_check(_request(expect_unprivileged=False)) is None  # the parent did not promise a drop


@pytest.mark.security
@pytest.mark.parametrize("flag", [0, None])
def test_self_check_refuses_when_no_new_privs_is_missing(monkeypatch: pytest.MonkeyPatch, flag: int | None) -> None:
    _ids(monkeypatch)
    _limits(monkeypatch)
    monkeypatch.setattr(worker, "_no_new_privs", lambda: flag)
    assert worker.self_check(_request(expect_no_new_privs=True)) == "no_new_privs"
    monkeypatch.setattr(worker, "_no_new_privs", lambda: 1)
    assert worker.self_check(_request(expect_no_new_privs=True)) is None


@pytest.mark.security
@pytest.mark.parametrize(
    ("soft", "expected", "reason"),
    [
        (resource.RLIM_INFINITY, 1 << 20, "rlimit_as"),
        (1 << 30, 1 << 20, "rlimit_as"),
        (1 << 20, 1 << 20, None),
        (1 << 16, 1 << 20, None),  # a tighter limit than promised still confines the worker
    ],
)
def test_self_check_compares_the_address_space_limit(
    monkeypatch: pytest.MonkeyPatch, soft: int, expected: int, reason: str | None
) -> None:
    _ids(monkeypatch)
    _limits(monkeypatch, address=soft)
    assert worker.self_check(_request(expect_rlimit_as=expected)) == reason
    _limits(monkeypatch, address=resource.RLIM_INFINITY)
    assert worker.self_check(_request(expect_rlimit_as=None)) is None


@pytest.mark.security
def test_self_check_refuses_core_dumps(monkeypatch: pytest.MonkeyPatch) -> None:
    _ids(monkeypatch)
    _limits(monkeypatch, core=1)
    assert worker.self_check(_request()) == "rlimit_core"
    _limits(monkeypatch, core=0)
    assert worker.self_check(_request()) is None


def test_network_isolation_compares_namespace_inodes(monkeypatch: pytest.MonkeyPatch) -> None:
    inode = os.stat("/proc/self/ns/net").st_ino
    assert worker.network_isolated(_request()) is None
    assert worker.network_isolated(_request(parent_netns=inode)) is False
    assert worker.network_isolated(_request(parent_netns=inode + 1)) is True

    def missing(path: str) -> os.stat_result:
        raise OSError(path)

    monkeypatch.setattr(os, "stat", missing)
    assert worker.network_isolated(_request(parent_netns=inode)) is None


@pytest.mark.security
def test_main_does_not_parse_when_self_check_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytes] = []

    def analyse(data: bytes, request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, Any]:
        seen.append(data)
        return {"protocol": 1}

    monkeypatch.setattr(worker, "analyse_bytes", analyse)
    token = b"DO-NOT-PARSE-9912"
    code, out, err = run_main(encode_worker_request(_request(expect_no_new_privs=True), b"%PDF-1.7\n" + token))
    assert code == WorkerExit.SELF_CHECK_FAILED and out == b"" and seen == []
    assert token not in err


# ---------------------------------------------------------------------------------------------------------------
# Stdout hygiene. fd 1 is the protocol channel; library writes must not land on it.
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.security
def test_isolate_stdout_sends_library_writes_to_stderr() -> None:
    saved = [os.dup(fd) for fd in (1, 2)]
    saved_stdout, saved_stderr = sys.stdout, sys.stderr
    read_out, write_out = os.pipe()
    read_err, write_err = os.pipe()
    try:
        os.dup2(write_out, 1)
        os.close(write_out)
        os.dup2(write_err, 2)
        os.close(write_err)
        sys.stdout = open(1, "w", closefd=False, buffering=1)  # noqa: SIM115
        sys.stderr = open(2, "w", closefd=False, buffering=1)  # noqa: SIM115
        result_fd = worker.isolate_stdout()
        sys.stdout.write("FROM-PRINT\n")
        sys.stdout.flush()
        os.write(1, b"FROM-PRINTF\n")
        os.write(result_fd, b'{"protocol":1}')
        os.close(result_fd)
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
        for fd, backup in zip((1, 2), saved, strict=True):
            os.dup2(backup, fd)
        assert _read_pipe(read_out) == b'{"protocol":1}'
        assert _read_pipe(read_err) == b"FROM-PRINT\nFROM-PRINTF\n"
    finally:
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
        for fd, backup in zip((1, 2), saved, strict=True):
            os.dup2(backup, fd)
            os.close(backup)
        os.close(read_out)
        os.close(read_err)


@pytest.mark.security
def test_main_keeps_library_noise_off_the_result(monkeypatch: pytest.MonkeyPatch) -> None:
    def analyse(data: bytes, request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, Any]:
        sys.stdout.write("PRINT-NOISE\n")
        sys.stdout.flush()
        os.write(1, b"WRITE-NOISE\n")
        return {"protocol": 1, "warnings": list(warnings_in or [])}

    monkeypatch.setattr(worker, "analyse_bytes", analyse)
    inode = os.stat("/proc/self/ns/net").st_ino
    same, out_same, err_same = run_main(encode_worker_request(_request(parent_netns=inode), one_page()))
    other, out_other, _err_other = run_main(encode_worker_request(_request(parent_netns=inode + 1), one_page()))
    unknown, out_unknown, _err_unknown = run_main(encode_worker_request(_request(), one_page()))
    assert same == WorkerExit.OK
    body = json.loads(out_same)
    assert out_same == json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    assert body["warnings"] == ["network-isolation-unavailable"]
    assert b"PRINT-NOISE" not in out_same and b"WRITE-NOISE" not in out_same
    assert b"PRINT-NOISE" in err_same and b"WRITE-NOISE" in err_same
    assert other == unknown == WorkerExit.OK
    assert json.loads(out_other)["warnings"] == [] and json.loads(out_unknown)["warnings"] == []


def test_quiet_libraries_blocks_unused_imports_and_silences_diagnostics() -> None:
    with _preserved_worker_runtime():
        for name in ("pandas", "numpy"):
            sys.modules.pop(name, None)
        worker.quiet_libraries()
        for name in ("pandas", "numpy"):
            with pytest.raises(ModuleNotFoundError):
                importlib.import_module(name)
        with warnings.catch_warnings(record=True) as caught:
            warnings.warn("account 31926819", UserWarning, stacklevel=1)
        assert caught == []
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("paycheck.document.worker.test")
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            logger.error("account 31926819")
        finally:
            logger.removeHandler(handler)
        assert stream.getvalue() == ""
        config = get_configuration()
        assert config.jbig2dec_binary is None
        assert config.zlib_maximum_output_length == TRIAGE_MAX_STREAM_DECOMPRESSED


def test_result_writes_resume_after_a_short_write(monkeypatch: pytest.MonkeyPatch) -> None:
    chunks: list[bytes] = []

    def short(_fd: int, data: bytes | memoryview) -> int:
        piece = bytes(data[:1])
        chunks.append(piece)
        return len(piece)

    monkeypatch.setattr(os, "write", short)
    worker._write_all(7, b"abcd")
    assert b"".join(chunks) == b"abcd"


# ---------------------------------------------------------------------------------------------------------------
# Request frames. Malformed, oversized and unknown headers fail closed before any parse.
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"PC",
        b"NOPE",
        _frame(b"", header_len=MAX_REQUEST_HEADER_BYTES + 1),
        _frame(b"{}", header_len=80),
        _frame(b"{not-json"),
        _frame(b"\xff\xfe\x00not-ascii"),
        _frame(_header(unexpected=True)),
        _frame(json.dumps({key: value for key, value in json.loads(_request().to_json()).items() if key != "budget_s"}).encode()),
        _frame(_header(max_bytes=True)),
        _frame(_header(expect_no_new_privs=1)),
        _frame(_header(budget_s="not-a-number")),
        _frame(_header(parent_netns="same")),
        _frame(_header(), data_len=0),
        _frame(_header(), data_len=(1 << 20) + 1),
        _frame(_request(max_bytes=1 << 31).to_json(), data_len=(1 << 31) + 1),
        _frame(_header(), b"abc", data_len=100),
    ],
)
def test_malformed_oversized_or_unknown_requests_are_rejected(payload: bytes) -> None:
    code, out, err = run_main(payload)
    assert code == WorkerExit.BAD_REQUEST and out == b"" and err == b""


@pytest.mark.security
def test_process_entry_point_exits_through_os_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    """The module must ``os._exit`` with the status. ``sys.exit`` could be swallowed by the runtime."""
    seen: list[int] = []
    monkeypatch.setattr(os, "_exit", lambda code: seen.append(code))

    def invoke() -> int:
        saved = sys.modules.get("__main__")
        spec = importlib.util.spec_from_file_location("__main__", worker.__file__)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["__main__"] = module
        try:
            spec.loader.exec_module(module)
        finally:
            if saved is not None:
                sys.modules["__main__"] = saved
            else:
                del sys.modules["__main__"]
        return seen[-1]

    code, out, _err = run_main(b"XXXX", invoke=invoke)
    assert seen == [int(WorkerExit.BAD_REQUEST)] and code == WorkerExit.BAD_REQUEST and out == b""


def _raise(error: type[BaseException]) -> Callable[..., dict[str, Any]]:
    def analyse(data: bytes, request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, Any]:
        raise error("account 31926819 leaked")

    return analyse


@pytest.mark.security
@pytest.mark.parametrize(
    ("error", "status"),
    [
        (MemoryError, WorkerExit.RESOURCE_LIMIT),
        (RecursionError, WorkerExit.MALFORMED),
        (RuntimeError, WorkerExit.INTERNAL),
    ],
)
def test_main_maps_interpreter_failures_without_echoing_them(
    monkeypatch: pytest.MonkeyPatch, error: type[BaseException], status: WorkerExit
) -> None:
    monkeypatch.setattr(worker, "analyse_bytes", _raise(error))
    code, out, err = run_main(encode_worker_request(_request(), one_page()))
    assert code == status and out == b""
    assert b"31926819" not in err
    if error is RuntimeError:
        assert err == b"worker internal error: RuntimeError\n"
    else:
        assert err == b""


@pytest.mark.security
def test_main_refuses_a_result_over_the_output_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker, "MAX_WORKER_OUTPUT_BYTES", 16)

    def analyse(data: bytes, request: WorkerRequest, *, warnings_in: list[str] | None = None) -> dict[str, Any]:
        return {"protocol": 1, "pad": "x" * 64}

    monkeypatch.setattr(worker, "analyse_bytes", analyse)
    code, out, err = run_main(encode_worker_request(_request(), one_page()))
    assert code == WorkerExit.RESOURCE_LIMIT and out == b"" and err == b""


@pytest.mark.security
def test_main_returns_one_json_document_for_a_text_invoice() -> None:
    code, out, err = run_main(encode_worker_request(_request(parent_netns=os.stat("/proc/self/ns/net").st_ino), one_page()))
    assert code == WorkerExit.OK and err == b""
    body = json.loads(out)
    assert out == json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    assert body["protocol"] == 1 and body["extraction"]["page_count"] == 1
    assert "network-isolation-unavailable" in body["extraction"]["warnings"]
    assert b"31926819" not in err


@pytest.mark.security
def test_main_exit_status_follows_the_document() -> None:
    malformed, out_m, _err_m = run_main(encode_worker_request(_request(), b"%PDF-1.7\n" + bytes(range(256)) * 64))
    encrypted, out_e, _err_e = run_main(encode_worker_request(_request(), _encrypted(one_page())))
    unsupported, out_u, _err_u = run_main(encode_worker_request(_request(), b"<html>not a document</html>"))
    assert malformed == WorkerExit.MALFORMED and encrypted == WorkerExit.ENCRYPTED
    assert unsupported == WorkerExit.UNSUPPORTED_MEDIA
    assert out_m == out_e == out_u == b""


# ---------------------------------------------------------------------------------------------------------------
# Document outcomes. Synthetic pages only; the worker's own exit mapping, not the parent's.
# ---------------------------------------------------------------------------------------------------------------


def _encrypted(pdf: bytes) -> bytes:
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="s3cret", owner_password="owner")
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def test_worker_error_carries_its_exit_status() -> None:
    error = worker.WorkerError(WorkerExit.MALFORMED)
    assert error.code is WorkerExit.MALFORMED and str(error) == "MALFORMED"


@pytest.mark.security
def test_unsupported_and_oversized_bytes_never_reach_a_parser() -> None:
    assert _failure(b"<html>not a document</html>") is WorkerExit.UNSUPPORTED_MEDIA
    assert _failure(b"%PDF-1.7\n" + b"0" * 80, max_bytes=32) is WorkerExit.UNSUPPORTED_MEDIA


@pytest.mark.security
def test_encrypted_malformed_and_oversized_pdfs_fail_closed() -> None:
    assert _failure(_encrypted(one_page())) is WorkerExit.ENCRYPTED
    assert _failure(b"%PDF-1.7\n" + bytes(range(256)) * 64) is WorkerExit.MALFORMED
    assert _failure(render_invoice(replace(make_spec(2), pages=4)), max_pages=2) is WorkerExit.TOO_MANY_PAGES


@pytest.mark.security
def test_a_document_object_with_no_pages_is_malformed(monkeypatch: pytest.MonkeyPatch) -> None:
    """PDFium rejects an empty page tree itself. The worker still refuses a document that reports no pages."""
    real = pdfium.PdfDocument

    def empty(data: bytes) -> Any:
        doc = real(data)

        class NoPages:
            def __len__(self) -> int:
                return 0

            def close(self) -> None:
                doc.close()

        return NoPages()

    monkeypatch.setattr(pdfium, "PdfDocument", empty)
    assert _failure(one_page()) is WorkerExit.MALFORMED


@pytest.mark.security
def test_pdfium_password_error_is_encrypted(monkeypatch: pytest.MonkeyPatch) -> None:
    def locked(data: bytes) -> Any:
        raise pdfium.PdfiumError("password", err_code=pdfium_c.FPDF_ERR_PASSWORD)

    monkeypatch.setattr(pdfium, "PdfDocument", locked)
    assert _failure(one_page()) is WorkerExit.ENCRYPTED


@pytest.mark.security
def test_a_decompression_bomb_is_a_resource_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    def bomb(data: bytes, *, deadline: float) -> Any:
        raise DecompressionBomb("inflated")

    monkeypatch.setattr("paycheck.document.triage.triage", bomb)
    assert _failure(one_page()) is WorkerExit.RESOURCE_LIMIT


@pytest.mark.security
@pytest.mark.parametrize(
    ("kind", "status"),
    [("password", WorkerExit.ENCRYPTED), ("budget", WorkerExit.BUDGET_EXHAUSTED)],
)
def test_text_layer_failures_keep_their_exit_status(monkeypatch: pytest.MonkeyPatch, kind: str, status: WorkerExit) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        if kind == "password":
            raise TextLayerError("encrypted", password_required=True)
        raise BudgetExceeded

    monkeypatch.setattr("paycheck.document.textlayer.read_text_layer", fail)
    assert _failure(one_page()) is status


def test_an_unreadable_text_layer_is_read_from_the_rendering(monkeypatch: pytest.MonkeyPatch) -> None:
    def unreadable(*args: object, **kwargs: object) -> None:
        raise TextLayerError("broken")

    monkeypatch.setattr("paycheck.document.textlayer.read_text_layer", unreadable)
    _ocr_stub(monkeypatch, angle=1.5)
    body = _analyse(one_page())
    assert "text-layer-unreadable" in body["extraction"]["warnings"]
    assert "deskewed" in body["extraction"]["warnings"]
    assert body["extraction"]["ocr_used"] is True


def test_text_layer_observations_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    real = textlayer.read_text_layer

    def wrapped(*args: object, **kwargs: object) -> Any:
        layer = real(*args, **kwargs)
        layer.format_char_words = 1
        layer.mixed_script_words = 1
        layer.truncated_pages.add(0)
        layer.page_count += 1
        return layer

    monkeypatch.setattr(textlayer, "read_text_layer", wrapped)
    extraction = _analyse(one_page())["extraction"]
    assert {"format-characters-removed", "mixed-script-text", "page-text-truncated"} <= set(extraction["warnings"])
    assert "page-count-differential" in extraction["triage"]["risk_flags"]


def test_hidden_and_rotated_pages_are_read_from_the_rendering(monkeypatch: pytest.MonkeyPatch) -> None:
    real = textlayer.read_text_layer

    def wrapped(*args: object, **kwargs: object) -> Any:
        layer = real(*args, **kwargs)
        layer.hidden_text_pages.add(0)
        layer.rotated_pages.add(0)
        return layer

    monkeypatch.setattr(textlayer, "read_text_layer", wrapped)
    _ocr_stub(monkeypatch, angle=0.0)
    extraction = _analyse(one_page())["extraction"]
    assert "hidden-text-layer-ignored" in extraction["warnings"]
    assert "rotated-pages-ocr" in extraction["warnings"]
    assert "hidden-text" in extraction["triage"]["risk_flags"]
    assert extraction["ocr_used"] is True


def test_overprinted_text_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    def wrapped(pages: object) -> Any:
        found = find_candidates(pages)  # type: ignore[arg-type]
        found.overprinted = True
        return found

    monkeypatch.setattr("paycheck.document.extract.find_candidates", wrapped)
    extraction = _analyse(one_page())["extraction"]
    assert "overprinted-text" in extraction["warnings"]
    assert "overprinted-text" in extraction["triage"]["risk_flags"]


def test_a_glyph_reread_records_deskew(monkeypatch: pytest.MonkeyPatch) -> None:
    real = glyphs.check

    def wrapped(*args: object, **kwargs: object) -> GlyphCheck:
        found = real(*args, **kwargs)
        return GlyphCheck(pages=(0,), warnings=found.warnings, risk_flags=found.risk_flags, painted=found.painted)

    monkeypatch.setattr(glyphs, "check", wrapped)
    _ocr_stub(monkeypatch, angle=2.0)
    assert "deskewed" in _analyse(one_page())["extraction"]["warnings"]


@pytest.mark.security
def test_the_budget_is_spent_fail_closed_before_a_gapped_result(monkeypatch: pytest.MonkeyPatch) -> None:
    original = glyphs.collect
    assert unaccounted.collect is original  # both already hold the unpatched function
    clock = _Clock()
    monkeypatch.setattr(time, "monotonic", clock)

    def blow(*args: object, **kwargs: object) -> Any:
        result = original(*args, **kwargs)
        clock.extra += 10_000  # the redaction-gap check is the next thing the worker does
        return result

    monkeypatch.setattr(regions, "collect", blow)
    assert _failure(one_page()) is WorkerExit.BUDGET_EXHAUSTED


@pytest.mark.security
def test_the_budget_is_spent_fail_closed_before_a_preview(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(time, "monotonic", clock)
    real = regions.finalise_regions

    def blow(*args: object, **kwargs: object) -> Any:
        finished = real(*args, **kwargs)  # type: ignore[arg-type]
        clock.extra += 10_000
        return finished

    monkeypatch.setattr(regions, "finalise_regions", blow)
    assert _failure(one_page()) is WorkerExit.BUDGET_EXHAUSTED


@pytest.mark.security
def test_previews_over_the_cap_are_a_resource_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker, "PREVIEW_TOTAL_MAX_BYTES", 1)
    assert _failure(one_page()) is WorkerExit.RESOURCE_LIMIT


@pytest.mark.security
@pytest.mark.parametrize(
    ("error", "status"),
    [
        ("budget", WorkerExit.BUDGET_EXHAUSTED),
        ("failed", WorkerExit.OCR_FAILED),
        ("unavailable", WorkerExit.OCR_FAILED),
        ("render", WorkerExit.RESOURCE_LIMIT),
    ],
)
def test_raster_fallbacks_fail_closed(monkeypatch: pytest.MonkeyPatch, error: str, status: WorkerExit) -> None:
    if error == "render":
        def boom(*args: object, **kwargs: object) -> None:
            raise RenderError("pixels")

        monkeypatch.setattr("paycheck.document.render.render_page", boom)
    else:
        raised: BaseException = {
            "budget": ocr.OcrBudgetExceeded(),
            "failed": ocr.OcrFailed("tesseract"),
            "unavailable": ocr.OcrUnavailable("tesseract"),
        }[error]
        _ocr_stub(monkeypatch, error=raised)
    assert _failure(raw_pdf(text_page_objects(["Hi"]))) is status


def test_flatten_rescales_float_pixels_and_keeps_opaque_rgb() -> None:
    floated = worker.flatten(Image.new("F", (2, 2), 0.5))
    assert floated.mode == "RGB" and floated.getpixel((0, 0)) == (127, 127, 127)
    assert worker.flatten(Image.new("RGB", (2, 2), (10, 20, 30))).getpixel((0, 0)) == (10, 20, 30)
    palette = Image.new("P", (2, 2), 0)
    palette.putpalette([255, 0, 0] + [0] * (768 - 3))
    palette.info["transparency"] = 0
    assert worker.flatten(palette).getpixel((0, 0)) == (255, 255, 255)


def test_ocr_scale_clamps_and_honours_the_pixel_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    same = Image.new("L", (1654, 8), 255)
    assert worker._scale_for_ocr(same, 200) is same  # already about an A4 width at this dpi
    grown = worker._scale_for_ocr(Image.new("L", (10, 10), 255), 200)
    assert grown.size == (25, 25)  # the 2.5x clamp
    monkeypatch.setattr(worker, "OCR_MAX_RENDER_PIXELS", 100)
    capped = worker._scale_for_ocr(Image.new("L", (40, 40), 255), 200)
    assert capped.width * capped.height <= 100


def _apng() -> bytes:
    frames = [Image.new("RGB", (16, 16), colour) for colour in ("white", "black")]
    out = io.BytesIO()
    frames[0].save(out, format="PNG", save_all=True, append_images=frames[1:])
    return out.getvalue()


@pytest.mark.security
@pytest.mark.parametrize(
    ("builder", "status"),
    [
        (lambda: png_header_only(30_000, 30_000), WorkerExit.IMAGE_REJECTED),
        (lambda: png_header_only(7_000, 7_000), WorkerExit.IMAGE_REJECTED),
        (_apng, WorkerExit.IMAGE_REJECTED),
        (lambda: png_header_only(8, 8)[:40], WorkerExit.MALFORMED),
        (lambda: image_bytes(Image.new("RGB", (8, 8), "white"), "JPEG")[:20], WorkerExit.MALFORMED),
    ],
)
def test_hostile_images_are_rejected_before_ocr(builder: Callable[[], bytes], status: WorkerExit) -> None:
    assert _failure(builder()) is status


@pytest.mark.security
@pytest.mark.parametrize(
    ("error", "status"),
    [
        ("budget", WorkerExit.BUDGET_EXHAUSTED),
        ("failed", WorkerExit.OCR_FAILED),
        ("unavailable", WorkerExit.OCR_FAILED),
        ("render", WorkerExit.RESOURCE_LIMIT),
    ],
)
def test_image_ocr_and_preview_failures_fail_closed(monkeypatch: pytest.MonkeyPatch, error: str, status: WorkerExit) -> None:
    png = image_bytes(Image.new("L", (16, 16), "white"), "PNG")
    if error == "render":
        _ocr_stub(monkeypatch)

        def boom(*args: object, **kwargs: object) -> None:
            raise RenderError("preview")

        monkeypatch.setattr("paycheck.document.render.encode_preview_image", boom)
    else:
        raised: BaseException = {
            "budget": ocr.OcrBudgetExceeded(),
            "failed": ocr.OcrFailed("tesseract"),
            "unavailable": ocr.OcrUnavailable("tesseract"),
        }[error]
        _ocr_stub(monkeypatch, error=raised)
    assert _failure(png) is status


@pytest.mark.slow
@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_a_synthetic_scan_is_analysed(fmt: str) -> None:
    image = Image.new("RGB", (32, 32), "white")
    body = _analyse(image_bytes(image, fmt, **({"quality": 85} if fmt == "JPEG" else {})))
    extraction = body["extraction"]
    assert extraction["page_count"] == 1 and extraction["ocr_used"] is True and extraction["triage"] is None
    assert body["protocol"] == 1 and len(body["page_images"]) == len(body["redacted_page_images"]) == 1


@pytest.mark.slow
def test_a_sparse_page_is_read_by_ocr() -> None:
    extraction = _analyse(raw_pdf(text_page_objects(["Hi"])))["extraction"]
    assert extraction["ocr_used"] is True and extraction["page_count"] == 1


# ---------------------------------------------------------------------------------------------------------------
# The real ``python -I`` process. These assert the same refusals at the process boundary.
# ---------------------------------------------------------------------------------------------------------------


def _core_off() -> None:
    _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, hard))


@pytest.mark.security
def test_real_process_rejects_a_bad_frame() -> None:
    proc = _spawn(b"NOPE")
    assert proc.returncode == WorkerExit.BAD_REQUEST and proc.stdout == b""


@pytest.mark.security
def test_real_process_refuses_a_promised_sandbox_it_does_not_have() -> None:
    token = b"DO-NOT-PARSE-9912"
    proc = _spawn(encode_worker_request(_request(expect_no_new_privs=True), b"%PDF-1.7\n" + token))
    assert proc.returncode == WorkerExit.SELF_CHECK_FAILED and proc.stdout == b""
    assert token not in proc.stderr


@pytest.mark.security
def test_real_process_refuses_an_address_space_above_the_promise() -> None:
    prctl = _load_prctl()

    def preexec() -> None:
        if prctl(38, 1, 0, 0, 0) != 0:
            os._exit(125)
        _core_off()

    token = b"DO-NOT-PARSE-9912"
    proc = _spawn(encode_worker_request(_request(expect_no_new_privs=True, expect_rlimit_as=1024), b"%PDF-1.7\n" + token),
                  preexec=preexec)
    assert proc.returncode == WorkerExit.SELF_CHECK_FAILED and proc.stdout == b""
    assert token not in proc.stderr


@pytest.mark.security
def test_real_process_refuses_core_dumps() -> None:
    def preexec() -> None:
        _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        if hard == 0:
            os._exit(126)
        ceiling = hard if hard != resource.RLIM_INFINITY else 1 << 20
        resource.setrlimit(resource.RLIMIT_CORE, (min(4096, ceiling), ceiling))

    proc = _spawn(encode_worker_request(_request(), b"%PDF-1.7\nDO-NOT-PARSE"), preexec=preexec)
    if proc.returncode == 126:
        pytest.skip("the core-dump hard limit is 0, so a non-zero soft limit cannot be demonstrated")
    assert proc.returncode == WorkerExit.SELF_CHECK_FAILED and proc.stdout == b""


@pytest.mark.slow
@pytest.mark.security
def test_real_process_stdout_is_only_the_json_result() -> None:
    proc = _spawn(
        encode_worker_request(_request(parent_netns=os.stat("/proc/self/ns/net").st_ino), one_page()),
        preexec=_core_off,
    )
    assert proc.returncode == WorkerExit.OK
    body = json.loads(proc.stdout)
    assert proc.stdout == json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    assert "network-isolation-unavailable" in body["extraction"]["warnings"]
    assert b"31926819" not in proc.stderr


def _load_prctl() -> Callable[..., int]:
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.restype = ctypes.c_int
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    return prctl


# ---------------------------------------------------------------------------------------------------------------
# #127: without OCR a PDF is refused, never answered from its text layer alone.
# ---------------------------------------------------------------------------------------------------------------


def _no_engine() -> Any:
    raise ocr.OcrUnavailable("tesseract not found")


@pytest.mark.security
def test_a_pdf_is_refused_when_tesseract_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr, "_engine", _no_engine)
    assert ocr.available() is False
    with pytest.raises(worker.WorkerError) as info:
        _analyse(one_page(["Sort code 60-16-13", "Account 55779911"]))
    assert info.value.code is WorkerExit.OCR_FAILED
    assert "60-16-13" not in str(info.value)
    assert "55779911" not in str(info.value)


def test_require_names_the_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr, "_engine", _no_engine)
    with pytest.raises(ocr.OcrUnavailable, match="tesseract not found"):
        ocr.require()


class _FakeEngine:
    def __init__(self, languages: list[str] | None = None, error: BaseException | None = None) -> None:
        self.languages = languages or []
        self.error = error

    def get_languages(self, config: str = "") -> list[str]:
        if self.error is not None:
            raise self.error
        return self.languages


@pytest.mark.parametrize(
    ("engine", "message"),
    [
        (_FakeEngine(["osd"]), "English model"),
        (_FakeEngine(error=RuntimeError("tessdata missing")), "language models"),
    ],
)
def test_require_needs_the_english_model(monkeypatch: pytest.MonkeyPatch, engine: _FakeEngine, message: str) -> None:
    monkeypatch.setattr(ocr, "_engine", lambda: engine)
    with pytest.raises(ocr.OcrUnavailable, match=message) as info:
        ocr.require()
    assert "tessdata missing" not in str(info.value)


def test_require_passes_with_the_english_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr, "_engine", lambda: _FakeEngine(["eng", "osd"]))
    ocr.require()
