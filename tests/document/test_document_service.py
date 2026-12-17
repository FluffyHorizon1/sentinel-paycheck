"""Unix-socket parser service (``sandbox_mode="unix-socket"``), exercised in-process on a temporary socket."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from paycheck.config import settings_for_tests
from paycheck.contracts import FieldName
from paycheck.document import analyse_document
from paycheck.document import service as service_module
from paycheck.document.protocol import (
    DocumentSandboxFailure,
    FailureReason,
    recv_service_request,
    send_service_response,
)
from paycheck.document.service import ParserService, bind_socket
from paycheck.errors import ConfigurationError

from .factory import redaction_problems

pytestmark = pytest.mark.security


@pytest.fixture
def socket_dir(tmp_path: Path) -> Path:
    path = tmp_path / "run"
    path.mkdir(mode=0o750)
    return path


@pytest.fixture
def running_service(socket_dir: Path) -> Iterator[ParserService]:
    service = ParserService(socket_dir / "parser.sock", settings=settings_for_tests(), concurrency=2)
    service.start()
    try:
        yield service
    finally:
        service.stop()


def _client_settings(path: Path, **overrides):
    return settings_for_tests(sandbox_mode="unix-socket", parser_socket=path, **overrides)


def test_analysis_over_the_socket(running_service: ParserService, sample_invoice) -> None:
    spec, pdf = sample_invoice
    assert stat.S_IMODE(os.lstat(running_service.socket_path).st_mode) == 0o660
    analysis = analyse_document(pdf, settings=_client_settings(running_service.socket_path))
    assert all(analysis.extraction.fields[name].value == value for name, value in spec.truth.items())
    assert analysis.page_images and analysis.page_images[0].startswith(b"\x89PNG")
    assert redaction_problems(analysis) == []  # the redacted previews travel over the socket and are re-validated


def test_concurrent_requests(running_service: ParserService, sample_invoice) -> None:
    _, pdf = sample_invoice
    settings = _client_settings(running_service.socket_path)
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: analyse_document(pdf, settings=settings), range(3)))
    assert len({r.extraction.file_sha256 for r in results}) == 1


def test_worker_failures_propagate_as_reasons(running_service: ParserService, sample_invoice) -> None:
    import io

    from pypdf import PdfReader, PdfWriter

    _, pdf = sample_invoice
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="s3cret", owner_password="o", algorithm="AES-256")
    out = io.BytesIO()
    writer.write(out)
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(out.getvalue(), settings=_client_settings(running_service.socket_path))
    assert info.value.reason is FailureReason.ENCRYPTED


def _raw_exchange(path: Path, payload: bytes) -> tuple[int, bytes]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(str(path))
        sock.sendall(payload)
        head = b""
        while len(head) < 13:
            chunk = sock.recv(13 - len(head))
            if not chunk:
                break
            head += chunk
        length = int.from_bytes(head[5:13], "big")
        body = b""
        while len(body) < length:
            body += sock.recv(length - len(body))
        return head[4], body


@pytest.mark.parametrize(
    "payload",
    [
        b"GET / HTTP/1.1\r\n\r\n",  # wrong protocol
        b"PCS1" + (1 << 40).to_bytes(8, "big"),  # declared length far beyond max_upload_bytes
        b"PCS1" + (0).to_bytes(8, "big"),  # empty document
    ],
)
def test_protocol_abuse_gets_a_fixed_error(running_service: ParserService, payload: bytes) -> None:
    status, body = _raw_exchange(running_service.socket_path, payload)
    assert status == service_module.SERVICE_STATUS_ERROR and body == FailureReason.SERVICE_PROTOCOL.value.encode()


def test_unsupported_upload_is_refused_by_the_service(running_service: ParserService) -> None:
    status, body = _raw_exchange(running_service.socket_path, b"PCS1" + (6).to_bytes(8, "big") + b"<html>")
    assert status == service_module.SERVICE_STATUS_ERROR and body == FailureReason.UNSUPPORTED_MEDIA.value.encode()


def test_slow_client_is_cut_off(socket_dir: Path, monkeypatch) -> None:
    monkeypatch.setattr(service_module, "REQUEST_READ_TIMEOUT_S", 0.5)
    service = ParserService(socket_dir / "slow.sock", settings=settings_for_tests(), concurrency=1)
    service.start()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(str(service.socket_path))
            sock.sendall(b"PCS1" + (100).to_bytes(8, "big") + b"%PDF")  # then stall
            head = sock.recv(13)
            assert head[4] == service_module.SERVICE_STATUS_ERROR
    finally:
        service.stop()


def test_peer_uid_allow_list(socket_dir: Path, sample_invoice) -> None:
    _, pdf = sample_invoice
    service = ParserService(socket_dir / "acl.sock", settings=settings_for_tests(), allowed_uids={os.getuid() + 4242})
    service.start()
    try:
        with pytest.raises(DocumentSandboxFailure) as info:
            analyse_document(pdf, settings=_client_settings(service.socket_path))
        assert info.value.reason is FailureReason.SERVICE_PROTOCOL
    finally:
        service.stop()


def test_socket_placement_is_checked(tmp_path: Path) -> None:
    public = tmp_path / "public"
    public.mkdir()
    public.chmod(0o777)
    with pytest.raises(ConfigurationError):
        bind_socket(public / "parser.sock", backlog=1)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    regular = private / "parser.sock"
    regular.write_text("not a socket")
    with pytest.raises(ConfigurationError):
        bind_socket(regular, backlog=1)
    assert regular.read_text() == "not a socket"  # never deleted


def test_unavailable_service(tmp_path: Path, sample_invoice) -> None:
    _, pdf = sample_invoice
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pdf, settings=_client_settings(tmp_path / "missing.sock"))
    assert info.value.reason is FailureReason.SERVICE_UNAVAILABLE
    with pytest.raises(ConfigurationError):
        analyse_document(pdf, settings=settings_for_tests(sandbox_mode="unix-socket"))


# ---------------------------------------------------------------------------------------------------------------
# The client does not trust the service either
# ---------------------------------------------------------------------------------------------------------------


def _fake_service(path: Path, respond) -> threading.Thread:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def run() -> None:
        conn, _ = server.accept()
        with conn, server:
            data = recv_service_request(conn, max_bytes=1 << 26, deadline=None)
            respond(conn, data)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_client_revalidates_a_lying_service(socket_dir: Path, sample_invoice, running_service: ParserService) -> None:
    _, pdf = sample_invoice
    genuine = service_module.analyse_raw(pdf, settings=settings_for_tests())
    forged = json.loads(genuine)
    forged["extraction"]["fields"]["sort_code"]["value"] = "200000"  # still canonical...
    forged["extraction"]["file_sha256"] = "0" * 64  # ...but bound to a different document
    path = socket_dir / "liar.sock"
    thread = _fake_service(path, lambda conn, _: send_service_response(conn, 0, json.dumps(forged).encode()))
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pdf, settings=_client_settings(path))
    thread.join(5)
    assert info.value.reason is FailureReason.HASH_MISMATCH


def test_client_maps_unknown_error_payloads(socket_dir: Path, sample_invoice) -> None:
    _, pdf = sample_invoice
    path = socket_dir / "weird.sock"
    thread = _fake_service(path, lambda conn, _: send_service_response(conn, 1, b"<script>alert(1)</script>"))
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pdf, settings=_client_settings(path))
    thread.join(5)
    assert info.value.reason is FailureReason.SERVICE_PROTOCOL
    assert "script" not in info.value.public_message and "script" not in (info.value.detail or "")


def test_sort_code_field_present_over_socket(running_service: ParserService, sample_invoice) -> None:
    _, pdf = sample_invoice
    extraction = analyse_document(pdf, settings=_client_settings(running_service.socket_path)).extraction
    assert "visual-verified" in (extraction.fields[FieldName.SORT_CODE].validation_detail or "")


def test_default_peer_policy_is_own_uid_only(socket_dir: Path, sample_invoice) -> None:
    _, pdf = sample_invoice
    own = ParserService(socket_dir / "own.sock", settings=settings_for_tests())
    assert own.allowed_uids == frozenset({os.getuid()}) and own.concurrency == 2
    configured = ParserService(socket_dir / "cfg.sock", settings=settings_for_tests(
        parser_service_allowed_uids=(os.getuid() + 7,), parser_concurrency=3))
    assert configured.allowed_uids == frozenset({os.getuid() + 7}) and configured.concurrency == 3
    configured.start()
    try:
        with pytest.raises(DocumentSandboxFailure) as info:
            analyse_document(pdf, settings=_client_settings(configured.socket_path))
        assert info.value.reason is FailureReason.SERVICE_PROTOCOL
    finally:
        configured.stop()


def test_cli_allowed_uid_option(monkeypatch, socket_dir: Path) -> None:
    captured: dict = {}

    class Recorder(ParserService):
        def serve_forever(self) -> None:
            captured["uids"], captured["concurrency"] = self.allowed_uids, self.concurrency

    monkeypatch.setattr(service_module, "ParserService", Recorder)
    monkeypatch.setattr(service_module.signal, "signal", lambda *_: None)  # keep pytest's own handlers
    assert service_module.main(["--socket", str(socket_dir / "x.sock"), "--allowed-uid", "10001", "--allowed-uid", "10003",
                                "--concurrency", "4"]) == 0
    assert captured == {"uids": frozenset({10001, 10003}), "concurrency": 4}


def test_the_service_refuses_to_start_without_ocr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """#127: a parser without tesseract (or its eng model) stops before it binds the socket."""
    from paycheck.document import ocr

    def missing() -> None:
        raise ocr.OcrUnavailable("tesseract not found")

    monkeypatch.setattr(ocr, "require", missing)
    path = tmp_path / "parser.sock"
    assert service_module.main(["--socket", str(path)]) == 3
    assert not path.exists()
    err = capsys.readouterr().err
    assert "OCR engine unavailable" in err
    assert "tesseract not found" in err
