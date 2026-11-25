"""Wire protocol between the API process, the parser service and the sandboxed worker.

Three framings are defined, all length-prefixed so that no party ever has to search untrusted bytes for a
delimiter (CWE-130 improper handling of length parameter inconsistency is avoided by checking every length
against a hard bound *before* allocating or reading):

* **worker request** (parent -> worker stdin): ``b"PCW1" | u32 header_len | header JSON | u64 data_len | data``.
  The header is produced by the trusted parent and carries the limits the worker must apply.
* **worker response** (worker stdout -> parent): one UTF-8 JSON document, read until EOF with a hard cap
  (:data:`~paycheck.document.limits.MAX_WORKER_OUTPUT_BYTES`). The worker's exit status carries a
  :class:`WorkerExit` code; nothing the worker writes is ever echoed to a client.
* **service frames** (API process <-> parser service over a Unix socket):
  request ``b"PCS1" | u64 len | document``; response ``b"PCR1" | u8 status | u64 len | payload`` where a
  non-zero status carries a :class:`FailureReason` value (a parent-owned vocabulary, never free text).
"""

from __future__ import annotations

import json
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import IntEnum, StrEnum
from typing import Final

from paycheck.document.limits import HARD_MAX_PAGES, MAX_REQUEST_HEADER_BYTES
from paycheck.errors import SandboxFailure

PARSER_VERSION: Final = "paycheck-document/1.0.0"
OUTPUT_PROTOCOL: Final = 1

WORKER_REQUEST_MAGIC: Final = b"PCW1"
SERVICE_REQUEST_MAGIC: Final = b"PCS1"
SERVICE_RESPONSE_MAGIC: Final = b"PCR1"
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")


class WorkerExit(IntEnum):
    """Exit statuses of ``paycheck.document.worker``. Anything else (incl. signals) is a crash."""

    OK = 0
    BAD_REQUEST = 2
    UNSUPPORTED_MEDIA = 3
    TOO_MANY_PAGES = 4
    ENCRYPTED = 5
    MALFORMED = 6
    IMAGE_REJECTED = 7
    RESOURCE_LIMIT = 8  # MemoryError, decompression bomb, oversized preview
    SELF_CHECK_FAILED = 9  # the sandbox was not set up as the parent promised: refuse to parse
    BUDGET_EXHAUSTED = 10  # the worker's own time budget ran out (fail closed, never partial results)
    OCR_FAILED = 11
    INTERNAL = 12


class FailureReason(StrEnum):
    """Server-side reason attached to every :class:`DocumentSandboxFailure` (logs/audit only)."""

    TIMEOUT = "timeout"
    BUSY = "busy"
    OUTPUT_TOO_LARGE = "output_too_large"
    CRASHED = "crashed"  # killed by a signal (RLIMIT_CPU -> SIGXCPU, RLIMIT_FSIZE -> SIGXFSZ, SIGSEGV...)
    NONZERO_EXIT = "nonzero_exit"
    INVALID_JSON = "invalid_json"
    SCHEMA_VIOLATION = "schema_violation"
    HASH_MISMATCH = "hash_mismatch"
    BAD_PREVIEW = "bad_preview"
    TOO_MANY_PAGES = "too_many_pages"
    ENCRYPTED = "encrypted"
    MALFORMED = "malformed"
    UNSUPPORTED_MEDIA = "unsupported_media"
    IMAGE_REJECTED = "image_rejected"
    RESOURCE_LIMIT = "resource_limit"
    BUDGET_EXHAUSTED = "budget_exhausted"
    OCR_FAILED = "ocr_failed"
    SANDBOX_SETUP = "sandbox_setup"
    SELF_CHECK_FAILED = "self_check_failed"
    SERVICE_UNAVAILABLE = "service_unavailable"
    SERVICE_PROTOCOL = "service_protocol"
    INTERNAL = "internal"


EXIT_REASONS: Final[dict[int, FailureReason]] = {
    WorkerExit.BAD_REQUEST: FailureReason.INTERNAL,
    WorkerExit.UNSUPPORTED_MEDIA: FailureReason.UNSUPPORTED_MEDIA,
    WorkerExit.TOO_MANY_PAGES: FailureReason.TOO_MANY_PAGES,
    WorkerExit.ENCRYPTED: FailureReason.ENCRYPTED,
    WorkerExit.MALFORMED: FailureReason.MALFORMED,
    WorkerExit.IMAGE_REJECTED: FailureReason.IMAGE_REJECTED,
    WorkerExit.RESOURCE_LIMIT: FailureReason.RESOURCE_LIMIT,
    WorkerExit.SELF_CHECK_FAILED: FailureReason.SELF_CHECK_FAILED,
    WorkerExit.BUDGET_EXHAUSTED: FailureReason.BUDGET_EXHAUSTED,
    WorkerExit.OCR_FAILED: FailureReason.OCR_FAILED,
    WorkerExit.INTERNAL: FailureReason.INTERNAL,
}

# Public messages are chosen by the *parent* from this fixed table. The worker can at most influence which
# entry is used (by its exit code), never the text, so a compromised worker cannot inject content into an
# API response (CWE-209 information exposure through error messages; CWE-116 improper output encoding).
_PUBLIC_MESSAGES: Final[dict[FailureReason, str]] = {
    FailureReason.TOO_MANY_PAGES: "The document has more pages than the analyser accepts.",
    FailureReason.ENCRYPTED: "Password-protected documents cannot be analysed.",
    FailureReason.TIMEOUT: "The document took too long to analyse.",
    FailureReason.BUDGET_EXHAUSTED: "The document took too long to analyse.",
    FailureReason.BUSY: "The document analyser is busy. Try again shortly.",
    FailureReason.SERVICE_UNAVAILABLE: "The document analyser is unavailable. Try again shortly.",
}


class DocumentSandboxFailure(SandboxFailure):
    """:class:`~paycheck.errors.SandboxFailure` carrying a machine-readable :class:`FailureReason`.

    ``detail`` (server-side only) never contains worker output: only the reason, exit status and byte counts.
    """

    def __init__(self, reason: FailureReason, *, detail: str | None = None) -> None:
        self.reason = reason
        message = _PUBLIC_MESSAGES.get(reason)
        super().__init__(message, detail=f"reason={reason.value}" + (f"; {detail}" if detail else ""))


class ProtocolError(Exception):
    """A frame violated the protocol (bad magic, length out of bounds, truncated)."""


@dataclass(frozen=True, slots=True)
class WorkerRequest:
    """Trusted configuration sent by the parent ahead of the untrusted document bytes."""

    max_bytes: int
    max_pages: int
    ocr_dpi: int
    budget_s: float  # the worker's own soft deadline; the parent's wall-clock timeout is the hard one
    parent_netns: int | None = None  # inode of the parent's network namespace (None: not checkable)
    expect_no_new_privs: bool = False
    expect_unprivileged: bool = False
    expect_rlimit_as: int | None = None

    def __post_init__(self) -> None:
        if not (0 < self.max_bytes <= 1 << 31):
            raise ValueError("max_bytes out of range")
        if not (1 <= self.max_pages <= HARD_MAX_PAGES):
            raise ValueError("max_pages out of range")
        if not (72 <= self.ocr_dpi <= 600):
            raise ValueError("ocr_dpi out of range")
        if not (0 < self.budget_s <= 3600):
            raise ValueError("budget_s out of range")

    def to_json(self) -> bytes:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True).encode("ascii")

    @classmethod
    def from_json(cls, raw: bytes) -> WorkerRequest:
        obj = json.loads(raw.decode("ascii"))
        if not isinstance(obj, dict) or set(obj) != set(cls.__dataclass_fields__):
            raise ValueError("unexpected request header keys")
        return cls(
            max_bytes=_as_int(obj["max_bytes"]),
            max_pages=_as_int(obj["max_pages"]),
            ocr_dpi=_as_int(obj["ocr_dpi"]),
            budget_s=float(obj["budget_s"]),
            parent_netns=None if obj["parent_netns"] is None else _as_int(obj["parent_netns"]),
            expect_no_new_privs=_as_bool(obj["expect_no_new_privs"]),
            expect_unprivileged=_as_bool(obj["expect_unprivileged"]),
            expect_rlimit_as=None if obj["expect_rlimit_as"] is None else _as_int(obj["expect_rlimit_as"]),
        )


def _as_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("expected an integer")
    return value


def _as_bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError("expected a boolean")
    return value


# ---------------------------------------------------------------------------------------------------------------
# Worker request framing (pipes)
# ---------------------------------------------------------------------------------------------------------------


def encode_worker_request(request: WorkerRequest, data: bytes) -> bytes:
    header = request.to_json()
    if len(header) > MAX_REQUEST_HEADER_BYTES:
        raise ValueError("request header too large")
    if len(data) > request.max_bytes:
        raise ValueError("document larger than the request allows")
    return b"".join((WORKER_REQUEST_MAGIC, _U32.pack(len(header)), header, _U64.pack(len(data)), data))


Reader = Callable[[int], bytes]


def read_exact_fd(read: Reader, size: int) -> bytes:
    """Read exactly ``size`` bytes using ``read(n)``; raise :class:`ProtocolError` on early EOF."""
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = read(min(remaining, 1 << 20))
        if not chunk:
            raise ProtocolError("truncated frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def decode_worker_request(read: Reader, *, absolute_max_bytes: int = 1 << 31) -> tuple[WorkerRequest, bytes]:
    if read_exact_fd(read, 4) != WORKER_REQUEST_MAGIC:
        raise ProtocolError("bad magic")
    (header_len,) = _U32.unpack(read_exact_fd(read, 4))
    if header_len > MAX_REQUEST_HEADER_BYTES:
        raise ProtocolError("header too large")
    try:
        request = WorkerRequest.from_json(read_exact_fd(read, header_len))
    except (ValueError, KeyError, UnicodeDecodeError) as exc:
        raise ProtocolError("bad header") from exc
    (data_len,) = _U64.unpack(read_exact_fd(read, 8))
    if data_len == 0 or data_len > min(request.max_bytes, absolute_max_bytes):
        raise ProtocolError("document length out of bounds")
    return request, read_exact_fd(read, data_len)


# ---------------------------------------------------------------------------------------------------------------
# Service framing (Unix stream socket)
# ---------------------------------------------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, size: int, deadline: float | None) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("frame deadline exceeded")
            sock.settimeout(remaining)
        chunk = sock.recv(min(size - len(buf), 1 << 20))
        if not chunk:
            raise ProtocolError("connection closed mid-frame")
        buf += chunk
    return bytes(buf)


def send_service_request(sock: socket.socket, data: bytes) -> None:
    sock.sendall(SERVICE_REQUEST_MAGIC + _U64.pack(len(data)))
    sock.sendall(data)


def recv_service_request(sock: socket.socket, *, max_bytes: int, deadline: float | None) -> bytes:
    if _recv_exact(sock, 4, deadline) != SERVICE_REQUEST_MAGIC:
        raise ProtocolError("bad magic")
    (length,) = _U64.unpack(_recv_exact(sock, 8, deadline))
    if length == 0 or length > max_bytes:
        raise ProtocolError("request length out of bounds")
    return _recv_exact(sock, length, deadline)


def send_service_response(sock: socket.socket, status: int, payload: bytes) -> None:
    if not 0 <= status <= 255:
        raise ValueError("status must fit in one byte")
    sock.sendall(SERVICE_RESPONSE_MAGIC + bytes((status,)) + _U64.pack(len(payload)))
    sock.sendall(payload)


def recv_service_response(sock: socket.socket, *, max_bytes: int, deadline: float | None) -> tuple[int, bytes]:
    head = _recv_exact(sock, 13, deadline)
    if head[:4] != SERVICE_RESPONSE_MAGIC:
        raise ProtocolError("bad magic")
    status = head[4]
    (length,) = _U64.unpack(head[5:13])
    if length > max_bytes:
        raise ProtocolError("response length out of bounds")
    return status, _recv_exact(sock, length, deadline)
