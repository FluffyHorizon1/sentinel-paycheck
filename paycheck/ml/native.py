"""ctypes binding for ``libpaycheck_scorer.so`` (the header-only C++17 PCTREE/1 scorer behind a C ABI).

Library resolution: ``PAYCHECK_NATIVE_LIB`` (environment variable; absolute path to the shared library, e.g.
``/opt/paycheck/lib/libpaycheck_scorer.so`` in the API image) if set, else ``native/build/libpaycheck_scorer.so``
in the source tree. When the library is absent, unloadable, has an unexpected ABI version or fails the trust
policy below, :func:`load_library` returns ``None`` (and logs the reason) and callers fall back to the Python
scorer. Whether serving tries the native scorer at all is ``Settings.prefer_native_scorer``
(``PAYCHECK_PREFER_NATIVE_SCORER``).

Memory safety at the boundary
-----------------------------
* Every foreign function has ``argtypes``/``restype`` declared, so ctypes converts or rejects arguments
  instead of passing them through as C ``int``.
* Every buffer handed to C is allocated here, sized from the *model's* feature count (which the binding
  cross-checks against the C parser's own count), never from caller-supplied lengths. A single row is
  copied into a fixed-size ``c_double * n`` array with ``from_buffer_copy``, which itself refuses a source
  shorter than ``n`` doubles, after an explicit shape check; matrices are copied into C-contiguous float64
  arrays of exactly ``rows x n``. A short or oddly-strided caller array can never cause an out-of-bounds read.
* Input finiteness is enforced by the C ABI on every call (status ``PC_ERR_NON_FINITE``, raised here as
  ``ValueError`` like the Python scorer does), so it is not re-checked in Python on the hot path.
* Outputs are validated on both sides of the boundary: the C ABI answers ``PC_ERR_NON_FINITE_OUTPUT`` (and
  writes nothing) for a non-finite raw output, bias or contribution or a final output outside [0, 1], and the
  binding re-checks every value it returns with the Python scorer's checks, so even a library build that
  predates that status code cannot hand back a NaN or an infinity. Both raise
  :class:`~paycheck.ml.pyscorer.ModelOutputError` (an ``IntegrityFailure``: the invoice becomes
  ``ANALYSIS_FAILED``). The parser's output bound makes either impossible for an accepted model.
* Other non-zero status codes raise :class:`NativeError`; nothing computed under an error is returned.
* The handle is owned by :class:`NativeModel` and released exactly once (``close``/finaliser).

Library trust policy
--------------------
Loading a shared library executes its initialisers, so the file is treated like code. :class:`NativeLibrary`
loads only through :func:`_open_library`, which enforces, in this order:

1. The configured path is absolute (a relative ``PAYCHECK_NATIVE_LIB`` would depend on the working directory,
   CWE-427) and does not end in ``/``.
2. It is resolved the way the kernel resolves it (symbolic links followed, at most 40, ``..`` physical), but one
   component at a time from ``/`` with ``openat(O_PATH | O_NOFOLLOW)``: every check is made on the descriptor
   of the object that is traversed next, so nothing can be swapped between a check and its use (CWE-367). This
   *is* the "resolve symlinked ancestors, then check them" step, without the race of ``realpath()`` followed by
   path-based checks.
3. Every directory traversed is owned by root or the effective uid and is not group- or world-writable, except a
   root-owned sticky directory (``/tmp``-style), which may be traversed but may neither hold the library nor a
   symbolic link that is followed.
4. Every symbolic link followed is owned by root or the effective uid and sits in a directory writable by no
   one else; its target is read from the link's own descriptor.
5. The library is opened with ``O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`` relative to its verified
   directory (``O_NONBLOCK``: a FIFO is refused instead of blocking start-up). ``fstat`` of that descriptor must
   show the probed inode, a regular file, owned by root or the effective uid, not group- or world-writable.
6. It is loaded with ``dlopen("/proc/self/fd/<n>")``, so the inode that passed the checks is the inode that is
   mapped, whatever happens to the path meanwhile; the descriptor is closed afterwards. glibc's ``dlopen``
   returns an already-loaded object whose *name* matches without opening the file, so a descriptor number is
   never reused as a load name: a number used before is first moved to a fresh one (``F_DUPFD_CLOEXEC``).
7. ``pc_version()`` must start with ``pctree/1 ``.

This is OpenSSH's ``StrictModes`` rule (``auth_secure_path``: owner root or the user, no group/world write, for
the file and every directory above it) with three deliberate differences. (a) The walk always reaches ``/``
(OpenSSH stops at ``$HOME``). (b) The sticky exception, which OpenSSH lacks: in a sticky directory only an entry's
owner, the directory's owner or root may rename or remove the entry, so below a *root-owned* sticky directory an
unprivileged user can neither replace a child we own nor plant one we would accept (a child they create is
theirs and fails the ownership check). Pytest's ``tmp_path`` and CI scratch space live under ``/tmp``. The
directory holding the library, or a followed link, gets no exception: an untrusted user could pre-empt that
*name* - e.g. with a hard link to a root-owned library or link where ``fs.protected_hardlinks`` is off - and it
would pass the ownership checks. (c) Every check is descriptor-based, closing the stat-then-open window.
Residual risk: ownership is what the kernel reports, so a filesystem whose metadata an unprivileged user
controls (a FUSE mount with ``allow_other``) defeats this check, as it defeats OpenSSH's.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import logging
import os
import stat
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import numpy as np
import numpy.typing as npt

from paycheck.ml.pyscorer import (
    ModelOutputError,
    as_feature_matrix,
    check_batch,
    check_contributions,
    check_prediction,
)

__all__ = [
    "ABI_PREFIX",
    "ENV_VAR",
    "LibraryRefused",
    "NativeError",
    "NativeLibrary",
    "NativeModel",
    "default_library_path",
    "load_library",
]

log = logging.getLogger(__name__)

ENV_VAR: Final = "PAYCHECK_NATIVE_LIB"
ABI_PREFIX: Final = "pctree/1 "
ERROR_BUFFER_BYTES: Final = 256

PC_OK: Final = 0
PC_ERR_NON_FINITE: Final = -4
PC_ERR_NON_FINITE_OUTPUT: Final = -6
_STATUS_TEXT: Final = {
    -1: "a required pointer argument was NULL",
    -2: "invalid model handle",
    -3: "feature count mismatch or size overflow",
    -4: "feature values must be finite",
    -5: "internal native scorer error",
}
_KINDS: Final = {0: "rf", 1: "gb", 2: "iforest"}

_c_double_p = ctypes.POINTER(ctypes.c_double)

FloatArray = npt.NDArray[np.float64]

_MAX_SYMLINKS: Final = 40  # the kernel's own limit for one path resolution (MAXSYMLINKS)
_PROC_FD: Final = "/proc/self/fd"
_O_PATH: Final = getattr(os, "O_PATH", 0)  # Linux; descriptor-based loading is refused elsewhere
_LIBRARY_OPEN_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class NativeError(RuntimeError):
    """The native scorer rejected a model or a call (message never contains model bytes)."""


class LibraryRefused(NativeError):
    """The library failed the trust policy (module docstring); the message is the reason that is logged.

    Reasons name the violated rule only - never a path, an owner or a mode - because they reach the logs.
    """


def default_library_path() -> Path:
    """``$PAYCHECK_NATIVE_LIB`` or ``<repo>/native/build/libpaycheck_scorer.so``."""
    configured = os.environ.get(ENV_VAR)
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "native" / "build" / "libpaycheck_scorer.so"


# ---------------------------------------------------------------------------------------------------
# Trust policy (descriptor-based path walk)
# ---------------------------------------------------------------------------------------------------


def _trusted_uid(uid: int) -> bool:
    return uid == 0 or uid == os.geteuid()


def _writable_by_others(info: os.stat_result) -> bool:
    return bool(info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def _check_traversed_directory(info: os.stat_result) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise LibraryRefused("a library path component is not a directory")
    if not _trusted_uid(info.st_uid):
        raise LibraryRefused("a directory on the library path is owned by another user")
    shared_sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
    if _writable_by_others(info) and not shared_sticky:
        raise LibraryRefused("a directory on the library path is group- or world-writable")


def _check_holding_directory(info: os.stat_result, what: str) -> None:
    """The directory that holds the library or a followed link: already traversed, and no sticky exception."""
    if _writable_by_others(info):
        raise LibraryRefused(f"the directory holding the {what} is group- or world-writable")


def _open_root() -> int:
    fd = os.open("/", _O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _check_traversed_directory(os.fstat(fd))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_verified_file(directory: int, name: str, probed: os.stat_result) -> int:
    """Open the library itself relative to its verified directory and check the descriptor (step 5)."""
    if not stat.S_ISREG(probed.st_mode):
        raise LibraryRefused("library is not a regular file")
    _check_holding_directory(os.fstat(directory), "library")
    fd = os.open(name, _LIBRARY_OPEN_FLAGS, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (probed.st_dev, probed.st_ino) or not stat.S_ISREG(info.st_mode):
            raise LibraryRefused("library changed while it was being checked")
        if not _trusted_uid(info.st_uid):
            raise LibraryRefused("library is owned by another user")
        if _writable_by_others(info):
            raise LibraryRefused("library is group- or world-writable")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _walk(path: str) -> tuple[int, str]:
    pending = [part for part in reversed(path.split("/")) if part]  # a stack: pop() yields the next component
    resolved: list[str] = []
    links = 0
    current = _open_root()
    try:
        while pending:
            name = pending.pop()
            if name == ".":
                continue
            if name == "..":
                parent = os.open("..", _O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=current)
                os.close(current)
                current = parent
                _check_traversed_directory(os.fstat(current))
                if resolved:
                    resolved.pop()
                continue
            probe = os.open(name, _O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current)
            try:
                info = os.fstat(probe)
                if stat.S_ISLNK(info.st_mode):
                    links += 1
                    if links > _MAX_SYMLINKS:
                        raise LibraryRefused("too many symbolic links on the library path")
                    if not _trusted_uid(info.st_uid):
                        raise LibraryRefused("the library path follows a symbolic link owned by another user")
                    _check_holding_directory(os.fstat(current), "followed symbolic link")
                    target = os.readlink("", dir_fd=probe)  # readlinkat on the link's own O_PATH descriptor
                    if target.startswith("/"):
                        os.close(current)
                        current = -1
                        current = _open_root()
                        resolved = []
                    pending.extend(part for part in reversed(target.split("/")) if part)
                    continue
                if pending:  # an intermediate component: descend into it
                    _check_traversed_directory(info)
                    os.close(current)
                    current, probe = probe, -1
                    resolved.append(name)
                    continue
                fd = _open_verified_file(current, name, info)
                resolved.append(name)
                return fd, "/" + "/".join(resolved)
            finally:
                if probe >= 0:
                    os.close(probe)
        raise LibraryRefused("library path does not name a file")
    finally:
        if current >= 0:
            os.close(current)


def _open_library(path: str) -> tuple[int, str]:
    """``(descriptor, resolved path)`` of the library at ``path`` once every rule of the policy holds.

    The caller owns (and must close) the descriptor. Raises :class:`LibraryRefused` for every violation and
    for every failure to open a component (a missing file is reported as ``library not found``).
    """
    if not os.path.isabs(path):
        raise LibraryRefused("library path is not absolute")
    if path.endswith("/"):
        raise LibraryRefused("library path does not name a file")
    if not _O_PATH or not os.path.isdir(_PROC_FD):
        raise LibraryRefused("descriptor-based loading needs Linux (O_PATH and /proc/self/fd)")
    try:
        return _walk(path)
    except FileNotFoundError:
        raise LibraryRefused("library not found") from None
    except OSError as exc:  # EACCES, ENOTDIR, ELOOP, ...: the symbolic name only, never the path
        code = errno.errorcode.get(exc.errno or 0, "OSError")
        raise LibraryRefused(f"library path could not be opened safely ({code})") from None


_dlopen_names: set[int] = set()  # descriptor numbers already used as "/proc/self/fd/<n>" load names
_dlopen_lock = threading.Lock()


def _dlopen_descriptor(fd: int) -> ctypes.CDLL:
    """``dlopen("/proc/self/fd/<n>")`` for a descriptor number never used as a load name in this process.

    glibc keeps the name of every loaded object and returns that object for a later ``dlopen`` of the same
    name *without opening the file*, so a reused number would silently map a previously loaded library
    instead of the inode that was just checked.
    """
    with _dlopen_lock:
        number = fd
        if number in _dlopen_names:
            number = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, max(_dlopen_names) + 1)
        _dlopen_names.add(number)
        try:
            return ctypes.CDLL(f"{_PROC_FD}/{number}", mode=getattr(os, "RTLD_LOCAL", 0))
        finally:
            if number != fd:
                os.close(number)


# ---------------------------------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------------------------------


class NativeLibrary:
    """A loaded ``libpaycheck_scorer.so`` with fully declared foreign-function signatures.

    The constructor enforces the trust policy (module docstring) and raises :class:`LibraryRefused` when it
    does not hold; ``path`` is the resolved path of the file that was checked and loaded.
    """

    def __init__(self, path: Path | str) -> None:
        fd, resolved = _open_library(os.fspath(path))
        try:
            lib = _dlopen_descriptor(fd)
        finally:
            os.close(fd)
        self.path = Path(resolved)
        lib.pc_version.argtypes = []
        lib.pc_version.restype = ctypes.c_char_p
        lib.pc_model_load.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        lib.pc_model_load.restype = ctypes.c_void_p
        lib.pc_model_load_with_schema.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.pc_model_load_with_schema.restype = ctypes.c_void_p
        lib.pc_model_free.argtypes = [ctypes.c_void_p]
        lib.pc_model_free.restype = None
        lib.pc_model_predict.argtypes = [ctypes.c_void_p, _c_double_p, ctypes.c_size_t, _c_double_p, _c_double_p]
        lib.pc_model_predict.restype = ctypes.c_int
        lib.pc_model_contributions.argtypes = [ctypes.c_void_p, _c_double_p, ctypes.c_size_t, _c_double_p, _c_double_p]
        lib.pc_model_contributions.restype = ctypes.c_int
        lib.pc_model_predict_batch.argtypes = [
            ctypes.c_void_p,
            _c_double_p,
            ctypes.c_size_t,
            ctypes.c_size_t,
            _c_double_p,
        ]
        lib.pc_model_predict_batch.restype = ctypes.c_int
        lib.pc_model_num_features.argtypes = [ctypes.c_void_p]
        lib.pc_model_num_features.restype = ctypes.c_size_t
        lib.pc_model_kind.argtypes = [ctypes.c_void_p]
        lib.pc_model_kind.restype = ctypes.c_int
        version = lib.pc_version()
        self.version = version.decode("ascii", "replace") if version else ""
        if not self.version.startswith(ABI_PREFIX):
            raise NativeError("unsupported native scorer ABI version")
        self._lib = lib

    def load_model(self, text: bytes, *, feature_names: Sequence[str] | None = None,
                   n_features: int | None = None) -> NativeModel:
        """Parse ``text`` with the C++ parser, enforcing the schema names (or, failing that, the count)."""
        if not isinstance(text, bytes):
            raise TypeError("model text must be bytes")
        err = ctypes.create_string_buffer(ERROR_BUFFER_BYTES)
        if feature_names is not None:
            encoded = [name.encode("ascii") for name in feature_names]
            names = (ctypes.c_char_p * len(encoded))(*encoded)
            handle = self._lib.pc_model_load_with_schema(text, len(text), names, len(encoded), err, ERROR_BUFFER_BYTES)
            expected = len(encoded)
        elif n_features is not None:
            handle = self._lib.pc_model_load(text, len(text), n_features, err, ERROR_BUFFER_BYTES)
            expected = n_features
        else:
            raise ValueError("feature_names or n_features is required")
        if not handle:
            raise NativeError("native parser rejected the model: " + err.value.decode("ascii", "replace"))
        model = NativeModel(self, handle)
        if model.n_features != expected:  # the parser's count must match the schema passed across the ABI
            model.close()
            raise NativeError("native parser reports an unexpected feature count")
        return model


class NativeModel:
    """A model handle inside the native library. Evaluation is thread-safe; ``close`` must not race it."""

    def __init__(self, library: NativeLibrary, handle: int) -> None:
        self._library = library
        self._lib = library._lib
        self._handle: int | None = handle
        self._close_lock = threading.Lock()
        self.n_features = int(self._lib.pc_model_num_features(handle))
        self._row_type = ctypes.c_double * self.n_features
        kind = int(self._lib.pc_model_kind(handle))
        if kind not in _KINDS:
            self.close()
            raise NativeError("native scorer returned an unknown model kind")
        self.kind = _KINDS[kind]

    def _live(self) -> int:
        handle = self._handle
        if handle is None:
            raise NativeError("native model has been closed")
        return handle

    @staticmethod
    def _check(status: int) -> None:
        if status == PC_ERR_NON_FINITE:
            raise ValueError("feature values must be finite")
        if status == PC_ERR_NON_FINITE_OUTPUT:
            raise ModelOutputError(detail="native scorer produced a non-finite or out-of-range output")
        if status != PC_OK:
            raise NativeError(_STATUS_TEXT.get(status, "unknown native scorer status"))

    def _row(self, x: Sequence[float] | FloatArray) -> ctypes.Array[ctypes.c_double]:
        row = np.asarray(x, dtype=np.float64)
        if row.shape != (self.n_features,):
            raise ValueError(f"expected a feature row of shape ({self.n_features},)")
        return self._row_type.from_buffer_copy(np.ascontiguousarray(row))

    def predict(self, x: Sequence[float] | FloatArray) -> tuple[float, float]:
        """``(raw, final)`` for one row (same definition, and the same output checks, as :meth:`PyScorer.predict`)."""
        row = self._row(x)
        raw = ctypes.c_double()
        final = ctypes.c_double()
        self._check(self._lib.pc_model_predict(self._live(), row, self.n_features, ctypes.byref(raw), ctypes.byref(final)))
        return check_prediction(raw.value, final.value)

    def contributions(self, x: Sequence[float] | FloatArray) -> tuple[FloatArray, float]:
        """``(contributions, bias)`` (Saabas), as :meth:`PyScorer.contributions`."""
        row = self._row(x)
        out = self._row_type()
        bias = ctypes.c_double()
        self._check(self._lib.pc_model_contributions(self._live(), row, self.n_features, out, ctypes.byref(bias)))
        return check_contributions(np.frombuffer(out, dtype=np.float64).copy(), bias.value)

    def predict_batch(self, x: Sequence[Sequence[float]] | FloatArray) -> FloatArray:
        """Final outputs for a ``(rows, n_features)`` matrix."""
        matrix = as_feature_matrix(x, self.n_features)
        rows = matrix.shape[0]
        out = np.empty(rows, dtype=np.float64)
        if rows:
            self._check(
                self._lib.pc_model_predict_batch(
                    self._live(), matrix.ctypes.data_as(_c_double_p), rows, self.n_features,
                    out.ctypes.data_as(_c_double_p),
                )
            )
        return check_batch(out, unit_interval=True)

    def close(self) -> None:
        """Release the native handle (idempotent)."""
        with self._close_lock:
            handle, self._handle = self._handle, None
        if handle is not None:
            self._lib.pc_model_free(handle)

    def __del__(self) -> None:
        # Tests call this directly. Garbage-collection timing is not part of the contract.
        with contextlib.suppress(Exception):  # never raise from a finaliser
            self.close()


_cache: dict[str, NativeLibrary | None] = {}
_cache_lock = threading.Lock()


def load_library(path: Path | None = None) -> NativeLibrary | None:
    """Load (once per configured path) and return the native library, or ``None`` if it is unavailable or refused.

    Every refusal is logged at INFO with its reason and the Python scorer is used instead, exactly as before.
    """
    target = os.fspath(path or default_library_path())
    with _cache_lock:
        if target in _cache:
            return _cache[target]
        library: NativeLibrary | None = None
        reason = ""
        try:
            library = NativeLibrary(target)
        except LibraryRefused as exc:
            reason = str(exc)
        except (OSError, NativeError, AttributeError) as exc:
            reason = f"library could not be loaded ({type(exc).__name__})"
        if library is None:
            log.info("native scorer unavailable: %s; using the Python scorer", reason)
        _cache[target] = library
        return library
