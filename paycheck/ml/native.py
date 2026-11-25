"""ctypes binding for ``libpaycheck_scorer.so`` (the header-only C++17 PCTREE/1 scorer behind a C ABI).

Library resolution: ``PAYCHECK_NATIVE_LIB`` (environment variable; absolute path to the shared library, e.g.
``/opt/paycheck/lib/libpaycheck_scorer.so`` in the API image) if set, else ``native/build/libpaycheck_scorer.so``
in the source tree. When the library is absent, unloadable, has an unexpected ABI version or fails the file
permission check, :func:`load_library` returns ``None`` and callers fall back to the Python scorer. Whether
serving tries the native scorer at all is ``Settings.prefer_native_scorer`` (``PAYCHECK_PREFER_NATIVE_SCORER``).

Memory safety at the boundary
-----------------------------
* Every foreign function has ``argtypes``/``restype`` declared, so ctypes converts or rejects arguments
  instead of passing them through as C ``int``.
* Every buffer handed to C is allocated here, sized from the *model's* feature count (which the binding
  cross-checks against the C parser's own count), never from caller-supplied lengths. A single row is
  copied into a fixed-size ``c_double * n`` array with ``from_buffer_copy``, which itself refuses a source
  shorter than ``n`` doubles, after an explicit shape check; matrices are copied into C-contiguous float64
  arrays of exactly ``rows x n``. A short or oddly-strided caller array can never cause an out-of-bounds read.
* Finiteness is enforced by the C ABI on every call (status ``PC_ERR_NON_FINITE``, raised here as
  ``ValueError`` like the Python scorer does), so it is not re-checked in Python on the hot path.
* Non-zero status codes raise :class:`NativeError`; nothing computed under an error is returned.
* The handle is owned by :class:`NativeModel` and released exactly once (``close``/finaliser).

Loading a shared library executes its initialisers, so the file is treated like code: it must be a
regular file owned by root or the current user, not group- or world-writable, inside a directory that
is not world-writable without the sticky bit (the rule OpenSSH's ``StrictModes`` applies to
``authorized_keys``).
"""

from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import stat
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import numpy as np
import numpy.typing as npt

from paycheck.ml.pyscorer import as_feature_matrix

__all__ = [
    "ABI_PREFIX",
    "ENV_VAR",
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


class NativeError(RuntimeError):
    """The native scorer rejected a model or a call (message never contains model bytes)."""


def default_library_path() -> Path:
    """``$PAYCHECK_NATIVE_LIB`` or ``<repo>/native/build/libpaycheck_scorer.so``."""
    configured = os.environ.get(ENV_VAR)
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "native" / "build" / "libpaycheck_scorer.so"


def _check_permissions(path: Path) -> str | None:
    """Return a reason to refuse ``path``, or ``None`` if it is acceptable to load."""
    try:
        st = path.stat()
        parent = path.parent.stat()
    except OSError:
        return "library not found"
    if not stat.S_ISREG(st.st_mode):
        return "library is not a regular file"
    if st.st_uid not in (0, os.geteuid()):
        return "library is owned by another user"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return "library is group- or world-writable"
    if parent.st_mode & stat.S_IWOTH and not parent.st_mode & stat.S_ISVTX:
        return "library directory is world-writable"
    return None


class NativeLibrary:
    """A loaded ``libpaycheck_scorer.so`` with fully declared foreign-function signatures."""

    def __init__(self, path: Path) -> None:
        self.path = path
        lib = ctypes.CDLL(str(path), mode=getattr(os, "RTLD_LOCAL", 0))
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
        if model.n_features != expected:  # pragma: no cover - would indicate an ABI mismatch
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
        if kind not in _KINDS:  # pragma: no cover - defensive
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
        if status != PC_OK:
            raise NativeError(_STATUS_TEXT.get(status, "unknown native scorer status"))

    def _row(self, x: Sequence[float] | FloatArray) -> ctypes.Array[ctypes.c_double]:
        row = np.asarray(x, dtype=np.float64)
        if row.shape != (self.n_features,):
            raise ValueError(f"expected a feature row of shape ({self.n_features},)")
        return self._row_type.from_buffer_copy(np.ascontiguousarray(row))

    def predict(self, x: Sequence[float] | FloatArray) -> tuple[float, float]:
        """``(raw, final)`` for one row (same definition as :meth:`PyScorer.predict`)."""
        row = self._row(x)
        raw = ctypes.c_double()
        final = ctypes.c_double()
        self._check(self._lib.pc_model_predict(self._live(), row, self.n_features, ctypes.byref(raw), ctypes.byref(final)))
        return raw.value, final.value

    def contributions(self, x: Sequence[float] | FloatArray) -> tuple[FloatArray, float]:
        """``(contributions, bias)`` (Saabas), as :meth:`PyScorer.contributions`."""
        row = self._row(x)
        out = self._row_type()
        bias = ctypes.c_double()
        self._check(self._lib.pc_model_contributions(self._live(), row, self.n_features, out, ctypes.byref(bias)))
        return np.frombuffer(out, dtype=np.float64).copy(), bias.value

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
        return out

    def close(self) -> None:
        """Release the native handle (idempotent)."""
        with self._close_lock:
            handle, self._handle = self._handle, None
        if handle is not None:
            self._lib.pc_model_free(handle)

    def __del__(self) -> None:  # pragma: no cover - finaliser timing is interpreter-dependent
        with contextlib.suppress(Exception):  # never raise from a finaliser
            self.close()


_cache: dict[Path, NativeLibrary | None] = {}
_cache_lock = threading.Lock()


def load_library(path: Path | None = None) -> NativeLibrary | None:
    """Load (once per path) and return the native library, or ``None`` if it is unavailable or refused."""
    target = (path or default_library_path()).resolve()
    with _cache_lock:
        if target in _cache:
            return _cache[target]
        library: NativeLibrary | None = None
        reason = _check_permissions(target)
        if reason is None:
            try:
                library = NativeLibrary(target)
            except (OSError, NativeError, AttributeError) as exc:
                reason = f"library could not be loaded ({type(exc).__name__})"
        if library is None:
            log.info("native scorer unavailable: %s; using the Python scorer", reason)
        _cache[target] = library
        return library
