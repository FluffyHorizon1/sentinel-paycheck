"""Binding contract of ``paycheck.ml.native`` without ``libpaycheck_scorer.so``.

The ``native`` job is the only place the real shared library is loaded. These tests run in the ordinary
Python job: a dummy file satisfies the trust policy, and a ctypes stand-in stands in for ``dlopen``. Nothing
here changes a refusal into a successful load. Reasons that are logged still name the rule only.
"""

from __future__ import annotations

import logging
import math
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path

import numpy as np
import pytest

from paycheck.ml import native as native_module
from paycheck.ml.native import LibraryRefused, NativeError, NativeLibrary, NativeModel
from paycheck.ml.pyscorer import ModelOutputError

LIB = "libpaycheck_scorer.so"


class _Symbol:
    """Stand-in for a ctypes function pointer: the binding assigns ``argtypes`` and ``restype``, then calls it."""

    def __init__(self, fn: Callable[..., object]) -> None:
        self._fn = fn
        self.argtypes: list[object] | None = None
        self.restype: object = None

    def __call__(self, *args: object, **kwargs: object) -> object:
        return self._fn(*args, **kwargs)


class Stub:
    """Scripted answers for one fake ``libpaycheck_scorer.so``."""

    def __init__(self) -> None:
        self.version: bytes | None = b"pctree/1 libpaycheck_scorer/1.1.0"
        self.n_features = 3
        self.kind = 1
        self.handle = 1
        self.reject = False
        self.err = b"parser rejected the document"
        self.predict_status = native_module.PC_OK
        self.contrib_status = native_module.PC_OK
        self.batch_status = native_module.PC_OK
        self.raw = 0.25
        self.final = 0.6
        self.contrib = (0.1, -0.2, 0.35)
        self.bias = 0.0
        self.batch_value = 0.6
        self.load_calls: list[tuple[object, ...]] = []
        self.predict_rows: list[list[float]] = []
        self.batch_shapes: list[tuple[int, int]] = []
        self.freed: list[int] = []
        self.dlopen_names: list[str] = []
        self.dlopen_inodes: list[tuple[int, int]] = []
        self.dlopen_error: OSError | None = None
        self.omit_symbols = False

    def library(self) -> object:
        def load_count(text: bytes, length: int, n_features: int, err: object, _errlen: int) -> int:
            self.load_calls.append(("count", bytes(text[:length]), n_features))
            return self._handle(err)

        def load_schema(text: bytes, length: int, names: object, n_names: int, err: object, _errlen: int) -> int:
            got = tuple(names[i] for i in range(n_names))  # type: ignore[index]
            self.load_calls.append(("schema", bytes(text[:length]), got))
            return self._handle(err)

        def predict(_handle: int, row: object, n: int, raw: object, final: object) -> int:
            self.predict_rows.append([float(row[i]) for i in range(n)])  # type: ignore[index]
            raw._obj.value = self.raw  # type: ignore[attr-defined]
            final._obj.value = self.final  # type: ignore[attr-defined]
            return self.predict_status

        def contributions(_handle: int, row: object, n: int, out: object, bias: object) -> int:
            self.predict_rows.append([float(row[i]) for i in range(n)])  # type: ignore[index]
            for i, value in enumerate(self.contrib):
                out[i] = value  # type: ignore[index]
            bias._obj.value = self.bias  # type: ignore[attr-defined]
            return self.contrib_status

        def batch(_handle: int, _x: object, rows: int, n: int, out: object) -> int:
            self.batch_shapes.append((rows, n))
            if self.batch_status == native_module.PC_OK:
                for i in range(rows):
                    out[i] = self.batch_value  # type: ignore[index]
            return self.batch_status

        def free(handle: int) -> None:
            self.freed.append(handle)

        symbols = {
            "pc_version": lambda: self.version,
            "pc_model_load": load_count,
            "pc_model_load_with_schema": load_schema,
            "pc_model_free": free,
            "pc_model_predict": predict,
            "pc_model_contributions": contributions,
            "pc_model_predict_batch": batch,
            "pc_model_num_features": lambda _handle: self.n_features,
            "pc_model_kind": lambda _handle: self.kind,
        }
        library = type("Library", (), {})()
        for name, fn in symbols.items():
            setattr(library, name, _Symbol(fn))
        return library

    def _handle(self, err: object) -> int:
        if self.reject or not self.handle:
            err.value = self.err  # type: ignore[attr-defined]
            return 0
        return self.handle


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> Stub:
    scripted = Stub()

    def cdll(name: str, mode: int = 0) -> object:
        del mode
        scripted.dlopen_names.append(name)
        if scripted.dlopen_error is not None:
            raise scripted.dlopen_error
        number = int(name.rsplit("/", 1)[1])
        info = os.fstat(number)
        scripted.dlopen_inodes.append((info.st_dev, info.st_ino))
        if scripted.omit_symbols:
            return object()
        return scripted.library()

    monkeypatch.setattr(native_module.ctypes, "CDLL", cdll)
    return scripted


@pytest.fixture(autouse=True)
def _clear_loader_cache() -> Iterator[None]:
    native_module._cache.clear()
    yield
    native_module._cache.clear()


def _safe_dir(path: Path, mode: int = 0o755) -> Path:
    path.mkdir(parents=True)
    path.chmod(mode)
    return path


def _dummy(directory: Path, mode: int = 0o755) -> Path:
    target = directory / LIB
    target.write_bytes(b"not an ELF object\n")
    target.chmod(mode)
    return target


def _refusal(path: Path | str) -> str:
    with pytest.raises(LibraryRefused) as info:
        NativeLibrary(path)
    return str(info.value)


def _messages(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.name == "paycheck.ml.native"]


def _stat(mode: int, uid: int) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, uid, uid, 0, 0, 0, 0))


def _fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _load(path: Path, stub: Stub) -> NativeLibrary:
    library = NativeLibrary(path)
    assert library.version.startswith(native_module.ABI_PREFIX)
    assert stub.dlopen_names and stub.dlopen_names[-1].startswith("/proc/self/fd/")
    info = path.stat()
    assert stub.dlopen_inodes[-1] == (info.st_dev, info.st_ino)
    return library


@pytest.mark.security
def test_missing_library_and_bad_env_override_fall_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.delenv(native_module.ENV_VAR, raising=False)
    assert native_module.default_library_path() == (
        Path(native_module.__file__).resolve().parents[2] / "native" / "build" / LIB
    )
    missing = tmp_path / "absent" / LIB
    monkeypatch.setenv(native_module.ENV_VAR, str(missing))
    assert native_module.default_library_path() == missing
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library() is None
        assert native_module.load_library() is None  # cached: one refusal, one log line
    messages = _messages(caplog)
    assert messages == ["native scorer unavailable: library not found; using the Python scorer"]
    assert str(tmp_path) not in messages[0]
    assert _refusal(missing) == "library not found"

    caplog.clear()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(native_module.ENV_VAR, LIB)  # CWE-427: relative to the working directory
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library() is None
    assert "not absolute" in _messages(caplog)[0]
    assert LIB not in _messages(caplog)[0].split("unavailable: ", 1)[1].split(";", 1)[0]

    # A string keeps the trailing slash; Path() would normalise it away before the check.
    assert _refusal(str(tmp_path) + "/") == "library path does not name a file"
    plain_dir = _safe_dir(tmp_path / "dir")
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(plain_dir) is None
    assert "not a regular file" in _messages(caplog)[-1]
    assert str(plain_dir) not in _messages(caplog)[-1]
    directory = _safe_dir(tmp_path / "open", 0o777)
    assert "group- or world-writable" in _refusal(_dummy(_safe_dir(directory / "inner")))
    writable = _dummy(_safe_dir(tmp_path / "plain"), 0o666)
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(writable) is None
    assert "library is group- or world-writable" in _messages(caplog)[-1]
    assert str(writable) not in _messages(caplog)[-1]


@pytest.mark.security
@pytest.mark.parametrize("version", [b"pctree/2 ", b"PCTREE/1 ", b"pctree/1", b"pctree/10 ", b"", None])
def test_abi_mismatch_is_refused_and_falls_back(tmp_path: Path, stub: Stub, caplog: pytest.LogCaptureFixture,
                                                version: bytes | None) -> None:
    stub.version = version
    path = _dummy(_safe_dir(tmp_path / "d"))
    with pytest.raises(NativeError, match="unsupported native scorer ABI"):
        NativeLibrary(path)
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(path) is None
    message = _messages(caplog)[0]
    assert "NativeError" in message and str(path) not in message


@pytest.mark.security
def test_odd_but_prefixed_version_is_accepted_and_non_ascii_is_replaced(tmp_path: Path, stub: Stub) -> None:
    stub.version = b"pctree/1 \xff"
    library = _load(_dummy(_safe_dir(tmp_path / "d")), stub)
    assert library.version.startswith(native_module.ABI_PREFIX)
    assert "\ufffd" in library.version


@pytest.mark.security
def test_missing_symbol_falls_back(tmp_path: Path, stub: Stub, caplog: pytest.LogCaptureFixture) -> None:
    stub.omit_symbols = True
    path = _dummy(_safe_dir(tmp_path / "d"))
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(path) is None
    message = _messages(caplog)[0]
    assert "AttributeError" in message and str(path) not in message


@pytest.mark.security
def test_dlopen_oserror_falls_back(tmp_path: Path, stub: Stub, caplog: pytest.LogCaptureFixture) -> None:
    stub.dlopen_error = OSError("dlopen failed")
    path = _dummy(_safe_dir(tmp_path / "d"))
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(path) is None
    message = _messages(caplog)[0]
    assert "OSError" in message and str(path) not in message and "dlopen failed" not in message


@pytest.mark.security
def test_unreadable_library_is_an_oserror_refusal(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root ignores mode 000")
    path = _dummy(_safe_dir(tmp_path / "d"), 0o000)
    assert _refusal(path) == "library path could not be opened safely (EACCES)"


@pytest.mark.security
def test_library_replaced_between_probe_and_open_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = _safe_dir(tmp_path / "d")
    path = _dummy(directory)
    real_open = os.open

    def open_and_replace(name: str, flags: int, *args: object, **kwargs: object) -> int:
        dir_fd = kwargs.get("dir_fd")
        if name == path.name and isinstance(dir_fd, int) and flags == native_module._LIBRARY_OPEN_FLAGS:
            os.unlink(name, dir_fd=dir_fd)
            created = real_open(name, os.O_CREAT | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
            os.write(created, b"replaced\n")
            os.close(created)
        return real_open(name, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(native_module.os, "open", open_and_replace)
    assert _refusal(path) == "library changed while it was being checked"


@pytest.mark.security
def test_foreign_owned_library_is_refused_without_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _dummy(_safe_dir(tmp_path / "d"))
    target = path.stat()
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
            fields = list(info)
            fields[4] = 1234
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(native_module.os, "fstat", fstat)
    assert _refusal(path) == "library is owned by another user"


@pytest.mark.security
def test_directory_rules_refuse_foreign_owners_and_writable_holders() -> None:
    with pytest.raises(LibraryRefused, match="owned by another user"):
        native_module._check_traversed_directory(_stat(stat.S_IFDIR | 0o755, 1234))
    with pytest.raises(LibraryRefused, match="group- or world-writable"):
        native_module._check_traversed_directory(_stat(stat.S_IFDIR | 0o777, 0))  # root, but not sticky
    native_module._check_traversed_directory(_stat(stat.S_IFDIR | 0o1777, 0))  # /tmp-style: traversable
    if os.geteuid() != 0:
        with pytest.raises(LibraryRefused, match="group- or world-writable"):
            native_module._check_traversed_directory(_stat(stat.S_IFDIR | 0o1777, os.geteuid()))
    for what in ("library", "followed symbolic link"):
        with pytest.raises(LibraryRefused, match=f"holding the {what}"):
            native_module._check_holding_directory(_stat(stat.S_IFDIR | 0o1777, 0), what)


@pytest.mark.security
def test_descriptor_loading_needs_linux(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _dummy(_safe_dir(tmp_path / "d"))
    monkeypatch.setattr(native_module, "_O_PATH", 0)
    assert "needs Linux" in _refusal(path)
    monkeypatch.undo()
    monkeypatch.setattr(native_module, "_O_PATH", os.O_PATH)
    real_isdir = os.path.isdir

    def isdir(candidate: str) -> bool:
        if candidate == native_module._PROC_FD:
            return False
        return real_isdir(candidate)

    monkeypatch.setattr(native_module.os.path, "isdir", isdir)
    assert "needs Linux" in _refusal(path)


@pytest.mark.security
def test_root_rejection_closes_the_descriptor(monkeypatch: pytest.MonkeyPatch) -> None:
    real = native_module._check_traversed_directory
    root = os.stat("/")

    def check(info: os.stat_result) -> None:
        if (info.st_dev, info.st_ino) == (root.st_dev, root.st_ino):
            raise LibraryRefused("a library path component is not a directory")
        real(info)

    monkeypatch.setattr(native_module, "_check_traversed_directory", check)
    before = _fd_count()
    with pytest.raises(LibraryRefused, match="not a directory"):
        native_module._open_library("/tmp/not-consulted.so")
    assert _fd_count() == before


@pytest.mark.security
def test_symlink_that_resolves_to_no_file_is_refused(tmp_path: Path) -> None:
    directory = _safe_dir(tmp_path / "d")
    (directory / "to-root.so").symlink_to("/")
    (directory / "to-dot.so").symlink_to(".")
    assert _refusal(directory / "to-root.so") == "library path does not name a file"
    assert _refusal(directory / "to-dot.so") == "library path does not name a file"


@pytest.mark.security
def test_foreign_owned_symlink_is_refused_without_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = _safe_dir(tmp_path / "d")
    target = _dummy(directory)
    link = directory / "alias.so"
    link.symlink_to(target.name)
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if stat.S_ISLNK(info.st_mode):
            fields = list(info)
            fields[4] = 1234
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(native_module.os, "fstat", fstat)
    assert "symbolic link owned by another user" in _refusal(link)


def test_env_override_loads_that_file_and_caches_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stub: Stub,
                                                    caplog: pytest.LogCaptureFixture) -> None:
    path = _dummy(_safe_dir(tmp_path / "opt"))
    monkeypatch.setenv(native_module.ENV_VAR, str(path))
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        loaded = native_module.load_library()
        again = native_module.load_library()
    assert loaded is again and loaded is not None
    assert loaded.path == path
    assert len(stub.dlopen_names) == 1  # the second call is the cache, not another dlopen
    assert _messages(caplog) == []


def test_stub_scores_and_dispatches_schema_or_count(tmp_path: Path, stub: Stub) -> None:
    library = _load(_dummy(_safe_dir(tmp_path / "d")), stub)
    declared = library._lib.pc_model_predict
    assert declared.argtypes and declared.restype is not None
    text = b"PCTREE synthetic\n"
    by_name = library.load_model(text, feature_names=("f0", "f1", "f2"))
    assert by_name.kind == "gb" and by_name.n_features == 3
    assert stub.load_calls[-1][0] == "schema"
    assert stub.load_calls[-1][1] == text
    assert stub.load_calls[-1][2] == (b"f0", b"f1", b"f2")
    flipped = np.array([3.0, -1.5, 0.25])[::-1]  # [0.25, -1.5, 3.0], not C-contiguous
    assert by_name.predict(flipped) == (0.25, 0.6)
    assert stub.predict_rows[-1] == [0.25, -1.5, 3.0]
    values, bias = by_name.contributions([1.0, 2.0, 3.0])
    assert values.tolist() == [0.1, -0.2, 0.35] and bias == 0.0
    assert by_name.predict_batch(np.zeros((0, 3))).shape == (0,)
    assert stub.batch_shapes == []
    matrix = np.arange(6, dtype=np.float64).reshape(2, 3)
    assert by_name.predict_batch(matrix).tolist() == [0.6, 0.6]
    assert stub.batch_shapes == [(2, 3)]
    noncontiguous = np.zeros((3, 6), dtype=np.float64)[:, ::2]
    assert by_name.predict_batch(noncontiguous).tolist() == [0.6, 0.6, 0.6]
    assert by_name.predict(noncontiguous[0]) == (0.25, 0.6)

    by_count = library.load_model(text, n_features=3)
    assert stub.load_calls[-1][0] == "count" and stub.load_calls[-1][2] == 3
    by_count.close()
    by_name.close()
    by_name.close()
    assert stub.freed == [stub.handle, stub.handle]


def test_dot_and_parent_components_resolve_to_the_checked_file(tmp_path: Path, stub: Stub) -> None:
    directory = _safe_dir(tmp_path / "rel")
    _safe_dir(directory / "sub")
    path = _dummy(directory)
    via_dot = NativeLibrary(directory / "." / LIB)
    via_parent = NativeLibrary(directory / "sub" / ".." / LIB)
    link = _safe_dir(tmp_path / "links") / "alias.so"
    link.symlink_to(path)
    via_link = NativeLibrary(link)
    for loaded in (via_dot, via_parent, via_link):
        assert os.path.samefile(loaded.path, path)
        assert "." not in loaded.path.parts and ".." not in loaded.path.parts
        assert loaded.path.name == LIB
    assert all(inode == (path.stat().st_dev, path.stat().st_ino) for inode in stub.dlopen_inodes)


def test_a_reused_descriptor_number_is_not_used_as_the_load_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _dummy(_safe_dir(tmp_path / "d"))
    inode = (path.stat().st_dev, path.stat().st_ino)
    seen: list[int] = []

    def cdll(name: str, mode: int = 0) -> object:
        del mode
        number = int(name.rsplit("/", 1)[1])
        seen.append(number)
        assert os.path.samefile(f"/proc/self/fd/{number}", path)
        assert inode == (os.fstat(number).st_dev, os.fstat(number).st_ino)
        return object()

    monkeypatch.setattr(native_module.ctypes, "CDLL", cdll)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        native_module._dlopen_names.discard(fd)
        native_module._dlopen_descriptor(fd)
        assert seen == [fd]
        native_module._dlopen_names.add(fd)
        native_module._dlopen_descriptor(fd)
        assert seen[1] != fd
        with pytest.raises(OSError):
            os.fstat(seen[1])  # the duplicate is closed; the caller's descriptor stays open
        os.fstat(fd)
    finally:
        os.close(fd)


@pytest.mark.security
def test_rejected_model_text_is_not_echoed(tmp_path: Path, stub: Stub) -> None:
    stub.reject = True
    stub.err = b"bad \xff schema"
    library = _load(_dummy(_safe_dir(tmp_path / "d")), stub)
    with pytest.raises(NativeError, match=r"bad \ufffd schema") as info:
        library.load_model(b"SECRET_MODEL_BYTES", feature_names=("f0", "f1", "f2"))
    assert "SECRET_MODEL_BYTES" not in str(info.value)
    with pytest.raises(TypeError, match="bytes"):
        library.load_model("nope", feature_names=("f0", "f1", "f2"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="feature_names or n_features"):
        library.load_model(b"PCTREE")


@pytest.mark.security
@pytest.mark.parametrize(
    ("status", "exc", "match"),
    [
        (native_module.PC_ERR_NON_FINITE, ValueError, "finite"),
        (native_module.PC_ERR_NON_FINITE_OUTPUT, ModelOutputError, "non-finite or out-of-range"),
        (-1, NativeError, "NULL"),
        (-2, NativeError, "invalid model handle"),
        (-3, NativeError, "feature count mismatch"),
        (-5, NativeError, "internal native scorer error"),
        (-9, NativeError, "unknown native scorer status"),
    ],
)
def test_predict_status_fails_closed(tmp_path: Path, stub: Stub, status: int, exc: type[BaseException], match: str) -> None:
    stub.predict_status = status
    stub.raw = math.nan
    stub.final = 1.0
    model = _load(_dummy(_safe_dir(tmp_path / "d")), stub).load_model(b"PCTREE", feature_names=("f0", "f1", "f2"))
    with pytest.raises(exc) as info:
        model.predict([0.0, 0.0, 0.0])
    text = info.value.detail if isinstance(info.value, ModelOutputError) else str(info.value)
    assert text is not None and match in text
    assert "nan" not in str(info.value).lower()
    model.close()


@pytest.mark.security
def test_successful_status_with_a_bad_output_still_fails_closed(tmp_path: Path, stub: Stub) -> None:
    library = _load(_dummy(_safe_dir(tmp_path / "d")), stub)
    model = library.load_model(b"PCTREE", n_features=3)
    stub.raw, stub.final = math.inf, 1.0
    with pytest.raises(ModelOutputError):
        model.predict([0.0, 0.0, 0.0])
    stub.raw, stub.final = 0.0, 1.5
    with pytest.raises(ModelOutputError):
        model.predict([0.0, 0.0, 0.0])
    stub.contrib = (0.0, 0.0, math.nan)
    with pytest.raises(ModelOutputError):
        model.contributions([0.0, 0.0, 0.0])
    stub.contrib_status = native_module.PC_ERR_NON_FINITE
    with pytest.raises(ValueError, match="finite"):
        model.contributions([0.0, math.inf, 0.0])
    stub.batch_value = math.nan
    with pytest.raises(ModelOutputError):
        model.predict_batch(np.zeros((2, 3)))
    stub.batch_status = native_module.PC_ERR_NON_FINITE_OUTPUT
    stub.batch_value = 0.5
    with pytest.raises(ModelOutputError):
        model.predict_batch([[0.0, 0.0, 0.0]])
    with pytest.raises(ValueError, match="shape"):
        model.predict([0.0, 0.0])
    with pytest.raises(ValueError, match="finite"):
        model.predict_batch([[0.0, 0.0, math.nan]])
    model.close()


@pytest.mark.security
def test_feature_count_mismatch_and_unknown_kind_release_the_handle(tmp_path: Path, stub: Stub) -> None:
    library = _load(_dummy(_safe_dir(tmp_path / "d")), stub)
    stub.n_features = 4
    with pytest.raises(NativeError, match="unexpected feature count"):
        library.load_model(b"PCTREE", feature_names=("f0", "f1", "f2"))
    assert stub.freed == [stub.handle]
    stub.n_features = 3
    stub.kind = 9
    stub.freed.clear()
    with pytest.raises(NativeError, match="unknown model kind"):
        library.load_model(b"PCTREE", n_features=3)
    assert stub.freed == [stub.handle]


@pytest.mark.security
def test_closed_model_and_finaliser_fail_closed(tmp_path: Path, stub: Stub) -> None:
    model = _load(_dummy(_safe_dir(tmp_path / "d")), stub).load_model(b"PCTREE", n_features=3)
    model.close()
    for method in (NativeModel.predict, NativeModel.contributions):
        with pytest.raises(NativeError, match="closed"):
            method(model, [0.0, 0.0, 0.0])
    with pytest.raises(NativeError, match="closed"):
        NativeModel.predict_batch(model, np.zeros((1, 3)))
    assert stub.freed == [stub.handle]
    calls = 0

    def broken() -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("close failed")

    model.close = broken  # type: ignore[method-assign]
    del model  # last reference: CPython runs __del__, which must swallow close's error
    assert calls == 1
