"""B9: the native library is loaded only through the descriptor-based trust policy of ``paycheck.ml.native``.

Covers each rule of the policy (module docstring of ``paycheck.ml.native``): group-writable and foreign-owned
directories anywhere on the path, the root-owned sticky (``/tmp``-style) exception and its limits, symbolic links
(trusted, untrusted, loops), a swap of the checked path between the checks and ``dlopen`` (the loaded inode stays
the checked one), unique ``/proc/self/fd/<n>`` load names, and the happy path with the real built library.
Refusals that happen before ``dlopen`` use a dummy file, so they run without a native build. Tests that need
another uid (``chown``) or a root-owned sticky directory run as root only.
"""

from __future__ import annotations

import ctypes
import logging
import os
import re
import shutil
import stat
import threading
from pathlib import Path

import paycheck_tests_support as support
import pytest

from paycheck.ml import native as native_module
from paycheck.ml.native import LibraryRefused, NativeLibrary

AS_ROOT = os.geteuid() == 0
needs_root = pytest.mark.skipif(not AS_ROOT, reason="needs root to create foreign-owned or root-owned sticky entries")
FOREIGN_UID = 1234
LIB = "libpaycheck_scorer.so"
GB_SMALL = support.CORPUS_DIR / "valid" / "gb_small.pctree"


def _safe_dir(path: Path, mode: int = 0o755) -> Path:
    path.mkdir(parents=True)
    path.chmod(mode)
    return path


def _dummy(directory: Path, mode: int = 0o755) -> Path:
    """A stand-in library: refusals happen before dlopen, so its content is never interpreted."""
    target = directory / LIB
    target.write_bytes(b"not an ELF object\n")
    target.chmod(mode)
    return target


def _copy_library(native_lib, directory: Path) -> Path:
    target = directory / LIB
    shutil.copy(native_lib.path, target)
    target.chmod(0o755)
    return target


def _refusal(path: Path | str) -> str:
    with pytest.raises(LibraryRefused) as info:
        NativeLibrary(path)
    return str(info.value)


@pytest.mark.native
def test_happy_path_loads_the_real_library(native_lib, tmp_path: Path) -> None:
    assert native_lib.version.startswith(native_module.ABI_PREFIX)
    assert native_lib.path.is_absolute() and not native_lib.path.is_symlink()
    # tmp_path normally sits below /tmp (root-owned, sticky, world-writable): the sticky exception, for real.
    sticky_ancestors = [p for p in tmp_path.parents if p.stat().st_uid == 0 and p.stat().st_mode & stat.S_ISVTX]
    assert all(p.stat().st_mode & stat.S_IWOTH for p in sticky_ancestors)
    copy = _copy_library(native_lib, _safe_dir(tmp_path / "safe"))
    library = NativeLibrary(copy)
    assert library.path == copy
    model = library.load_model(GB_SMALL.read_bytes(), feature_names=support.CORPUS_NAMES)
    assert model.predict([0.0, 0.0, 0.0])[0] == -0.7
    model.close()


@pytest.mark.security
def test_group_writable_directories_are_refused_anywhere_on_the_path(tmp_path: Path) -> None:
    parent = _safe_dir(tmp_path / "parent", 0o775)
    assert "group- or world-writable" in _refusal(_dummy(parent))
    ancestor = _safe_dir(tmp_path / "ancestor", 0o775)
    inner = _safe_dir(ancestor / "inner")
    assert "group- or world-writable" in _refusal(_dummy(inner))  # the old check looked at the parent only
    world = _safe_dir(tmp_path / "world", 0o777)  # world-writable without the sticky bit
    assert "group- or world-writable" in _refusal(_dummy(_safe_dir(world / "inner")))


@pytest.mark.security
def test_group_or_world_writable_library_is_refused(tmp_path: Path) -> None:
    directory = _safe_dir(tmp_path / "d")
    for mode in (0o775, 0o757, 0o777):
        assert "library is group- or world-writable" in _refusal(_dummy(directory, mode))


@pytest.mark.security
@needs_root
def test_foreign_owned_ancestor_or_library_is_refused(tmp_path: Path) -> None:
    """The review's proof of concept (a 0775 directory owned by uid 1234) and its variations."""
    poc = _safe_dir(tmp_path / "poc", 0o775)
    os.chown(poc, FOREIGN_UID, FOREIGN_UID)
    assert "owned by another user" in _refusal(_dummy(poc))
    foreign = _safe_dir(tmp_path / "foreign")  # 0755, but its owner could chmod it or swap its entries
    os.chown(foreign, FOREIGN_UID, FOREIGN_UID)
    assert "owned by another user" in _refusal(_dummy(_safe_dir(foreign / "inner")))
    library = _dummy(_safe_dir(tmp_path / "plain"))
    os.chown(library, FOREIGN_UID, FOREIGN_UID)
    assert "library is owned by another user" in _refusal(library)


@pytest.mark.security
@needs_root
def test_root_owned_sticky_directory_may_be_traversed_but_not_hold_the_library(native_lib, tmp_path: Path) -> None:
    shared = _safe_dir(tmp_path / "shared", 0o1777)  # like /tmp
    nested = _copy_library(native_lib, _safe_dir(shared / "ours"))
    assert NativeLibrary(nested).path == nested
    direct = _copy_library(native_lib, shared)
    assert "directory holding the library" in _refusal(direct)
    group_sticky = _safe_dir(tmp_path / "group-sticky", 0o1775)  # the exception is about the sticky bit
    assert NativeLibrary(_copy_library(native_lib, _safe_dir(group_sticky / "ours"))).version
    foreign_sticky = _safe_dir(tmp_path / "foreign-sticky", 0o1777)
    os.chown(foreign_sticky, FOREIGN_UID, FOREIGN_UID)  # its owner may remove any entry: no exception
    assert "owned by another user" in _refusal(_dummy(_safe_dir(foreign_sticky / "ours")))


@pytest.mark.security
def test_sticky_directory_not_owned_by_root_gets_no_exception(tmp_path: Path) -> None:
    shared = _safe_dir(tmp_path / "shared", 0o1777)
    if AS_ROOT:  # a sticky directory's owner may remove any entry, so only root's sticky directories qualify
        os.chown(shared, FOREIGN_UID, FOREIGN_UID)
        assert "owned by another user" in _refusal(_dummy(_safe_dir(shared / "ours")))
    else:  # owned by the service user itself but not root: writable by others, no exception
        assert "group- or world-writable" in _refusal(_dummy(_safe_dir(shared / "ours")))


@pytest.mark.security
def test_relative_missing_fifo_directory_and_trailing_slash_are_refused(tmp_path: Path, monkeypatch) -> None:
    directory = _safe_dir(tmp_path / "d")
    _dummy(directory)
    monkeypatch.chdir(directory)
    assert "not absolute" in _refusal(LIB)  # CWE-427: never relative to the working directory
    assert _refusal(directory / "absent.so") == "library not found"
    assert _refusal(tmp_path / "missing-dir" / LIB) == "library not found"
    fifo = directory / "fifo.so"
    os.mkfifo(fifo)
    result: list[str] = []
    worker = threading.Thread(target=lambda: result.append(_refusal(fifo)))
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive(), "opening a FIFO blocked the loader"
    assert result == ["library is not a regular file"]
    assert _refusal(directory) == "library is not a regular file"
    assert _refusal(str(directory / LIB) + "/") == "library path does not name a file"
    assert "not a directory" in _refusal(directory / LIB / "x.so")


@pytest.mark.native
def test_trusted_symbolic_links_are_resolved_and_checked(native_lib, tmp_path: Path) -> None:
    real_dir = _safe_dir(tmp_path / "releases" / "v1")
    library = _copy_library(native_lib, real_dir)
    (tmp_path / "current").symlink_to("releases/v1")  # a symlinked ancestor (relative target)
    (real_dir / "scorer.so").symlink_to(LIB)  # a symlinked file
    (tmp_path / "absolute").symlink_to(real_dir)  # an absolute target
    for path in (tmp_path / "current" / LIB, real_dir / "scorer.so", tmp_path / "absolute" / "scorer.so",
                 tmp_path / "current" / ".." / "v1" / LIB):
        assert NativeLibrary(path).path == library  # the resolved path of the inode that was checked


@pytest.mark.security
def test_untrusted_symbolic_links_are_refused(tmp_path: Path) -> None:
    library = _dummy(_safe_dir(tmp_path / "real"))
    loop = _safe_dir(tmp_path / "loop")
    (loop / "a").symlink_to("b")
    (loop / "b").symlink_to("a")
    assert _refusal(loop / "a") == "too many symbolic links on the library path"
    writable = _safe_dir(tmp_path / "writable", 0o775)
    (writable / "link.so").symlink_to(library)
    assert "group- or world-writable" in _refusal(writable / "link.so")
    if AS_ROOT:
        shared = _safe_dir(tmp_path / "shared", 0o1777)  # root-owned sticky: traversable, but links there are not followed
        (shared / "link.so").symlink_to(library)
        assert "directory holding the followed symbolic link" in _refusal(shared / "link.so")
        trusted = _safe_dir(tmp_path / "trusted")
        (trusted / "theirs.so").symlink_to(library)
        os.lchown(trusted / "theirs.so", FOREIGN_UID, FOREIGN_UID)
        assert "symbolic link owned by another user" in _refusal(trusted / "theirs.so")


@pytest.mark.native
@pytest.mark.security
def test_path_swapped_between_check_and_load_cannot_change_the_loaded_inode(native_lib, tmp_path: Path,
                                                                            monkeypatch) -> None:
    """CWE-367: the attacker replaces the checked file by a symlink to their own file right before dlopen.

    CDLL must receive /proc/self/fd/<n> for a descriptor of the *checked* inode, so the swap is irrelevant: the
    real library loads although the path now names a file that is not even an ELF object."""
    library = _copy_library(native_lib, _safe_dir(tmp_path / "safe"))
    checked = os.stat(library)
    evil = tmp_path / "evil.so"
    evil.write_bytes(b"attacker-controlled bytes, not an ELF object\n")
    evil.chmod(0o777)
    real_cdll = ctypes.CDLL
    received: list[str] = []

    def swapping_cdll(name, *args, **kwargs):
        received.append(name)
        match = re.fullmatch(r"/proc/self/fd/(\d+)", name)
        assert match is not None, "the library must be loaded through its checked descriptor"
        held = os.fstat(int(match.group(1)))
        assert (held.st_dev, held.st_ino) == (checked.st_dev, checked.st_ino)
        library.unlink()
        library.symlink_to(evil)  # the swap, after every check
        return real_cdll(name, *args, **kwargs)

    monkeypatch.setattr(native_module.ctypes, "CDLL", swapping_cdll)
    loaded = NativeLibrary(library)
    monkeypatch.undo()
    assert len(received) == 1 and library.is_symlink()
    assert loaded.version.startswith(native_module.ABI_PREFIX)  # the real library, not the evil file
    with open("/proc/self/maps") as maps:  # and the mapping is backed by the checked inode
        inodes = {line.split()[4] for line in maps if len(line.split()) >= 6}
    assert str(checked.st_ino) in inodes
    model = loaded.load_model(GB_SMALL.read_bytes(), feature_names=support.CORPUS_NAMES)
    model.close()


@pytest.mark.native
def test_descriptor_numbers_are_never_reused_as_load_names(native_lib, tmp_path: Path) -> None:
    """glibc returns an already-loaded object whose name matches without opening the file: with a reused
    /proc/self/fd/<n> name the second, different library would silently be the first one."""
    first = NativeLibrary(_copy_library(native_lib, _safe_dir(tmp_path / "a")))
    second = NativeLibrary(_copy_library(native_lib, _safe_dir(tmp_path / "b")))
    assert first._lib._handle != second._lib._handle
    assert first.path != second.path


@pytest.mark.native
def test_load_library_logs_the_reason_and_falls_back(native_lib, tmp_path: Path, caplog) -> None:
    bad = _copy_library(native_lib, _safe_dir(tmp_path / "group", 0o775))
    with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
        assert native_module.load_library(bad) is None
        assert native_module.load_library(bad) is None  # cached: refused once, logged once
    messages = [r.getMessage() for r in caplog.records if r.name == "paycheck.ml.native"]
    assert messages == ["native scorer unavailable: a directory on the library path is group- or world-writable; "
                        "using the Python scorer"]
    assert str(tmp_path) not in messages[0]
    good = _copy_library(native_lib, _safe_dir(tmp_path / "good"))
    assert native_module.load_library(good) is not None
