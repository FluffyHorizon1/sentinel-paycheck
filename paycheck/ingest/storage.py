"""Quarantine storage for uploaded artefacts, sandbox page previews and payment files.

Controls (threats T26, T39 and CWE-22/59/377):

* **Server-generated names only.** A stored file is named by the lower-case hex SHA-256 of its content
  (``^[0-9a-f]{64}$``, re-checked on every access); client file names and MIME types are never used, so path
  traversal through a name is impossible (C52). Identical uploads dedupe onto one file (content addressing).
* **Atomic, exclusive creation.** Content is written to a fresh temporary file opened with
  ``O_CREAT | O_EXCL | O_NOFOLLOW`` and mode ``0600``, fsynced, then published with ``link()`` - which fails if the
  final name exists - so a crash never leaves a truncated file under a content-addressed name, a concurrent upload
  of the same bytes is detected, and a planted symlink is never followed or overwritten.
* **Private directories.** Directories are created ``0700``; an existing directory that is a symlink, not a
  directory, not owned by this process's uid or writable by group/others is refused (fail closed).
* **Verify on read.** Reads use ``O_NOFOLLOW``, are bounded, and re-hash the content: a file altered at rest
  raises :class:`~paycheck.errors.IntegrityFailure` instead of being parsed or served.

The raw PDF is never served to browsers (T26/C37); only sandbox-rendered PNG previews are, and only through the
invoice they belong to: ``pages/<document sha256>/<n>.redacted.png`` by default and ``<n>.png`` (unredacted) inside an
audited reveal window. Both are rendered *inside* the sandbox; this module stores and returns their bytes and never
decodes an image (control C44: no hostile-content decoder in the process that holds the key ring).
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from paycheck.errors import ConfigurationError, IntegrityFailure, NotFound

NAME_RE = re.compile(r"^[0-9a-f]{64}$")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_OPEN_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` (and parents) with mode 0700, or verify an existing directory is private to this uid."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ConfigurationError(detail=f"storage path {path.name} is not a real directory")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise ConfigurationError(detail=f"storage directory {path.name} is owned by another user")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def _check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise ValueError("storage names are lower-case hex SHA-256 digests")
    return name


def _write_new(directory: Path, final_name: str, data: bytes) -> bool:
    """Atomically create ``directory/final_name``; ``False`` if it already exists (content left untouched)."""
    temp = directory / f".tmp-{secrets.token_hex(16)}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN_FLAGS, 0o600)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(temp, directory / final_name)
        except FileExistsError:
            return False
        dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)


def _read_bounded(path: Path, limit: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | _OPEN_FLAGS)
    except FileNotFoundError as exc:
        raise NotFound(detail="stored file missing") from exc
    except OSError as exc:  # ELOOP: a symlink was planted in place of the file
        raise IntegrityFailure(detail=f"stored file could not be opened safely ({exc.errno})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise IntegrityFailure(detail="stored file is not a regular file within the size bound")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > limit:
            raise IntegrityFailure(detail="stored file grew beyond its size bound")
        return data
    finally:
        os.close(fd)


@dataclass(frozen=True)
class StoredBlob:
    sha256: str
    created: bool  # False: identical content was already stored (dedupe)


class ContentStore:
    """A flat, content-addressed directory of private files (quarantine, exports)."""

    def __init__(self, directory: Path, *, max_bytes: int) -> None:
        self.directory = directory
        self.max_bytes = max_bytes

    def _dir(self) -> Path:
        return ensure_private_dir(self.directory)

    def put(self, data: bytes) -> StoredBlob:
        if not data or len(data) > self.max_bytes:
            raise ValueError("content outside the storage size bound")
        name = sha256_hex(data)
        directory = self._dir()
        created = _write_new(directory, name, data)
        if not created:
            self.get(name)  # verifies the existing content really has this digest (fail closed on tampering)
        return StoredBlob(sha256=name, created=created)

    def get(self, name: str) -> bytes:
        _check_name(name)
        data = _read_bounded(self._dir() / name, self.max_bytes)
        if not hmac.compare_digest(sha256_hex(data), name):
            raise IntegrityFailure(detail="stored file content does not match its digest")
        return data

    def get_named(self, name: str, *, expected_sha256: str) -> bytes:
        """Read a file stored under an arbitrary hex name and verify it against ``expected_sha256``."""
        _check_name(name)
        data = _read_bounded(self._dir() / name, self.max_bytes)
        if not hmac.compare_digest(sha256_hex(data), expected_sha256):
            raise IntegrityFailure(detail="stored file content does not match its recorded digest")
        return data

    def put_named(self, name: str, data: bytes) -> bool:
        """Store under a caller-chosen hex name (exports: named by file SHA-256); ``False`` if it exists."""
        _check_name(name)
        return _write_new(self._dir(), name, data)

    def exists(self, name: str) -> bool:
        _check_name(name)
        return (self.directory / name).is_file()

    def delete(self, name: str) -> bool:
        _check_name(name)
        try:
            os.unlink(self.directory / name)
        except FileNotFoundError:
            return False
        return True


class PageStore:
    """Sandbox-rendered PNG previews of a document, 0-based page index ``n``:

    * ``<pages_dir>/<document sha256>/<n>.png`` - the page as rendered;
    * ``<pages_dir>/<document sha256>/<n>.redacted.png`` - the same page with every confidential region blacked out,
      also rendered inside the sandbox (``DocumentAnalysis.redacted_page_images``). The default view serves only
      these; a document without them has no redacted preview, and :meth:`load_redacted` fails closed.
    """

    MAX_PAGE_BYTES = 2 * 1024 * 1024
    REDACTED_SUFFIX = ".redacted.png"

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _check_images(self, images: tuple[bytes, ...]) -> None:
        for image in images:
            if not image.startswith(PNG_SIGNATURE) or len(image) > self.MAX_PAGE_BYTES:
                raise IntegrityFailure(detail="page preview is not a bounded PNG")

    def save(self, document_sha256: str, images: tuple[bytes, ...], *, redacted: tuple[bytes, ...] = ()) -> int:
        """Store the previews and, when the sandbox supplied them, one redacted preview per page.

        Exclusive creation: an existing file is kept (dedupe), so the first analysis of a document wins, while a
        document stored before redacted previews existed gains them when it is analysed again. Everything is checked
        before anything is written; a redacted set that does not have one preview per page is an
        :class:`~paycheck.errors.IntegrityFailure` (the analysis fails as ``bad_preview``).
        """
        _check_name(document_sha256)
        if redacted and len(redacted) != len(images):
            raise IntegrityFailure(detail="redacted previews do not match the pages one to one")
        self._check_images(images)
        self._check_images(redacted)
        folder = ensure_private_dir(ensure_private_dir(self.directory) / document_sha256)
        written = 0
        for index, image in enumerate(images):
            written += int(_write_new(folder, f"{index}.png", image))
        for index, image in enumerate(redacted):
            written += int(_write_new(folder, f"{index}{self.REDACTED_SUFFIX}", image))
        return written

    def load(self, document_sha256: str, page: int) -> bytes:
        _check_name(document_sha256)
        if not 0 <= page < 1000:
            raise NotFound()
        data = _read_bounded(self.directory / document_sha256 / f"{page}.png", self.MAX_PAGE_BYTES)
        if not data.startswith(PNG_SIGNATURE):
            raise IntegrityFailure(detail="stored page preview is not a PNG")
        return data

    def load_redacted(self, document_sha256: str, page: int) -> bytes:
        """The stored redacted preview of ``page``. Missing (e.g. a document analysed before the sandbox rendered
        redacted previews) is :class:`~paycheck.errors.NotFound` - never a fallback to the unredacted page."""
        _check_name(document_sha256)
        if not 0 <= page < 1000:
            raise NotFound()
        try:
            data = _read_bounded(self.directory / document_sha256 / f"{page}{self.REDACTED_SUFFIX}", self.MAX_PAGE_BYTES)
        except NotFound as exc:
            raise NotFound("The redacted page preview is unavailable.", detail="no stored redacted preview") from exc
        if not data.startswith(PNG_SIGNATURE):
            raise IntegrityFailure(detail="stored redacted preview is not a PNG")
        return data

    def delete(self, document_sha256: str) -> bool:
        _check_name(document_sha256)
        folder = self.directory / document_sha256
        if not folder.exists():
            return False
        if folder.is_symlink() or not folder.is_dir():
            raise IntegrityFailure(detail="page preview folder is not a real directory")
        shutil.rmtree(folder)
        return True
