"""The only way yakiire reads an untrusted file, and the only way it writes a report file.

A skill folder is attacker-controlled. A file named `SKILL.md` can be a named pipe that blocks the
reader forever, a symlink to `/dev/zero` that never ends, or a sparse file that claims 20 GiB. Each
read here opens with `O_NONBLOCK | O_NOFOLLOW`, asks the descriptor (not the path) what it is,
checks the size before reading, reads at most the cap plus one byte, and insists that the bytes it
got are exactly the bytes it was told to expect. The reader and the writer are independent of
`telemetry.fileio`, which the hook owns and nothing here touches.

Callers that accept a symlink inside the folder (a `SKILL.md` that links to a sibling file) resolve
it and check containment themselves, then read the resolved path: only the last component of the
path given to a reader is checked for being a link. Standard library only.
"""

import contextlib
import errno
import os
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import ClassVar, Final, Literal

from yakiire.core.errors import YakiireError
from yakiire.core.terminal import printable

type Reason = Literal["not_regular", "symlink", "too_large", "unreadable", "changed", "not_text"]

READ_CHUNK_BYTES: Final = 1 << 20
PRIVATE_FILE_MODE: Final = 0o600
_TEMP_SUFFIX_BYTES: Final = 8

_READ_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_CREATE_FLAGS: Final = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_DESCRIPTIONS: Final[Mapping[Reason, str]] = {
    "not_regular": "not a regular file",
    "symlink": "a symbolic link, which is not followed",
    "too_large": "larger than the size limit",
    "unreadable": "cannot be read",
    "changed": "changed while it was being read",
    "not_text": "not valid UTF-8 text (or it contains a NUL byte)",
}


class UnsafeFile(YakiireError):
    """A file that was refused: it is not what the caller may read or overwrite.

    `reason` says why and `label` is the path as it may be printed (control characters shown as
    visible escapes). The constructor takes the raw path and does the escaping.
    """

    exit_code: ClassVar[int] = 2

    def __init__(self, reason: Reason, name: str) -> None:
        self.reason: Reason = reason
        self.label: str = printable(name)
        super().__init__(f"{self.label}: {_DESCRIPTIONS[reason]}")


def read_untrusted_bytes(
    path: Path | str,
    *,
    max_bytes: int,
    expect_size: int | None = None,
    expect_ino: int | None = None,
) -> bytes:
    """The whole content of the regular file `path`, which must be at most `max_bytes` long.

    With `expect_size` and `expect_ino` (what a directory listing reported) the read is
    descriptor-verified: a file that is not the one that was listed is `changed`. Raises UnsafeFile
    with reason `symlink`, `not_regular`, `too_large`, `unreadable` or `changed`.
    """
    _require_non_negative(max_bytes, "max_bytes")
    name = os.fspath(path)
    fd, info = _open_regular(name)
    try:
        if _differs(info, expect_size, expect_ino):
            raise UnsafeFile("changed", name)
        if info.st_size > max_bytes:
            raise UnsafeFile("too_large", name)
        data = _read_up_to(fd, info.st_size + 1, name)
    finally:
        os.close(fd)
    if len(data) != info.st_size:
        raise UnsafeFile("changed", name)
    return data


def read_untrusted_prefix(path: Path | str, *, n: int) -> bytes:
    """At most the first `n` bytes of the regular file `path`, however large the file is."""
    _require_non_negative(n, "n")
    name = os.fspath(path)
    fd, _ = _open_regular(name)
    try:
        return _read_up_to(fd, n, name)
    finally:
        os.close(fd)


def read_untrusted_text(path: Path | str, *, max_bytes: int) -> str:
    """`read_untrusted_bytes` decoded as strict UTF-8; a NUL byte or bad UTF-8 is `not_text`.

    A byte order mark and CRLF line ends are kept as they are: judging them is the parser's job.
    """
    name = os.fspath(path)
    data = read_untrusted_bytes(path, max_bytes=max_bytes)
    if b"\x00" in data:
        raise UnsafeFile("not_text", name)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnsafeFile("not_text", name) from exc


def write_private_file(path: Path | str, data: bytes) -> None:
    """Write `data` to `path` atomically, readable by its owner only (mode 0600).

    The bytes go to a new file in the same folder (created exclusively, fsynced), which then
    replaces `path`; a failure leaves the old file as it was and no temporary file behind. A
    destination that is a symlink, a directory or a pipe is refused with UnsafeFile. Any other
    failure (no such folder, no permission, disk full) is the OSError it is.
    """
    name = os.fspath(path)
    _refuse_unsafe_destination(name)
    temporary = Path(name).parent / f".yakiire-{secrets.token_hex(_TEMP_SUFFIX_BYTES)}.tmp"
    fd = os.open(temporary, _CREATE_FLAGS, PRIVATE_FILE_MODE)
    try:
        try:
            os.fchmod(fd, PRIVATE_FILE_MODE)  # the umask may have taken bits off at creation
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, name)
    except BaseException:
        _discard(temporary)
        raise


def _require_non_negative(value: int, label: str) -> None:
    if value < 0:
        raise ValueError(f"{label} must not be negative, got {value}")


def _open_regular(name: str) -> tuple[int, os.stat_result]:
    """An open descriptor on `name` and its fstat, only if it is a regular file (not a link)."""
    try:
        fd = os.open(name, _READ_FLAGS)
    except OSError as exc:
        reason: Reason = "symlink" if exc.errno == errno.ELOOP else "unreadable"
        raise UnsafeFile(reason, name) from exc
    try:
        info = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise UnsafeFile("unreadable", name) from exc
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise UnsafeFile("not_regular", name)
    return fd, info


def _differs(info: os.stat_result, expect_size: int | None, expect_ino: int | None) -> bool:
    return (expect_size is not None and info.st_size != expect_size) or (
        expect_ino is not None and info.st_ino != expect_ino
    )


def _read_up_to(fd: int, limit: int, name: str) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    try:
        while remaining > 0:
            chunk = os.read(fd, min(remaining, READ_CHUNK_BYTES))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise UnsafeFile("unreadable", name) from exc
    return b"".join(chunks)


def _refuse_unsafe_destination(name: str) -> None:
    try:
        info = os.lstat(name)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise UnsafeFile("symlink", name)
    if not stat.S_ISREG(info.st_mode):
        raise UnsafeFile("not_regular", name)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _discard(temporary: Path) -> None:
    """Remove the temporary file of a failed write; already gone is fine."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(temporary)
