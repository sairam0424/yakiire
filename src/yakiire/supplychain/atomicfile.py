"""The atomic writer of files that a team may share: mode 0666 minus the umask, so 0644 usually.

`core.safeio.write_private_file` is frozen and has no mode parameter: it always writes 0600, which
suits a report or a ledger mirror but not `skills.lock`, a file that lives in a repository and that
other users and tools read. This writer is its sibling for that case (S12 5.7): the bytes go to a
new file in the same folder created with mode 0666 so the process umask decides, are fsynced, then
replace the destination with `os.replace`, and the folder is fsynced so the rename itself is
durable. A destination that is a symlink or not a regular file is refused; a failure before the
replace leaves the old file as it was and no temporary file behind. Standard library only.
"""

import contextlib
import os
import secrets
import stat
from pathlib import Path
from typing import Final

from yakiire.core.safeio import UnsafeFile

__all__ = ["SHARED_FILE_MODE", "write_shared_file"]

SHARED_FILE_MODE: Final = 0o666
_TEMP_SUFFIX_BYTES: Final = 8
_CREATE_FLAGS: Final = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FOLDER_FLAGS: Final = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)


def write_shared_file(path: Path | str, data: bytes) -> None:
    """Write `data` to `path` atomically; the mode is 0666 with the umask applied.

    Raises UnsafeFile for a destination that is a symlink, a folder or a pipe; any other failure
    (no such folder, no permission, disk full, a failed fsync) is the OSError it is. A failure
    before the replace leaves the old file and no temporary file; a failure of the final folder
    fsync is raised although the new file is already in place, because its durability is unproven.
    """
    name = os.fspath(path)
    _refuse_unsafe_destination(name)
    folder = Path(name).parent
    temporary = folder / f".yakiire-{secrets.token_hex(_TEMP_SUFFIX_BYTES)}.tmp"
    fd = os.open(temporary, _CREATE_FLAGS, SHARED_FILE_MODE)
    try:
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, name)
    except BaseException:
        _discard(temporary)
        raise
    _sync_folder(folder)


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


def _sync_folder(folder: Path) -> None:
    fd = os.open(folder, _FOLDER_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _discard(temporary: Path) -> None:
    """Remove the temporary file of a failed write; already gone is fine."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(temporary)
