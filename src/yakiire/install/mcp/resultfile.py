"""The result file of `mcp call`: private, written once, never over something that is there.

The default place is `<state_dir>/runs/mcp/<ulid>.json`. For a path of that shape every missing
folder from the state folder down is made `0700` and forced to `0700` with a descriptor-based
chmod (the umask cannot widen it), an existing `runs` or `runs/mcp` that is wider is tightened,
and a link in either place is refused (`E_PATH_ESCAPE`, reason `run_dir_symlink`), so a result can
never be steered out of the state folder. The folders above `runs` that already exist are left as
they are.

For a path the caller chose (`--output`) the parent folder must already exist and nothing may be
at the path: a file, a folder, a FIFO and a link (even a dangling one) are refused with the
existing bytes and link target untouched. The target is never opened for reading, and the create
is `O_CREAT | O_EXCL | O_NOFOLLOW`, so a path that appears between the check and the create is
refused too, and a FIFO can never block the command.

A failure while writing (a full disk, a write error) removes the partial file and re-raises the
operating-system error: that error holds a path and no result bytes, and the caller maps it. The
`create_only=False` form replaces an existing regular file through a same-folder temporary file
and `os.replace`, so a reader sees the old file or the new one and never half of either.
"""

import contextlib
import errno
import hashlib
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.ids import is_ulid
from yakiire.install.errors import InstallError, install_error

__all__ = [
    "RESULT_FILE_MODE",
    "RUN_DIR_MODE",
    "WrittenResult",
    "default_result_path",
    "write_result",
]

RUN_DIR_MODE: Final = 0o700
RESULT_FILE_MODE: Final = 0o600
RUNS_DIR_NAME: Final = "runs"
MCP_DIR_NAME: Final = "mcp"
RESULT_SUFFIX: Final = ".json"
TEMP_TOKEN_BYTES: Final = 8
DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True, slots=True)
class WrittenResult:
    path: Path
    size_bytes: int
    sha256: str


def default_result_path(state_dir: Path, ulid: str) -> Path:
    """`<state_dir>/runs/mcp/<ulid>.json`; `ulid` must be a ULID (it is a file name)."""
    if not is_ulid(ulid):
        raise ValueError("the result file name must be a ULID")
    return state_dir / RUNS_DIR_NAME / MCP_DIR_NAME / f"{ulid}{RESULT_SUFFIX}"


def write_result(path: Path, data: bytes, *, create_only: bool = True) -> WrittenResult:
    """Write `data` to `path` (mode 0600, fsynced) and say what was written.

    A refusal is `E_GATEWAY_BAD_ARGS` (`output_parent_missing`, `output_exists`,
    `output_symlink`) or `E_PATH_ESCAPE` (`run_dir_symlink`, `run_dir_not_directory`,
    `run_dir_unsafe`); both leave everything as it was.
    """
    if _is_default_path(path):
        _prepare_run_dir(path.parent)
    else:
        _require_parent(path)
    _check_target(path, allow_regular=not create_only)
    size = _create_exclusive(path, data) if create_only else _replace_through_temp(path, data)
    return WrittenResult(path=path, size_bytes=size, sha256=hashlib.sha256(data).hexdigest())


def _is_default_path(path: Path) -> bool:
    run_dir = path.parent
    return (
        path.suffix == RESULT_SUFFIX
        and is_ulid(path.stem)
        and run_dir.name == MCP_DIR_NAME
        and run_dir.parent.name == RUNS_DIR_NAME
    )


def _bad_args(reason: str, message: str) -> InstallError:
    return install_error("E_GATEWAY_BAD_ARGS", message, {"reason": reason})


def _escape(reason: str, message: str) -> InstallError:
    return install_error("E_PATH_ESCAPE", message, {"reason": reason})


def _prepare_run_dir(run_dir: Path) -> None:
    runs = run_dir.parent
    missing: list[Path] = []
    current = runs.parent
    while not os.path.lexists(current) and current.parent != current:
        missing.append(current)
        current = current.parent
    for directory in (*reversed(missing), runs, run_dir):
        _ensure_private_dir(directory)


def _ensure_private_dir(directory: Path) -> None:
    with contextlib.suppress(FileExistsError):
        os.mkdir(directory, RUN_DIR_MODE)
    info = os.lstat(directory)
    if stat.S_ISLNK(info.st_mode):
        raise _escape("run_dir_symlink", "a result folder is a symbolic link: it was not used")
    if not stat.S_ISDIR(info.st_mode):
        raise _escape("run_dir_not_directory", "a result folder is not a folder: it was not used")
    try:
        descriptor = os.open(directory, DIR_FLAGS)
    except OSError:
        raise _escape("run_dir_unsafe", "a result folder changed while it was opened") from None
    try:
        os.fchmod(descriptor, RUN_DIR_MODE)
    finally:
        os.close(descriptor)


def _require_parent(path: Path) -> None:
    try:
        is_folder = stat.S_ISDIR(os.stat(path.parent).st_mode)
    except OSError:
        is_folder = False
    if not is_folder:
        raise _bad_args(
            "output_parent_missing", "the folder of the output file does not exist: create it first"
        )


def _check_target(path: Path, *, allow_regular: bool) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise _bad_args("output_symlink", "the output path is a symbolic link: it was not used")
    if allow_regular and stat.S_ISREG(info.st_mode):
        return
    raise _bad_args("output_exists", "the output path already exists: choose a path that is free")


def _create_exclusive(path: Path, data: bytes) -> int:
    try:
        descriptor = os.open(path, CREATE_FLAGS, RESULT_FILE_MODE)
    except FileExistsError:
        raise _bad_args(
            "output_exists", "the output path already exists: choose a path that is free"
        ) from None
    try:
        os.fchmod(descriptor, RESULT_FILE_MODE)
        _write_all(descriptor, data)
        os.fsync(descriptor)
        size = os.fstat(descriptor).st_size
    except BaseException:
        _close_quietly(descriptor)
        _discard(path)
        raise
    os.close(descriptor)
    return size


def _replace_through_temp(path: Path, data: bytes) -> int:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(TEMP_TOKEN_BYTES)}.tmp")
    size = _create_exclusive(temporary, data)
    try:
        os.replace(temporary, path)
    except BaseException:
        _discard(temporary)
        raise
    return size


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError(errno.EIO, "a write made no progress")
        view = view[written:]


def _close_quietly(descriptor: int) -> None:
    with contextlib.suppress(OSError):
        os.close(descriptor)


def _discard(path: Path) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)
