"""Create-only and replace-generated file writes under a repository root (S02 4.2, M3-U14).

`init` and the CODEOWNERS refresh need two writes and nothing else, so the two live here and the
rest of the package never opens a file for writing by itself.

- `check_free(root, rel)` judges the path with `lstat`, one component at a time from `root`: a
  component that is a link or a plain file where a folder is needed, and a target that exists in
  any form (a file, a folder, a link, even a dangling one), is refused with a `ScaffoldError` that
  names `rel`. A component that does not exist ends the walk: nothing below it can exist either.
- `create_only(root, rel, data)` makes the missing folders (mode 0755) and creates the file with
  `O_CREAT | O_EXCL | O_NOFOLLOW` (mode 0644 unless the caller says otherwise), so an existing
  file is never opened, truncated or followed. The modes are set with `fchmod` on the opened
  handle, so the umask of the caller does not change them. Every folder is walked from a handle
  with `O_NOFOLLOW | O_DIRECTORY`, so a link swapped in after `check_free` is refused by the
  kernel instead of followed. A file that fails half way through its own write is removed again.
- `replace_generated(root, rel, data)` is the one overwrite: it writes a hidden temporary file in
  the same folder, flushes it to disk and renames it over the target, so a reader sees the old
  file or the new file and never half of one. The target has to be a regular file or missing; a
  link or a folder is refused. It is meant for the generated CODEOWNERS only.

`rel` is a plain relative path with `/` separators: no empty, `.` or `..` component, no
backslash, no control character, no component longer than 255 bytes. Every refusal is a
`ScaffoldError` (exit 2) with fixed wording and, at most, `rel`; it never holds a file's content,
the root folder or an errno text (the cause is chained as `__cause__`).

PROPOSAL (spec silent): `root` must exist and be a folder; it is opened as the caller wrote it,
so a link in the root itself is the caller's choice and only what is below it is checked.

The module is pure: standard library only, no process, no network, no environment.
"""

import contextlib
import os
import stat
from pathlib import Path
from typing import Final

from yakiire.market.workflows import ScaffoldError

__all__ = ["DIR_MODE", "FILE_MODE", "check_free", "create_only", "replace_generated"]

FILE_MODE: Final = 0o644
DIR_MODE: Final = 0o755
MAX_PATH_CHARS: Final = 1024
MAX_NAME_BYTES: Final = 255
TEMP_TOKEN_BYTES: Final = 6

_ROOT_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_DIR_FLAGS: Final = _ROOT_FLAGS | os.O_NOFOLLOW
_CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def _parts(rel: str) -> tuple[str, ...]:
    """The components of a plain relative path, or a refusal that does not echo the text."""
    plain = isinstance(rel, str) and 0 < len(rel) <= MAX_PATH_CHARS and "\\" not in rel
    parts = tuple(rel.split("/")) if plain else ()
    for part in parts:
        bad_name = part in {"", ".", ".."} or not part.isprintable()
        if bad_name or len(part.encode("utf-8", "surrogatepass")) > MAX_NAME_BYTES:
            plain = False
    if not plain or not parts:
        raise ScaffoldError("a scaffold path is not a plain relative path")
    return parts


def _require_root(root: Path) -> None:
    try:
        is_folder = stat.S_ISDIR(os.stat(root).st_mode)
    except OSError as exc:
        raise ScaffoldError("the repository root cannot be read") from exc
    if not is_folder:
        raise ScaffoldError("the repository root is not a folder")


def check_free(root: Path, rel: str) -> None:
    """Refuse when `rel` under `root` exists, or sits behind a link or a plain file."""
    parts = _parts(rel)
    _require_root(root)
    here = Path(root)
    for position, part in enumerate(parts):
        here = here / part
        try:
            info = os.lstat(here)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ScaffoldError(f"{rel} cannot be inspected") from exc
        if position == len(parts) - 1:
            raise ScaffoldError(f"{rel} already exists")
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ScaffoldError(f"{rel} sits behind a link or a file")


def _descend(parent_fd: int, name: str, rel: str) -> int:
    """The handle of folder `name` in `parent_fd`, made first when missing; closes `parent_fd`."""
    child = -1
    try:
        try:
            child = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            os.mkdir(name, DIR_MODE, dir_fd=parent_fd)
            child = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
            os.fchmod(child, DIR_MODE)
    except OSError as exc:
        if child >= 0:
            os.close(child)
        raise ScaffoldError(f"the folder of {rel} cannot be used") from exc
    os.close(parent_fd)
    return child


def _open_parent(root: Path, parts: tuple[str, ...], rel: str) -> int:
    """The handle of the folder that holds the last component, walked without following links."""
    _require_root(root)
    try:
        fd = os.open(root, _ROOT_FLAGS)
    except OSError as exc:
        raise ScaffoldError("the repository root cannot be opened") from exc
    try:
        for name in parts[:-1]:
            fd = _descend(fd, name, rel)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _write_new(dir_fd: int, name: str, data: bytes, mode: int, rel: str, *, flush: bool) -> None:
    """Create `name` in `dir_fd` for the first time; a half-written file is removed again."""
    try:
        fd = os.open(name, _CREATE_FLAGS, mode, dir_fd=dir_fd)
    except FileExistsError as exc:
        raise ScaffoldError(f"{rel} already exists") from exc
    except OSError as exc:
        raise ScaffoldError(f"{rel} cannot be created") from exc
    try:
        os.fchmod(fd, mode)
        _write_all(fd, data)
        if flush:
            os.fsync(fd)
    except OSError as exc:
        _remove_quietly(dir_fd, name)
        raise ScaffoldError(f"{rel} cannot be written") from exc
    finally:
        os.close(fd)


def _remove_quietly(dir_fd: int, name: str) -> None:
    # The file is ours, and the refusal that follows already says that the write failed.
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=dir_fd)


def _checked_input(data: bytes, mode: int) -> None:
    if not isinstance(data, bytes):
        raise ScaffoldError("a scaffold file must be bytes")
    if not isinstance(mode, int) or mode & ~0o777:
        raise ScaffoldError("a scaffold file mode must be a permission mask")


def create_only(root: Path, rel: str, data: bytes, *, mode: int = FILE_MODE) -> None:
    """Create `rel` under `root` with `data`; refuse when anything is already there."""
    parts = _parts(rel)
    _checked_input(data, mode)
    dir_fd = _open_parent(root, parts, rel)
    try:
        _write_new(dir_fd, parts[-1], data, mode, rel, flush=False)
    finally:
        os.close(dir_fd)


def _require_replaceable(dir_fd: int, name: str, rel: str) -> None:
    try:
        info = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ScaffoldError(f"{rel} cannot be inspected") from exc
    if not stat.S_ISREG(info.st_mode):
        raise ScaffoldError(f"{rel} is not a regular file")


def replace_generated(root: Path, rel: str, data: bytes) -> None:
    """Replace the generated file `rel` with `data` in one rename; create it when it is missing."""
    parts = _parts(rel)
    _checked_input(data, FILE_MODE)
    dir_fd = _open_parent(root, parts, rel)
    try:
        name = parts[-1]
        _require_replaceable(dir_fd, name, rel)
        temp = f".{name}.{os.urandom(TEMP_TOKEN_BYTES).hex()}.tmp"
        _write_new(dir_fd, temp, data, FILE_MODE, rel, flush=True)
        try:
            os.rename(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except OSError as exc:
            _remove_quietly(dir_fd, temp)
            raise ScaffoldError(f"{rel} cannot be replaced") from exc
    finally:
        os.close(dir_fd)
