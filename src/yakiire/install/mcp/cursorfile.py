"""The file layer of the Cursor `mcp.json` merge: look at the target without following a link,
read it through the guarded reader, let the pure merge decide, and write the result back.

`plan_mcp_file` performs every read and every decision and writes nothing: the caller gets a
`FilePlan` with the bytes to write (for `created` and `updated`), the mode and the fingerprint of
the file that was read, and the snippet to print. Each refusal is a value with a reason slug, and
the file, its folder and the folders above it are exactly as they were. The target is never
opened before `os.lstat` said it is a regular file, so a pipe in its place cannot block the run.

`merge_mcp_file` plans and then writes. Nothing is written for a refusal, a no-op or a dry run
(not even the `.cursor` folder). A write goes through a temp file in the same folder (new,
never through a link, fsynced, mode of the file it replaces or 0644 for a new one), is checked
against the fingerprint of the file that was read, and then `os.replace`s the target; the
folder is opened once without following a link and every step goes through that descriptor, so
a folder swapped for a link in between is refused (`changed`) instead of followed. On a
refusal or an error the temp file is removed and a folder this call made is removed again.

A symlink at `.cursor` or at the file is refused: `path_escape` when it leads out of the scope
root, `symlink` when it stays inside (stricter than the spec, a labelled proposal). The only
raises of `plan_mcp_file` are a bad scope root, a bad gateway URL and a bad variable name, all
the caller's input; `merge_mcp_file` also lets an `OSError` of the write through (a read-only
folder), after it has removed its temp file.
"""

import contextlib
import errno
import os
import secrets
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.install.adapters.jsonmerge import (
    MAX_MCP_JSON_BYTES,
    MergeDecision,
    MergeStatus,
    RefusalReason,
    merge_mcp_json,
    snippet_text,
)
from yakiire.install.errors import install_error
from yakiire.install.roots import is_within

__all__ = ["CURSOR_MCP_RELPATH", "FileMergeResult", "FilePlan", "merge_mcp_file", "plan_mcp_file"]

# One relative path, split into its two components when it is used: no component stands alone.
CURSOR_MCP_RELPATH: Final = ".cursor/mcp.json"
_FOLDER_NAME: Final = PurePosixPath(CURSOR_MCP_RELPATH).parts[0]
_FILE_NAME: Final = PurePosixPath(CURSOR_MCP_RELPATH).parts[1]

# The guarded reader's reasons that the merge also knows by name; any other one is `unreadable`.
_UNSAFE_REASONS: Final[Mapping[str, RefusalReason]] = {
    "symlink": "symlink",
    "not_regular": "not_regular",
    "too_large": "too_large",
    "changed": "changed",
    "unreadable": "unreadable",
}

FOLDER_MODE: Final = 0o755
NEW_FILE_MODE: Final = (
    0o644  # PROPOSAL: a new file is readable like a Cursor one; it holds no token
)
TEMP_MODE: Final = 0o600
TEMP_PREFIX: Final = ".yakiire-mcp-"
TEMP_SUFFIX: Final = ".tmp"
TEMP_TOKEN_BYTES: Final = 8
_WRITE_STATUSES: Final = frozenset({"created", "updated"})
_TEMP_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_FOLDER_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# What opening the folder says when it is no longer a plain directory (a link took its place).
_FOLDER_SWAPPED: Final = frozenset({errno.ELOOP, errno.ENOTDIR})


@dataclass(frozen=True, slots=True)
class FilePlan:
    """What a plan found and decided; nothing in it has been written.

    `new_bytes` is set for `created` and `updated` only. `existing_mode` and `fingerprint`
    (inode, size, mtime in ns) describe the file that was read and are None when it was not
    read: no file, or a refusal before the read. `snippet` is always the text to print.
    """

    status: MergeStatus
    reason: RefusalReason | None
    path: Path
    snippet: str
    new_bytes: bytes | None
    existing_mode: int | None
    fingerprint: tuple[int, int, int] | None


def plan_mcp_file(
    scope_root: Path,
    url: str,
    token_env: str | None = None,
    *,
    force: bool = False,
) -> FilePlan:
    """Plan the merge of the `yakiire` entry into `scope_root`'s Cursor `mcp.json`.

    A bad URL or variable name raises before any path is looked at; so does a `scope_root` that
    is not an absolute existing directory (`E_PATH_ESCAPE`, reason `scope_root`)."""
    snippet = snippet_text(url, token_env)
    _require_scope_root(scope_root)
    folder = scope_root / _FOLDER_NAME
    target = folder / _FILE_NAME
    folder_info, refusal = _probe(scope_root, folder, want_directory=True)
    if refusal is not None:
        return _refused(target, refusal, snippet)
    if folder_info is None:
        return _planned(target, merge_mcp_json(None, url, token_env, force=force), None)
    file_info, refusal = _probe(scope_root, target, want_directory=False)
    if refusal is not None:
        return _refused(target, refusal, snippet)
    if file_info is None:
        return _planned(target, merge_mcp_json(None, url, token_env, force=force), None)
    if file_info.st_size > MAX_MCP_JSON_BYTES:
        return _refused(target, "too_large", snippet)
    try:
        data = read_untrusted_bytes(
            target,
            max_bytes=MAX_MCP_JSON_BYTES,
            expect_size=file_info.st_size,
            expect_ino=file_info.st_ino,
        )
    except UnsafeFile as exc:
        return _refused(target, _UNSAFE_REASONS.get(exc.reason, "unreadable"), snippet)
    return _planned(target, merge_mcp_json(data, url, token_env, force=force), file_info)


def _require_scope_root(scope_root: Path) -> None:
    if not os.path.isabs(scope_root) or not os.path.isdir(scope_root):
        raise install_error(
            "E_PATH_ESCAPE",
            "the scope root is not an existing absolute directory",
            {"reason": "scope_root"},
        )


def _probe(
    scope_root: Path, path: Path, *, want_directory: bool
) -> tuple[os.stat_result | None, RefusalReason | None]:
    """`os.lstat` of `path` (never followed): its stat, or None when it does not exist, or the
    reason it may not be used. Nothing is opened here."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, None
    except OSError:
        return None, "unreadable"
    if stat.S_ISLNK(info.st_mode):
        return None, "symlink" if is_within(scope_root, path) else "path_escape"
    is_expected_kind = stat.S_ISDIR(info.st_mode) if want_directory else stat.S_ISREG(info.st_mode)
    if not is_expected_kind:
        return None, "not_regular"
    return info, None


def _refused(path: Path, reason: RefusalReason, snippet: str) -> FilePlan:
    return FilePlan("refused", reason, path, snippet, None, None, None)


def _planned(path: Path, decision: MergeDecision, info: os.stat_result | None) -> FilePlan:
    mode = None if info is None else stat.S_IMODE(info.st_mode)
    fingerprint = None if info is None else (info.st_ino, info.st_size, info.st_mtime_ns)
    return FilePlan(
        decision.status,
        decision.reason,
        path,
        decision.snippet,
        decision.new_bytes,
        mode,
        fingerprint,
    )


@dataclass(frozen=True, slots=True)
class FileMergeResult:
    """What `merge_mcp_file` did. `wrote` is True only when the file was replaced; a dry run keeps
    the plan's `created` or `updated` with `wrote` False. `refused` with reason `changed` is the
    refusal the write adds: the file moved on between the read and the replace."""

    status: MergeStatus
    reason: RefusalReason | None
    path: Path
    snippet: str
    wrote: bool


def merge_mcp_file(
    scope_root: Path,
    url: str,
    token_env: str | None = None,
    *,
    force: bool = False,
    dry_run: bool = False,
) -> FileMergeResult:
    """Merge the `yakiire` entry into `scope_root`'s Cursor `mcp.json` and say what happened.

    The plan raises for a bad scope root, URL or variable name before anything is touched. A
    refusal, a no-op and a dry run write nothing; an `OSError` of the write propagates after the
    temp file (and a folder this call made) is gone."""
    plan = plan_mcp_file(scope_root, url, token_env, force=force)
    if dry_run or plan.new_bytes is None or plan.status not in _WRITE_STATUSES:
        return _result(plan, wrote=False)
    refusal = _write_plan(plan, plan.new_bytes)
    if refusal is not None:
        return FileMergeResult("refused", refusal, plan.path, plan.snippet, False)
    return _result(plan, wrote=True)


def _result(plan: FilePlan, *, wrote: bool) -> FileMergeResult:
    return FileMergeResult(plan.status, plan.reason, plan.path, plan.snippet, wrote)


def _write_plan(plan: FilePlan, data: bytes) -> RefusalReason | None:
    """Replace the target with `data`; None when written, else the reason it was not."""
    folder = plan.path.parent
    made = _make_folder(folder)
    try:
        refusal = _replace_target(folder, plan, data, made=made)
    except BaseException:
        _drop_folder(folder, made=made)
        raise
    if refusal is not None:
        _drop_folder(folder, made=made)
    return refusal


def _make_folder(folder: Path) -> bool:
    """Create `.cursor` (0755 whatever the umask, set once it is open); False when it was there."""
    try:
        os.mkdir(folder, FOLDER_MODE)
    except FileExistsError:
        return False
    return True


def _drop_folder(folder: Path, *, made: bool) -> None:
    """Remove a folder this call made when nothing was written into it (it is empty)."""
    if made:
        with contextlib.suppress(OSError):
            os.rmdir(folder)


def _replace_target(
    folder: Path, plan: FilePlan, data: bytes, *, made: bool
) -> RefusalReason | None:
    try:
        folder_fd = os.open(folder, _FOLDER_FLAGS)
    except OSError as exc:
        if exc.errno in _FOLDER_SWAPPED:
            return "changed"
        raise
    try:
        if made:
            os.fchmod(folder_fd, FOLDER_MODE)
        return _swap_in(folder_fd, plan, data)
    finally:
        os.close(folder_fd)


def _swap_in(folder_fd: int, plan: FilePlan, data: bytes) -> RefusalReason | None:
    name = plan.path.name
    temp_name = f"{TEMP_PREFIX}{secrets.token_hex(TEMP_TOKEN_BYTES)}{TEMP_SUFFIX}"
    mode = NEW_FILE_MODE if plan.existing_mode is None else plan.existing_mode
    descriptor = _open_exclusive(folder_fd, temp_name)
    renamed = False
    try:
        try:
            _fill_temp(descriptor, data, mode)
        finally:
            os.close(descriptor)
        if _target_changed(folder_fd, name, plan.fingerprint):
            return "changed"
        os.replace(temp_name, name, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
        renamed = True
        os.fsync(folder_fd)
        return None
    finally:
        if not renamed:
            _discard_temp(folder_fd, temp_name)


def _open_exclusive(folder_fd: int, name: str) -> int:
    """Create `name` in the folder: new, never through a link, mode 0600, closed on exec."""
    return os.open(name, _TEMP_FLAGS, TEMP_MODE, dir_fd=folder_fd)


def _fill_temp(descriptor: int, data: bytes, mode: int) -> None:
    _write_all(descriptor, data)
    os.fchmod(descriptor, mode)
    os.fsync(descriptor)


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError(errno.EIO, "a write made no progress")
        view = view[written:]


def _target_changed(folder_fd: int, name: str, fingerprint: tuple[int, int, int] | None) -> bool:
    """True when the target is not as the plan saw it: another inode, size or mtime than the file
    that was read, a file that was absent and now exists, or a file that is now gone."""
    try:
        info = os.lstat(name, dir_fd=folder_fd)
    except FileNotFoundError:
        return fingerprint is not None
    if fingerprint is None:
        return True
    return (info.st_ino, info.st_size, info.st_mtime_ns) != fingerprint


def _discard_temp(folder_fd: int, name: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=folder_fd)
