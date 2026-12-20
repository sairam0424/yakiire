"""The read side of the Cursor `mcp.json` file layer: look at the target without following a link,
read it through the guarded reader, and let the pure merge decide.

`plan_mcp_file` performs every read and every decision and writes nothing: the caller gets a
`FilePlan` with the bytes to write (for `created` and `updated`), the mode and the fingerprint of
the file that was read, and the snippet to print. Each refusal is a value with a reason slug, and
the file, its folder and the folders above it are exactly as they were. The target is never
opened before `os.lstat` said it is a regular file, so a pipe in its place cannot block the run.

A symlink at `.cursor` or at the file is refused: `path_escape` when it leads out of the scope
root, `symlink` when it stays inside (stricter than the spec, a labelled proposal). The only
raises are a bad scope root, a bad gateway URL and a bad variable name, all the caller's input.
"""

import os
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

__all__ = ["CURSOR_MCP_RELPATH", "FilePlan", "plan_mcp_file"]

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
