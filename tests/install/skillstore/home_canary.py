"""The real-home canary: a session that writes below the real home fails at teardown.

`snapshot` records lstat of the places an installer writes (agent skill roots, the registry file,
the state dir) before the harness patches HOME; `assert_unchanged` compares at teardown and names
paths only. Files a live agent rewrites on its own (`~/.claude/history.jsonl` and the like) are
not watched: a test run inside a live session must not fail because of the session itself.
"""

import os
import stat
from pathlib import Path
from typing import Final

WATCHED: Final = (
    ".claude/skills",
    ".claude/plugins/installed_plugins.json",
    ".agents",
    ".codex",
    ".cursor",
    ".gemini",
    ".yakiire",
    ".config/opencode",
)
MAX_DEPTH: Final = 4
MAX_ENTRIES: Final = 5000
UNREADABLE: Final = (-1, -1, -1, -1)
Fingerprint = dict[str, tuple[int, int, int, int] | None]


def _walk(path: Path, key: str, depth: int, seen: Fingerprint) -> None:
    if len(seen) >= MAX_ENTRIES:
        return
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        seen[key] = None
        return
    except OSError:
        seen[key] = UNREADABLE
        return
    seen[key] = (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ino)
    if not stat.S_ISDIR(info.st_mode) or depth >= MAX_DEPTH:
        return
    try:
        names = sorted(os.listdir(path))
    except OSError:
        return
    for name in names:
        _walk(path / name, f"{key}/{name}", depth + 1, seen)


def snapshot(home: Path) -> Fingerprint:
    """The lstat identity (mode, size, mtime, inode) of every watched path below `home`."""
    seen: Fingerprint = {}
    for relative in WATCHED:
        _walk(home / relative, relative, 0, seen)
    return seen


def changed_paths(before: Fingerprint, after: Fingerprint) -> list[str]:
    return sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))


def assert_unchanged(before: Fingerprint, after: Fingerprint) -> None:
    paths = changed_paths(before, after)
    if paths:
        raise AssertionError(
            f"the real home changed during the session (paths only, {len(paths)} in all): "
            f"{paths[:20]}"
        )
