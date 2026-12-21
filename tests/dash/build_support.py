"""Shared helpers of the dash build tests (S05 M3, unit U6): databases, layouts, folder snapshots.

Plain helpers: no conftest and no guard module. A test module that uses them still binds the
isolation itself (`support.bind`), as `test_dash_isolation_binding` demands.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from tests.dash import support
from yakiire.telemetry.store import open_store, open_store_readonly

NOW: Final[str] = "2026-11-27T00:00:00.000Z"
LATER: Final[str] = "2031-02-03T04:05:06.000Z"
MARKER: Final[str] = ".yakiire-dash.json"
T5_LAYOUT: Final[list[str]] = [
    MARKER,
    "health.html",
    "index.html",
    "skills/alpha.html",
    "skills/beta.html",
]

#: One entry of a snapshot: kind, mode, size or link target, digest, modification time (or 0).
Entry = tuple[str, int, str, int]


def make_t5_path(root: Path) -> Path:
    """The T5 database in its own folder `root/db` (so a snapshot can leave it out)."""
    folder = root / "db"
    folder.mkdir()
    path, writer_conn = support.make_db(folder)
    writer_conn.close()
    return path


@contextmanager
def reader(path: Path) -> Iterator[sqlite3.Connection]:
    conn = open_store_readonly(path)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def writer(path: Path) -> Iterator[sqlite3.Connection]:
    conn = open_store(path)
    try:
        yield conn
    finally:
        conn.close()


def layout(out: Path) -> list[str]:
    """The sorted relative paths of every entry that is not a folder, links included."""
    found = [
        Path(directory, name).relative_to(out).as_posix()
        for directory, folders, names in os.walk(out)
        for name in (*names, *(f for f in folders if Path(directory, f).is_symlink()))
    ]
    return sorted(found)


def contents(out: Path) -> dict[str, bytes]:
    """The bytes of every regular file below `out`, by relative path."""
    return {name: (out / name).read_bytes() for name in layout(out) if (out / name).is_file()}


def marker_files(out: Path) -> list[str]:
    document = json.loads((out / MARKER).read_text(encoding="utf-8"))
    return list(document["files"])


def _entry(path: Path, *, dir_times: bool) -> Entry:
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return ("link", mode, os.readlink(path), info.st_mtime_ns)
    if stat.S_ISDIR(info.st_mode):
        return ("folder", mode, "", info.st_mtime_ns if dir_times else 0)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return ("file", mode, digest, info.st_mtime_ns)


def snapshot(root: Path, *, skip: Iterable[Path] = (), dir_times: bool = False) -> dict[str, Entry]:
    """Every path below `root` (links not followed) with kind, mode, digest and time.

    A folder named in `skip` is left out with everything below it. A `root` that does not exist
    gives an empty snapshot. Folder times are recorded only when `dir_times` is set, so a test can
    ask for "nothing at all was touched" or only for "no entry came or went".
    """
    if not root.exists() and not root.is_symlink():
        return {}
    skipped = {str(path) for path in skip}
    found: dict[str, Entry] = {}
    for directory, folders, names in os.walk(root):
        folders[:] = [f for f in folders if str(Path(directory, f)) not in skipped]
        for name in (*folders, *names):
            path = Path(directory, name)
            found[path.relative_to(root).as_posix()] = _entry(path, dir_times=dir_times)
    return found
