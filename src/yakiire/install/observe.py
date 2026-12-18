"""The observer behind `InstalledState` (S03 step 9): what the recorded installs look like on disk.

Read-only. It hashes exactly the recorded dests (never a path found by listing), through an
injected hasher so the caps of `core.folderhash` apply and the call count can be asserted. A dest
that is not a plain directory, or holds a symlink or special file (which the folder hash cannot
see), is `hostile` and is not trusted with a hash comparison (LENS-1). Failures become typed
entries carrying a code only: no exception text ever leaves this module.
"""

import os
import sqlite3
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.core.folderhash import HashRefused, TreeManifest
from yakiire.install.seam import InstalledRow, InstalledState, RowStatus
from yakiire.install.store import read_install_rows

ObservedState = Literal["intact", "drifted", "missing", "unreadable", "hostile", "linked"]
_STATUS: Final[dict[ObservedState, RowStatus]] = {
    "intact": "installed",
    "linked": "installed",
    "drifted": "drifted",
    "unreadable": "drifted",
    "hostile": "drifted",
    "missing": "missing",
}


class TreeHasher(Protocol):
    """`core.folderhash.FolderHasher` and the test spies."""

    def manifest(self, path: Path | str) -> TreeManifest: ...


@dataclass(frozen=True, slots=True)
class ObservedEntry:
    """One recorded row and what was found at its dest; `code` names a failure, never its text."""

    row: InstalledRow
    state: ObservedState
    observed_sha256: str | None = None
    code: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    """The planner's `InstalledState`, the per-row findings, and dests no row records."""

    state: InstalledState
    entries: tuple[ObservedEntry, ...]
    unrecorded: tuple[Path, ...] = ()


def open_readonly(db_path: Path) -> sqlite3.Connection | None:
    """The database opened read-only, or None when the file does not exist (it is never created)."""
    if not db_path.is_absolute():
        raise ValueError("the database path must be absolute")
    if not os.path.exists(db_path):
        return None
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    conn.execute("PRAGMA query_only = ON")
    return conn


def observe_database(
    db_path: Path, hasher: TreeHasher, *, scan_roots: Iterable[Path] = ()
) -> Observation:
    conn = open_readonly(db_path)
    if conn is None:
        return observe((), hasher, scan_roots=scan_roots)
    try:
        rows = read_install_rows(conn)
    finally:
        conn.close()
    return observe(rows, hasher, scan_roots=scan_roots)


def observe(
    rows: Sequence[InstalledRow], hasher: TreeHasher, *, scan_roots: Iterable[Path] = ()
) -> Observation:
    """Observe every live row (removed rows are not installed and are left out)."""
    live = [item for item in rows if item.status != "removed"]
    entries = tuple(_observe_row(item, hasher) for item in live)
    state = InstalledState(rows=tuple(replace(e.row, status=_STATUS[e.state]) for e in entries))
    return Observation(state, entries, _unrecorded(live, scan_roots))


def _observe_row(item: InstalledRow, hasher: TreeHasher) -> ObservedEntry:
    try:
        info = os.lstat(item.target_path)
    except FileNotFoundError:
        return ObservedEntry(item, "missing")
    except OSError:
        return ObservedEntry(item, "unreadable", code="lstat_failed")
    if item.mode == "symlink":
        if stat.S_ISLNK(info.st_mode):
            return ObservedEntry(item, "linked")
        return ObservedEntry(item, "hostile", code="not_a_link")
    if stat.S_ISLNK(info.st_mode):
        return ObservedEntry(item, "hostile", code="symlink_dest")
    if not stat.S_ISDIR(info.st_mode):
        return ObservedEntry(item, "hostile", code="not_a_directory")
    try:
        manifest = hasher.manifest(item.target_path)
    except HashRefused as exc:
        return ObservedEntry(item, "unreadable", code=exc.reason.value)
    except OSError:
        return ObservedEntry(item, "unreadable", code="os_error")
    if manifest.symlinks:
        return ObservedEntry(item, "hostile", code="symlink_in_tree")
    if manifest.special:
        return ObservedEntry(item, "hostile", code="special_in_tree")
    state: ObservedState = "intact" if manifest.folder_hash == item.installed_sha256 else "drifted"
    return ObservedEntry(item, state, observed_sha256=manifest.folder_hash)


def _unrecorded(rows: Sequence[InstalledRow], scan_roots: Iterable[Path]) -> tuple[Path, ...]:
    """Entries of the scan roots that no row records, by name only (they are never hashed)."""
    known = {os.fspath(item.target_path) for item in rows}
    found: list[Path] = []
    for root in scan_roots:
        try:
            if not stat.S_ISDIR(os.lstat(root).st_mode):
                continue
            names = sorted(os.listdir(root))
        except OSError:
            continue
        found += [
            Path(os.path.join(root, name))
            for name in names
            if not name.startswith(".") and os.path.join(root, name) not in known
        ]
    return tuple(found)
