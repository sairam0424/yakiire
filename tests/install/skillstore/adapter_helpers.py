"""Helpers of the adapter tests: a recording directory applier, and tree snapshots that prove
planning, listing and printing a snippet write nothing (a config file, JSONC or not, stays byte
for byte and mtime for mtime the same)."""

import hashlib
import os
from pathlib import Path

from yakiire.install.errors import InstallError
from yakiire.install.seam import OpResult, PlannedOp


class FakeApplier:
    """Stands in for the jail, stage and swap: records the ops it is handed, writes nothing."""

    def __init__(self) -> None:
        self.ops: list[PlannedOp] = []

    def apply(self, op: PlannedOp) -> OpResult:
        self.ops.append(op)
        return OpResult(op, True)


def tree_snapshot(root: Path) -> dict[str, tuple[str, int]]:
    """Every entry under `root`: relative path -> (content hash, link text or `dir`, mtime ns)."""
    found: dict[str, tuple[str, int]] = {}
    for folder, directories, files in os.walk(root, followlinks=False):
        for name in (*directories, *files):
            path = Path(folder) / name
            mtime = path.lstat().st_mtime_ns
            if path.is_symlink():
                kind = "link:" + os.readlink(path)
            elif path.is_dir():
                kind = "dir"
            else:
                kind = hashlib.sha256(path.read_bytes()).hexdigest()
            found[str(path.relative_to(root))] = (kind, mtime)
    return found


def files_containing(root: Path, needle: bytes) -> list[Path]:
    """Regular files under `root` whose bytes hold `needle` (links are not followed)."""
    return [
        path
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink() and needle in path.read_bytes()
    ]


def assert_never_echoed(error: InstallError, *values: str) -> None:
    """A refusal never repeats a rejected value on any channel a later error envelope can print:
    the message, `str`, `repr`, the args and the `details` mapping (an empty value is skipped,
    because every text holds it)."""
    channels = {
        "message": error.message,
        "str": str(error),
        "repr": repr(error),
        "args": repr(error.args),
        "details": repr(dict(error.details)),
        "details values": " ".join(str(item) for item in error.details.values()),
    }
    for value in values:
        if not value:
            continue
        leaked = [name for name, text in channels.items() if value in text]
        assert leaked == [], f"{value!r} is echoed in the {leaked} of {error!r}"
