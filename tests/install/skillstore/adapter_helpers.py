"""Helpers of the adapter tests: a recording directory applier, and tree snapshots that prove
planning, listing and printing a snippet write nothing (a config file, JSONC or not, stays byte
for byte and mtime for mtime the same)."""

import hashlib
import os
from pathlib import Path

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
