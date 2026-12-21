"""The file scanner of the privacy canary tests (S05 pipeline M1, unit U13).

`scan_tree` reads every regular file below a directory (the database, its `-wal` and `-shm`
files, state files, logs) and returns the paths that hold at least one of the needles. Files are
read in chunks so a large database never sits in memory, and each chunk is searched together with
the tail of the previous one (as long as the longest needle minus one byte), so a needle that
straddles a chunk boundary is still found. A symbolic link is not followed: only bytes that live
inside the tree are scanned.

A plain support module: no conftest, no guard module, nothing from the code under test.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

DEFAULT_CHUNK_SIZE = 64 * 1024


def scan_tree(
    root: Path, needles: Sequence[bytes], *, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> list[Path]:
    """The sorted paths of the files below `root` that contain at least one of `needles`.

    An empty needle list, an empty needle (it matches everything) or a `chunk_size` under 1 is a
    `ValueError`. A `root` that is not a directory is a `FileNotFoundError` (a scan of nothing would
    pass for the wrong reason), and a file that cannot be read raises `OSError`: the scan never
    skips a file silently.
    """
    if not needles or any(not needle for needle in needles):
        raise ValueError("needles must be a non-empty list of non-empty byte strings")
    if chunk_size < 1:
        raise ValueError("chunk_size must be at least 1")
    if not root.is_dir():
        raise FileNotFoundError(f"no directory to scan at {root}")
    overlap = max(len(needle) for needle in needles) - 1
    found: list[Path] = []
    for directory, _subdirs, names in os.walk(root):
        for name in names:
            path = Path(directory, name)
            if path.is_symlink() or not path.is_file():
                continue
            if _holds_needle(path, needles, chunk_size, overlap):
                found.append(path)
    return sorted(found)


def _holds_needle(path: Path, needles: Sequence[bytes], chunk_size: int, overlap: int) -> bool:
    tail = b""
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            window = tail + chunk
            if any(needle in window for needle in needles):
                return True
            tail = window[-overlap:] if overlap else b""
    return False
