"""A second implementation of the folder hash `yakiire-tree-sha256-v2`, for the tests only.

It is written from the format below with the standard library and never imports
`yakiire.core.folderhash`, so a mistake in one of the two shows up as a mismatch.

One SHA-256 over: the tag `yakiire-tree-sha256-v2` and a NUL byte (a file name cannot hold one, so
no unframed stream that starts with a path can start like this), then for each regular file, sorted
by the bytes of its `/`-joined relative path:

    8 bytes big-endian   the length of the path in bytes
    the path             UTF-8
    1 byte               1 when any execute bit is set, 0 otherwise
    8 bytes big-endian   the size of the file
    32 bytes             the SHA-256 of its content

Symlinks, special files and empty folders add nothing.
"""

import hashlib
import os
import stat
import struct
from collections.abc import Iterable
from pathlib import Path

TAG = b"yakiire-tree-sha256-v2\x00"

Record = tuple[bytes, bool, bytes]


def stream_of(records: Iterable[Record]) -> bytes:
    """The bytes that are hashed, for `(path bytes, executable, content)` records in any order."""
    parts = [TAG]
    for rel, executable, content in sorted(records):
        parts.append(struct.pack(">Q", len(rel)) + rel)
        parts.append(struct.pack(">?Q", executable, len(content)))
        parts.append(hashlib.sha256(content).digest())
    return b"".join(parts)


def records_of(root: Path) -> list[Record]:
    """The regular files under `root` as records; no link is followed."""
    found: list[Record] = []
    for folder, _folders, names in os.walk(root, followlinks=False):
        for name in names:
            path = Path(folder) / name
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                rel = path.relative_to(root).as_posix().encode("utf-8")
                found.append((rel, bool(mode & 0o111), path.read_bytes()))
    return found


def folder_hash(root: Path) -> str:
    """The bare 64 lowercase hex digest of the tree at `root`."""
    return hashlib.sha256(stream_of(records_of(root))).hexdigest()
