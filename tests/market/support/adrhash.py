"""Independent folder hash of S02 section 2.3, written from the spec text and stdlib only.

It never reads `yakiire.core.folderhash`: the market fixture goldens are checked against this
second implementation, so a mistake in one of the two shows up as a mismatch.

The rule: one running sha256; regular files only; sorted by the UTF-8 bytes of the `/`-joined
relative path; each file fed as `<rel>\\n<x>\\n` (`x` is 1 when any execute bit is set) and then
its raw bytes; symlinks and empty directories are ignored; there is no ignore list.
"""

import hashlib
import os
import stat
from pathlib import Path


def _regular_files(root: Path) -> dict[bytes, Path]:
    """Map the UTF-8 bytes of each relative path to its file, links and special files left out."""
    found: dict[bytes, Path] = {}
    for folder, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            path = Path(folder) / name
            if stat.S_ISREG(path.lstat().st_mode):
                found[path.relative_to(root).as_posix().encode("utf-8")] = path
    return found


def folder_hash(path: Path) -> str:
    """The bare 64 lowercase hex digest of the tree at `path` (no `sha256:` prefix)."""
    digest = hashlib.sha256()
    files = _regular_files(path)
    for rel in sorted(files):
        executable = 1 if files[rel].lstat().st_mode & 0o111 else 0
        digest.update(rel + b"\n" + str(executable).encode("ascii") + b"\n")
        digest.update(files[rel].read_bytes())
    return digest.hexdigest()
