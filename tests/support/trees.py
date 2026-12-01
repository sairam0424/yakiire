"""Building and copying folder trees with exact file modes.

The folder hash includes each file's execute bit, so a tree built under a tight umask (or copied
by a tool that applies one) would hash differently from the committed fixture. Every mode here is
set explicitly after the write, so the result does not depend on the umask of the test run.
"""

import shutil
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Final

from tests.support.paths import FIXTURES

DEFAULT_FILE_MODE: Final = 0o644

type FileSpec = bytes | tuple[bytes, int]


def write_tree(root: Path, files: Mapping[str, FileSpec]) -> Path:
    """Create `root` (if needed) and write `files` below it; returns `root`.

    A key is a forward-slash path relative to `root`; a value is the bytes (mode 0644) or a
    `(bytes, mode)` pair. A key that would leave `root` raises ValueError before anything is
    written for it. An existing file is replaced.
    """
    root.mkdir(parents=True, exist_ok=True)
    for relative, spec in files.items():
        target = inside(root, relative)
        data, mode = (spec, DEFAULT_FILE_MODE) if isinstance(spec, bytes) else spec
        target.parent.mkdir(parents=True, exist_ok=True)
        target.unlink(missing_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
    return root


def copy_fixture(name: str, dest: Path, *, root: Path = FIXTURES) -> Path:
    """Copy the committed fixture folder `root/name` to `dest` (which must not exist), keeping
    every file's mode and every symlink as it is; returns `dest`."""
    shutil.copytree(inside(root, name), dest, symlinks=True, copy_function=shutil.copy2)
    return dest


def inside(root: Path, relative: str) -> Path:
    """`root/relative`, or ValueError if `relative` is empty, absolute or climbs with `..`."""
    pure = PurePosixPath(relative)
    if not pure.parts or pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"not a path inside the tree: {relative!r}")
    return root.joinpath(*pure.parts)
