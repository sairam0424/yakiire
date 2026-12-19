"""Where the repository is, found by walking the filesystem (spec 5.3 step 1, no process spawn).

The nearest ancestor of the working folder that holds a `.git` directory, or a `.git` file that
starts with `gitdir:` (a linked worktree or a submodule), is the repo root. Nothing starts `git`:
a hostile folder could hold a repository config that makes git run a program, and a layer read
must not give it the chance. The working folder is resolved first, so a symlinked cwd gives the
real root and the real folder chain.
"""

import os
import stat
from pathlib import Path
from typing import Final

from yakiire.core.safeio import UnsafeFile, read_untrusted_prefix
from yakiire.install.roots import real

GIT_ENTRY: Final = ".git"
GITFILE_PREFIX: Final = b"gitdir:"


def _marks_a_root(folder: Path) -> bool:
    marker = folder / GIT_ENTRY
    try:
        mode = os.stat(marker).st_mode
    except OSError:
        return False
    if stat.S_ISDIR(mode):
        return True
    if not stat.S_ISREG(mode):
        return False
    try:
        head = read_untrusted_prefix(marker, n=len(GITFILE_PREFIX))
    except UnsafeFile:
        return False
    return head == GITFILE_PREFIX


def find_repo_root(cwd: Path) -> Path | None:
    """The real path of the nearest repository root at or above `cwd`, else None."""
    start = real(cwd)
    for folder in (start, *start.parents):
        if _marks_a_root(folder):
            return folder
    return None


def dir_chain(root: Path, cwd: Path) -> tuple[Path, ...]:
    """The folders from `root` down to `cwd`, root first, both ends included (real paths)."""
    base = real(root)
    start = real(cwd)
    if not start.is_relative_to(base):
        raise ValueError("the working folder is not below the repository root")
    chain = [base]
    for part in start.relative_to(base).parts:
        chain.append(chain[-1] / part)
    return tuple(chain)
