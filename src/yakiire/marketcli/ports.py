"""The real adapters behind the ports of the marketplace, composed for the commands.

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
No process is started here: git runs when a library call asks it for something.
"""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from yakiire.market.git_port import GitRunner
    from yakiire.market.gitrunner import SubprocessGit
    from yakiire.market.ports import Ports

__all__ = ["build_ports", "open_git"]


def open_git(root: Path) -> "SubprocessGit":
    """The git of the repository whose checkout is `root`."""
    from yakiire.market.gitrunner import SubprocessGit

    top = root.absolute()
    git_dir = top / ".git"
    # In a linked worktree `.git` is a file, which cannot be the working folder of a program.
    return SubprocessGit(git_dir, cwd=None if os.path.isdir(git_dir) else top)


def _now() -> datetime:
    return datetime.now(UTC)


def build_ports(git: "GitRunner | None") -> "Ports":
    """The core folder hasher, skill reader and scanner, the clock and `git`."""
    from yakiire.market.discover import CoreFolderHasher
    from yakiire.market.ports import Ports
    from yakiire.market.signal_adapters import CoreScanner, CoreSkillInspector

    return Ports(
        hasher=CoreFolderHasher(),
        inspector=CoreSkillInspector(),
        scanner=CoreScanner(),
        git=git,
        clock=_now,
    )
