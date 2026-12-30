"""The detached background run: a private log inside the jail's `.yakiire`, then `spawn_detached`.

This is one of the two sync modules (the other is gitrun.py) that read `yakiire.core.proc`. It
knows nothing about marketplaces except `background_sync_argv`, so a later wave can reuse
`prepare_log` and `spawn_background` for another detached job.

Order matters: the log is made and checked BEFORE anything starts, so a refusal never leaves a
running child behind.

- `prepare_log` opens `<root>/.yakiire/<name>.log` through `FsJail.open_private_file`
  (O_NOFOLLOW, O_NONBLOCK, S_ISREG and the owner check), so a FIFO, socket, directory or link at
  the leaf, or a link as a parent, is refused at once and never hangs. It also refuses a
  `.yakiire` folder that has any group or other bit (the folder must be 0700) and makes the file
  0600 again if it was wider. Every refusal is `proc.LogUnavailable`.
- `core.proc._open_log` opens the same path again with O_NOFOLLOW only (B2, recorded: a FIFO
  swapped in after this check could still block `spawn_detached`; only a process of the same user
  can do that, and the jail has no other seam to close it).
- The child gets `HOME`, `YAKIIRE_HOME`, the agent folder variables and the names of
  `child_env.PICKED_NAMES`, and nothing else, picked with `proc.pick_env`; the module never reads
  the real environment itself.
- `background_sync_argv` starts the running Python as `python -I -m yakiire ...`: `core.proc`
  refuses the running Python without `-I` as its first flag (PROC-4, `_vet_python`), so the flag
  is required, not chosen. Under `-I` the working folder and PYTHONPATH are not on sys.path, so
  the package must be installed (it is, for every real run).
"""

import os
import re
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

from yakiire.core import proc
from yakiire.install.child_env import PICKED_NAMES
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.roots import AGENT_DIR_VARIABLES

__all__ = [
    "BACKGROUND_ENV_NAMES",
    "DEFAULT_TRIGGER",
    "LOG_MODE",
    "SYNC_LOG_NAME_PATTERN",
    "SYNC_TRIGGER_PATTERN",
    "YAKIIRE_DIR",
    "background_env",
    "background_sync_argv",
    "prepare_log",
    "spawn_background",
]

YAKIIRE_DIR: Final = ".yakiire"
LOG_SUFFIX: Final = ".log"
LOG_MODE: Final = 0o600
GROUP_OTHER_BITS: Final = 0o077
SYNC_LOG_NAME_PATTERN: Final = re.compile(r"[a-z0-9-]{1,32}")
SYNC_TRIGGER_PATTERN: Final = re.compile(r"[a-z]{1,16}")
DEFAULT_TRIGGER: Final = "opportunistic"
PYTHON_ISOLATED_FLAG: Final = "-I"
BACKGROUND_ENV_NAMES: Final = ("HOME", "YAKIIRE_HOME", *AGENT_DIR_VARIABLES, *PICKED_NAMES)


def background_sync_argv(trigger: str = DEFAULT_TRIGGER) -> list[str]:
    """`python -I -m yakiire sync --trigger T -q`: the running Python by exact path, no shell."""
    if SYNC_TRIGGER_PATTERN.fullmatch(trigger) is None:
        raise ValueError("the trigger is a short lower-case word")
    return [
        sys.executable,
        PYTHON_ISOLATED_FLAG,
        "-m",
        "yakiire",
        "sync",
        "--trigger",
        trigger,
        "-q",
    ]


def background_env(source: Mapping[str, str] | None = None) -> dict[str, str]:
    """The variables of `BACKGROUND_ENV_NAMES` that `source` (the real environment when None)
    has."""
    return proc.pick_env(BACKGROUND_ENV_NAMES, source=source)


def prepare_log(jail: FsJail, name: str) -> Path:
    """Make `<root>/.yakiire/<name>.log` a private plain file of ours; return its path.

    Raises `proc.LogUnavailable` for a bad name, a `.yakiire` that is not a plain 0700 folder,
    and every refusal of the jail (link, FIFO, socket, directory, foreign owner)."""
    if SYNC_LOG_NAME_PATTERN.fullmatch(name) is None:
        raise proc.LogUnavailable("the log name is a short lower-case slug")
    relative = f"{YAKIIRE_DIR}/{name}{LOG_SUFFIX}"
    try:
        _require_private_folder(jail)
        descriptor = jail.open_private_file(relative)
        try:
            os.fchmod(descriptor, LOG_MODE)
        finally:
            os.close(descriptor)
        _require_private_folder(jail)
    except InstallError as error:
        raise proc.LogUnavailable(f"the log file is refused: {error.code}") from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise proc.LogUnavailable(f"the log file cannot be made private: {reason}") from None
    return jail.path(relative)


def spawn_background(
    argv: Sequence[str],
    *,
    jail: FsJail,
    log_name: str,
    env: Mapping[str, str],
    cwd: Path,
    spawner: Callable[..., int] = proc.spawn_detached,
) -> int:
    """Check the log, then start `argv` detached; return its pid at once and never wait for it."""
    log_path = prepare_log(jail, log_name)
    return spawner(list(argv), cwd=cwd, env=env, log_path=log_path)


def _require_private_folder(jail: FsJail) -> None:
    """`.yakiire` is absent (the jail makes it 0700) or a real folder with no group or other bit."""
    info = jail.lstat(YAKIIRE_DIR)
    if info is None:
        return
    if not stat.S_ISDIR(info.st_mode):
        raise proc.LogUnavailable(f"{YAKIIRE_DIR} is not a plain folder")
    if info.st_mode & GROUP_OTHER_BITS:
        raise proc.LogUnavailable(f"{YAKIIRE_DIR} is open to its group or others")
