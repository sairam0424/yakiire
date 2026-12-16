"""The invocation overlay of an opted-out skill (spec 5.5 step 2b, AT-S03-16).

A skill whose SKILL.md says `disable-model-invocation: true` gets `agents/openai.yaml` in the
stage, the one policy file that tells the agents which read it not to invoke the skill implicitly.
The bytes never depend on the agent being installed for (D-S03-9): a codex-first and an
opencode-only install write the same file, so the installed hash is the same for both.

A skill that already ships `agents/openai.yaml` (or a non-folder called `agents`) cannot take the
overlay without losing its own file, so it is refused as `overlay_conflict` (OD-S03-4 c).
"""

import contextlib
import os
import stat
from pathlib import Path
from typing import Final

from yakiire.install.errors import InstallError, install_error

OVERLAY_PATH: Final = "agents/openai.yaml"
OVERLAY_TEXT: Final = "policy:\n  allow_implicit_invocation: false\n"
_AGENTS_DIR: Final = "agents"
_OVERLAY_NAME: Final = "openai.yaml"
_DIR_MODE: Final = 0o755
_FILE_MODE: Final = 0o644
_DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def overlay_conflict(root: Path) -> bool:
    """True when `root` already holds something the overlay would have to overwrite."""
    try:
        agents = os.lstat(root / _AGENTS_DIR)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(agents.st_mode):
        return True
    return os.path.lexists(root / OVERLAY_PATH)


def conflict_error(path: str) -> InstallError:
    return install_error(
        "E_SKILL_INVALID",
        f"the skill opts out of model invocation but already holds {path}",
        {"reason": "overlay_conflict", "path": path},
    )


def apply_overlay(stage_dir: Path, *, disable_model_invocation: bool) -> bool:
    """Write the overlay into `stage_dir` iff the skill opts out; True when it was written.

    Raises E_SKILL_INVALID (details.reason `overlay_conflict`) when the stage already holds
    `agents/openai.yaml`. The file is created exclusively, without following a link, mode 0644,
    in a 0755 `agents` folder, so the result does not depend on the umask.
    """
    if not disable_model_invocation:
        return False
    if overlay_conflict(stage_dir):
        raise conflict_error(OVERLAY_PATH)
    root_fd = os.open(stage_dir, _DIR_FLAGS)
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(_AGENTS_DIR, _DIR_MODE, dir_fd=root_fd)
        agents_fd = os.open(_AGENTS_DIR, _DIR_FLAGS, dir_fd=root_fd)
        try:
            os.fchmod(agents_fd, _DIR_MODE)
            _write_file(agents_fd)
        finally:
            os.close(agents_fd)
    finally:
        os.close(root_fd)
    return True


def _write_file(agents_fd: int) -> None:
    fd = os.open(_OVERLAY_NAME, _CREATE_FLAGS, 0o600, dir_fd=agents_fd)
    try:
        view = memoryview(OVERLAY_TEXT.encode("ascii"))
        while view:
            view = view[os.write(fd, view) :]
        os.fchmod(fd, _FILE_MODE)
    finally:
        os.close(fd)
