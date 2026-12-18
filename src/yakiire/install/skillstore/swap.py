"""Spec 5.5 steps 3 and 4: adopt or swap a staged skill into place, drift, delete, sweep.

The swap is three `os.replace` calls and never `os.rename`: the installed folder moves to
`.yakiire/tmp/<ulid>.old`, the stage moves onto the folder, and when the second call fails the
old folder is moved back. The replaces run on the descriptors of the stage area and of the skills
root opened BEFORE the `checked` phase (review LENS-2), so a component swapped for a link after
the check cannot redirect them. `.yakiire/tmp` is never inside an agent skills root, so no agent
sees a half-installed skill. A crash (a BaseException) between the replaces leaves the stage and
the `.old` folder for the next run's sweep, which removes only real folders named like a ULID
(optionally `.old`) older than one hour, through the jail (LENS-4).

Adoption and drift read the folder with `strict_manifest`, so a link, a special file or a link in
place of the folder is refused where the plain folder hash would not see it (LENS-1); an adopted
folder must also pass the exact-mode layout check. A delete re-derives its target from the scope
and refuses a stored path that differs (the destructive verbs).
"""

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core.ids import is_ulid
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.roots import real
from yakiire.install.skillstore.hashroles import strict_folder_hash, strict_manifest
from yakiire.install.skillstore.stage import StagedSkill, verify_stage_layout

STAGE_PARENT: Final = ".yakiire/tmp"
OLD_SUFFIX: Final = ".old"
MAX_LEFTOVER_AGE_S: Final = 3600.0

Action = Literal["created", "replaced", "noop", "adopted"]
PhaseHook = Callable[[str], None]


@dataclass(frozen=True, slots=True)
class SwapOutcome:
    """What `install_staged` did (or, for a dry run, would do)."""

    action: Action
    dest: Path
    installed_sha256: str
    dry_run: bool = False
    old_left: bool = False


def prepare_stage_dir(jail: FsJail, stage_id: str) -> Path:
    """Create `.yakiire/tmp` (0700) and return the path of the stage folder `<stage_id>`."""
    if not is_ulid(stage_id):
        raise install_error(
            "E_PATH_ESCAPE", f"{stage_id!r} is not a stage id", {"reason": "bad_stage_id"}
        )
    jail.mkdirs(STAGE_PARENT)
    return jail.path(f"{STAGE_PARENT}/{stage_id}")


def install_staged(
    jail: FsJail,
    staged: StagedSkill,
    *,
    skills_root: str,
    recorded_sha256: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    on_phase: PhaseHook | None = None,
) -> SwapOutcome:
    """Place `staged` at `<skills_root>/<name>`: create, replace, adopt or leave it (noop)."""
    _require_root(jail, skills_root)
    rel = f"{skills_root}/{staged.name}"
    dest = jail.path(rel)
    try:
        action = _decide(jail, staged, rel, dest, recorded_sha256, force)
    except BaseException:
        if not dry_run:
            _discard(jail, staged)
        raise
    outcome = SwapOutcome(action, dest, staged.installed_sha256, dry_run=dry_run)
    if dry_run:
        return outcome
    if action in ("noop", "adopted"):
        _discard(jail, staged)
        return outcome
    return _swap(jail, staged, skills_root, outcome, on_phase)


def drift_state(
    jail: FsJail, *, skills_root: str, name: str, recorded_sha256: str
) -> Literal["clean", "modified", "missing"]:
    """Compare the installed folder with the recorded installed hash (a link is refused)."""
    _require_root(jail, skills_root)
    rel = f"{skills_root}/{name}"
    if jail.lstat(rel) is None:
        return "missing"
    return "clean" if strict_folder_hash(jail.path(rel)) == recorded_sha256 else "modified"


def remove_skill_dir(
    jail: FsJail, *, skills_root: str, name: str, stored_target: Path, is_last_row: bool
) -> Literal["removed", "kept", "absent"]:
    """Delete the shared folder only with the last row, and only at the re-derived path."""
    _require_root(jail, skills_root)
    rel = f"{skills_root}/{name}"
    derived = jail.path(rel)
    if real(stored_target.parent) / stored_target.name != real(derived.parent) / derived.name:
        raise install_error(
            "E_PATH_ESCAPE",
            f"the recorded target {stored_target} is not {derived}; nothing was deleted",
            {"reason": "poisoned_target", "path": str(stored_target)},
        )
    if jail.lstat(rel) is None:
        return "absent"
    if not is_last_row:
        return "kept"
    with jail.directory(skills_root) as fd:
        jail.rmtree_at(fd, name, shown=rel)
    return "removed"


def sweep_leftovers(
    jail: FsJail, *, now: float, max_age_s: float = MAX_LEFTOVER_AGE_S
) -> tuple[str, ...]:
    """Remove the stage and `.old` folders a crash left (ULID-named, real, old enough)."""
    try:
        with jail.directory(STAGE_PARENT) as fd:
            removed = []
            for name in sorted(os.listdir(fd)):
                if _is_leftover(fd, name, now, max_age_s):
                    jail.rmtree_at(fd, name, shown=f"{STAGE_PARENT}/{name}")
                    removed.append(name)
            return tuple(removed)
    except FileNotFoundError:
        return ()


def _is_leftover(fd: int, name: str, now: float, max_age_s: float) -> bool:
    if not is_ulid(name.removesuffix(OLD_SUFFIX)):
        return False
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    return stat.S_ISDIR(info.st_mode) and now - info.st_mtime > max_age_s


def _require_root(jail: FsJail, skills_root: str) -> None:
    if skills_root not in jail.skills_roots:
        raise install_error(
            "E_PATH_ESCAPE",
            f"{skills_root} is not a skills folder of this scope",
            {"reason": "not_allowed_dir", "path": skills_root},
        )


def _decide(
    jail: FsJail,
    staged: StagedSkill,
    rel: str,
    dest: Path,
    recorded_sha256: str | None,
    force: bool,
) -> Action:
    if jail.lstat(rel) is None:
        return "created"
    current = strict_manifest(dest).folder_hash
    if recorded_sha256 is None:
        if current != staged.installed_sha256:
            raise install_error(
                "E_TARGET_NOT_MANAGED",
                f"{rel} exists, was not installed by yakiire and differs from this skill",
                {"path": rel},
            )
        verify_stage_layout(dest)
        return "adopted"
    if current == staged.installed_sha256:
        return "noop"
    if current != recorded_sha256 and not force:
        raise install_error(
            "E_LOCAL_MODIFICATION",
            f"{rel} was edited since it was installed; use --force to restore it",
            {"path": rel},
        )
    return "replaced"


def _stage_id(jail: FsJail, staged: StagedSkill) -> str:
    stage_id = staged.stage_dir.name
    area = real(jail.path(STAGE_PARENT))
    if not is_ulid(stage_id) or real(staged.stage_dir.parent) != area:
        raise install_error(
            "E_PATH_ESCAPE",
            f"{staged.stage_dir} is not a stage folder of this scope",
            {"reason": "bad_stage", "path": str(staged.stage_dir)},
        )
    return stage_id


def _discard(jail: FsJail, staged: StagedSkill) -> None:
    try:
        stage_id = _stage_id(jail, staged)
        with jail.directory(STAGE_PARENT) as fd:
            jail.rmtree_at(fd, stage_id, shown=f"{STAGE_PARENT}/{stage_id}")
    except (FileNotFoundError, InstallError):
        return


def _swap(
    jail: FsJail,
    staged: StagedSkill,
    skills_root: str,
    outcome: SwapOutcome,
    on_phase: PhaseHook | None,
) -> SwapOutcome:
    stage_id = _stage_id(jail, staged)
    name, old_name = staged.name, f"{stage_id}{OLD_SUFFIX}"
    rel = f"{skills_root}/{name}"
    had_old = outcome.action == "replaced"
    with jail.directory(STAGE_PARENT) as tmp_fd, jail.directory(skills_root, create=True) as dst_fd:
        try:
            if jail.device_of(tmp_fd) != jail.device_of(dst_fd):
                raise install_error(
                    "E_CROSS_DEVICE",
                    f"{skills_root} is on another device than {STAGE_PARENT}",
                    {"path": skills_root},
                )
            _emit(on_phase, "checked")
            if had_old:
                old = f"{STAGE_PARENT}/{old_name}"
                jail.replace_at(dst_fd, name, tmp_fd, old_name, shown=old)
            try:
                _emit(on_phase, "dest-moved")
                jail.replace_at(tmp_fd, stage_id, dst_fd, name, shown=rel)
            except Exception:
                if had_old:
                    jail.replace_at(tmp_fd, old_name, dst_fd, name, shown=rel)
                raise
        except Exception:
            _drop(jail, tmp_fd, stage_id)
            raise
        _emit(on_phase, "dest-replaced")
        old_left = had_old and not _drop(jail, tmp_fd, old_name)
        _emit(on_phase, "old-removed")
    return SwapOutcome(outcome.action, outcome.dest, outcome.installed_sha256, old_left=old_left)


def _drop(jail: FsJail, tmp_fd: int, name: str) -> bool:
    """Delete `<stage area>/<name>`; False when it could not be deleted (the sweep gets it)."""
    try:
        jail.rmtree_at(tmp_fd, name, shown=f"{STAGE_PARENT}/{name}")
    except InstallError:
        return False
    return True


def _emit(on_phase: PhaseHook | None, phase: str) -> None:
    if on_phase is not None:
        on_phase(phase)
