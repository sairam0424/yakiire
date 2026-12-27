"""Spec 5.5 steps 3 and 4: adopt or swap a staged skill into place, drift, delete, sweep.

The swap is three `os.replace` calls and never `os.rename`: the installed folder moves to
`.yakiire/tmp/<ulid>.old`, the stage moves onto the folder, and when the second call fails the
old folder is moved back. The replaces run on the descriptors of the stage area and of the skills
root opened BEFORE the `checked` phase (review LENS-2), so a component swapped for a link after
the check cannot redirect them. `.yakiire/tmp` is never inside an agent skills root, so no agent
sees a half-installed skill.

A KeyboardInterrupt or a SystemExit between the replaces is answered like a failed replace: the
old folder is moved back and the stage dropped (R-3b). Any other BaseException stands for a process
that dies, which cannot clean up: it leaves the stage and the `.old` folder for the next run's
sweep, which removes only real folders named like a ULID (optionally `.old`) older than one hour,
through the jail (LENS-4). The sweep ages a folder by its mtime and a rename keeps the mtime, so
the folder about to be retired gets its mtime set to now first; without that the `.old` copy of a
skill installed days ago would be swept at the very next run and the hour of grace never applied
(R-3a). When the old folder cannot be moved back, it is never deleted: the error names where it is
kept (R-3c). Whether to move the old folder back is read from the folders (parked in the stage area
and nothing at the destination), never from a flag a signal can outrun. The name of the skill
is checked again before it is joined to a path, in the install, the drift read and the delete
(R-3e).

Adoption and drift read the folder with `strict_manifest`, so a link, a special file or a link in
place of the folder is refused where the plain folder hash would not see it (LENS-1); an adopted
folder must also pass the exact-mode layout check. A delete re-derives its target from the scope
and refuses a stored path that differs (the destructive verbs).

A delete does not take a user's edits with it. Given `KeepEdits`, a folder that no longer holds a
tree yakiire installed there, or that cannot be hashed, is moved to `.yakiire/removed` instead,
after the same re-derived path check. Nothing here ever deletes from that area (the sweep reads
the stage area only). When the move fails the folder stays where it is.
"""

import errno
import os
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core.ids import is_ulid
from yakiire.install.adapters.base import require_skill_name
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.roots import real
from yakiire.install.skillstore.hashroles import strict_folder_hash, strict_manifest
from yakiire.install.skillstore.stage import StagedSkill, verify_stage_layout

STAGE_PARENT: Final = ".yakiire/tmp"
# Where a changed folder is kept when its last row is removed, and the detail of a failed move.
REMOVED_DIR: Final = ".yakiire/removed"
KEEP_FAILED: Final = "keep_failed"
OLD_SUFFIX: Final = ".old"
MAX_LEFTOVER_AGE_S: Final = 3600.0
# What the swap answers by rolling back: a failure, and the two ways a live process is told to stop.
_UNWIND: Final[tuple[type[BaseException], ...]] = (Exception, KeyboardInterrupt, SystemExit)
_DENIED: Final = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})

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


@dataclass(frozen=True, slots=True)
class KeepEdits:
    """What a removal may delete (the trees yakiire installed) and the id of a kept copy."""

    installed: frozenset[str]
    copy_id: str


def kept_copy_rel(name: str, copy_id: str) -> str:
    """Where the changed folder of the skill `name` is kept, below the scope root."""
    return f"{REMOVED_DIR}/{name}-{copy_id}"


def current_hash(folder: Path) -> str | None:
    """The strict hash of `folder`; None when it is missing or cannot be hashed."""
    try:
        return strict_folder_hash(folder)
    except (InstallError, OSError):
        return None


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
    try:
        require_skill_name(staged.name)
        rel = f"{skills_root}/{staged.name}"
        dest = jail.path(rel)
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
    require_skill_name(name)
    rel = f"{skills_root}/{name}"
    if jail.lstat(rel) is None:
        return "missing"
    return "clean" if strict_folder_hash(jail.path(rel)) == recorded_sha256 else "modified"


def remove_skill_dir(
    jail: FsJail,
    *,
    skills_root: str,
    name: str,
    stored_target: Path,
    is_last_row: bool,
    keep: KeepEdits | None = None,
) -> Literal["removed", "moved", "kept", "absent"]:
    """Delete the shared folder only with the last row, and only at the re-derived path.

    With `keep`, a folder that holds none of `keep.installed` is moved to `kept_copy_rel`
    instead (`moved`); a move that fails raises with the detail `keep_failed` and the folder
    stays. Without `keep` (a forced run) the folder is deleted whatever it holds.
    """
    _require_root(jail, skills_root)
    require_skill_name(name)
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
    if keep is not None and current_hash(derived) not in keep.installed:
        _set_aside(jail, skills_root, name, keep.copy_id)
        return "moved"
    with jail.directory(skills_root) as fd:
        jail.rmtree_at(fd, name, shown=rel)
    return "removed"


def _set_aside(jail: FsJail, skills_root: str, name: str, copy_id: str) -> None:
    """Move `<skills_root>/<name>` into the area of kept copies; on any failure it stays."""
    if not is_ulid(copy_id):
        raise install_error(
            "E_PATH_ESCAPE", f"{copy_id!r} is not a copy id", {"reason": "bad_stage_id"}
        )
    target = kept_copy_rel(name, copy_id)
    try:
        _prepare_removed_area(jail, copy_id)
        with jail.directory(skills_root) as src_fd, jail.directory(REMOVED_DIR) as dst_fd:
            jail.replace_at(src_fd, name, dst_fd, Path(target).name, shown=target)
    except (InstallError, OSError) as exc:
        raise _keep_failed(exc, f"{skills_root}/{name}") from exc


def _prepare_removed_area(jail: FsJail, stage_id: str) -> None:
    """Have `.yakiire/removed` with a `.gitignore` of `*`, so a project never commits a copy.

    The jail creates and writes only in `.yakiire` and the stage area, so the folder and the
    file are each made in the stage area and then moved into place.
    """
    staged = f"{STAGE_PARENT}/{stage_id}"
    if jail.lstat(REMOVED_DIR) is None:
        jail.mkdirs(staged)
        parent, leaf = REMOVED_DIR.split("/")
        with jail.directory(STAGE_PARENT) as tmp_fd, jail.directory(parent) as parent_fd:
            jail.replace_at(tmp_fd, stage_id, parent_fd, leaf, shown=REMOVED_DIR)
    ignore = f"{REMOVED_DIR}/.gitignore"
    if jail.lstat(ignore) is None:
        jail.write_file(staged, b"*\n")
        with jail.directory(STAGE_PARENT) as tmp_fd, jail.directory(REMOVED_DIR) as area_fd:
            jail.replace_at(tmp_fd, stage_id, area_fd, ".gitignore", shown=ignore)


def _keep_failed(failure: InstallError | OSError, rel: str) -> InstallError:
    if isinstance(failure, InstallError):
        code, why, details = failure.code, failure.message, dict(failure.details)
    else:
        code, why = "E_PATH_ESCAPE", failure.strerror or str(failure)
        details = {"reason": "write_failed", "path": rel, "errno": failure.errno}
    return install_error(
        code,
        f"{rel} has local changes and could not be moved to {REMOVED_DIR}, "
        f"so it was left in place: {why}",
        {**details, KEEP_FAILED: True},
    )


def sweep_leftovers(
    jail: FsJail, *, now: float, max_age_s: float = MAX_LEFTOVER_AGE_S
) -> tuple[str, ...]:
    """Remove the stage and `.old` folders a crash left (ULID-named, real, old enough).

    Every entry is handled: one that cannot be deleted does not stop the others (ULID order is
    oldest first, so the first stuck folder would block every newer one for good). The names
    removed are returned; when any entry failed, the sweep still finishes and then raises an
    `InstallError` that lists what was removed and what failed, with the first failure's code.
    """
    try:
        with jail.directory(STAGE_PARENT) as fd:
            removed, failed = _sweep_entries(jail, fd, now, max_age_s)
    except FileNotFoundError:
        return ()
    if failed:
        raise _sweep_error(removed, failed)
    return removed


def _sweep_entries(
    jail: FsJail, fd: int, now: float, max_age_s: float
) -> tuple[tuple[str, ...], dict[str, InstallError]]:
    removed: list[str] = []
    failed: dict[str, InstallError] = {}
    for name in sorted(os.listdir(fd)):
        try:
            if not _is_leftover(fd, name, now, max_age_s):
                continue
            jail.rmtree_at(fd, name, shown=f"{STAGE_PARENT}/{name}")
        except FileNotFoundError:
            continue  # another run swept it first
        except InstallError as exc:
            failed[name] = exc
        except OSError as exc:
            failed[name] = install_error(
                "E_PATH_ESCAPE",
                f"cannot read {STAGE_PARENT}/{name}: {exc.strerror or exc}",
                {"reason": "unreadable_leftover", "path": f"{STAGE_PARENT}/{name}"},
            )
        else:
            removed.append(name)
    return tuple(removed), failed


def _sweep_error(removed: tuple[str, ...], failed: dict[str, InstallError]) -> InstallError:
    first = next(iter(failed.values()))
    return install_error(
        first.code,
        f"could not remove {len(failed)} of the leftover folders in {STAGE_PARENT} "
        f"({', '.join(failed)}); the others were removed: {first.message}",
        {
            "reason": "sweep_incomplete",
            "removed": list(removed),
            "failed": {name: exc.message for name, exc in failed.items()},
        },
    )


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
            if had_old:
                _stamp_now(jail, rel)
            _emit(on_phase, "checked")
            if had_old:
                jail.replace_at(dst_fd, name, tmp_fd, old_name, shown=f"{STAGE_PARENT}/{old_name}")
            _emit(on_phase, "dest-moved")
            jail.replace_at(tmp_fd, stage_id, dst_fd, name, shown=rel)
        except _UNWIND as exc:
            try:
                if had_old and _is_parked(tmp_fd, dst_fd, old_name, name):
                    _put_back(jail, tmp_fd, dst_fd, old_name, name, rel, exc)
            finally:
                _drop(jail, tmp_fd, stage_id)
            raise
        _emit(on_phase, "dest-replaced")
        old_left = had_old and not _drop(jail, tmp_fd, old_name)
        _emit(on_phase, "old-removed")
    return SwapOutcome(outcome.action, outcome.dest, outcome.installed_sha256, old_left=old_left)


def _stamp_now(jail: FsJail, rel: str) -> None:
    """Set the mtime of the folder about to be retired to now, before it is moved.

    The sweep ages a `.old` folder by its mtime and a replace keeps it, so a skill installed
    days ago would be swept at the very next run and the grace would never apply (R-3a). The
    stamp comes first so that a crash right after the move still leaves a fresh `.old` folder.
    Setting explicit times needs the owner of the folder where a rename needs only the parent, so
    a refusal is a typed error and nothing has moved yet.
    """
    moment = time.time()
    try:
        jail.utime(rel, (moment, moment))
    except OSError as exc:
        raise install_error(
            "E_PATH_ESCAPE",
            f"cannot write {rel}: {exc.strerror or exc}",
            {
                "reason": "not_writable" if exc.errno in _DENIED else "write_failed",
                "path": rel,
                "errno": exc.errno,
            },
        ) from exc


def _lookup(dir_fd: int, name: str) -> bool | None:
    """True when `name` is in the open folder, False when it is not, None when unknown."""
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


def _is_parked(tmp_fd: int, dst_fd: int, old_name: str, name: str) -> bool:
    """The retired folder sits in the stage area and nothing is at the destination.

    Read from the folders, not from a flag set after the first rename: a signal can land in the
    instant between the rename and the flag, and one that lands after the second rename leaves
    the new skill in place, where putting the old one back would fail and mislead. When a look
    fails the answer is yes: the put-back refuses to overwrite a full folder and says where the
    old copy is.
    """
    return _lookup(tmp_fd, old_name) is not False and _lookup(dst_fd, name) is not True


def _put_back(
    jail: FsJail, tmp_fd: int, dst_fd: int, old_name: str, name: str, rel: str, cause: BaseException
) -> None:
    """Move the retired folder back to `rel`; if that fails keep it where it is and say where.

    The retired folder is never deleted here. For a failure the typed error replaces `cause`;
    for an interrupt or an exit `cause` still propagates (the caller re-raises it) and carries
    the same sentence as a note.
    """
    try:
        jail.replace_at(tmp_fd, old_name, dst_fd, name, shown=rel)
    except InstallError as failure:
        kept = _kept_copy_error(
            failure, f"{STAGE_PARENT}/{old_name}", str(jail.path(f"{STAGE_PARENT}/{old_name}")), rel
        )
        if isinstance(cause, Exception):
            raise kept from cause
        cause.add_note(kept.message)


def _kept_copy_error(failure: InstallError, kept: str, kept_path: str, rel: str) -> InstallError:
    minutes = int(MAX_LEFTOVER_AGE_S // 60)
    return install_error(
        failure.code,
        f"the previous {rel} could not be put back ({failure.message}); it is kept at {kept} "
        f"and the sweep removes it once it is {minutes} minutes old: copy it back before then",
        {
            "reason": "revert_failed",
            "previous_copy": kept,
            "previous_copy_path": kept_path,
            "destination": rel,
            "cause": failure.message,
        },
    )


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
