"""The Claude link, the exclude block and the shared-folder rule of the directory applier (W8-U5b).

A skill folder is shared: one real folder `<scope_root>/.agents/skills/<name>` serves every agent,
and Claude Code gets a relative link `.claude/skills/<name>` to it (mode `symlink`). So a row of
mode `skills-dir` and a row of mode `symlink` of the same scope root and skill own the SAME folder,
and the folder may be deleted only with the last of them (`live_rows_sharing`); a Claude row counts
because its link would dangle otherwise. The row's own `target_path` is never trusted for a delete:
`remove_dir` re-derives the folder and the link from the scope root and the name, and a stored
target that is not that path is E_PATH_ESCAPE `poisoned_target` before anything is touched.

The last removal deletes only what yakiire installed: with `swap.KeepEdits` a changed folder is
moved aside and a `kept-copy:<path>` note says where. `installed_hashes` reads removed rows too,
because a link row keeps the old hash after another agent updated the shared folder.

`write_exclude_block` REPLACES the whole managed block, so the names handed to it are always the
full sorted union of the live project skills (`exclude_names`), never only the skill of the op.

An install whose link step fails takes back the folder it created (`drop_created_folder`): no row
is recorded for a failed op, so the tool could neither remove nor update that folder later.

Every write goes through the skill store (`links.ensure_link`, `links.remove_link`,
`swap.remove_skill_dir`), which use `FsJail`; this module calls no destructive verb itself.
"""

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final, Literal

from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.plan_model import PlanWarning
from yakiire.install.reconcile import CLAUDE_DIR, STORE_DIR
from yakiire.install.roots import real
from yakiire.install.seam import InstalledRow, InstallMode
from yakiire.install.skillstore.exclude_block import (
    ExcludeResult,
    exclude_warning,
    write_exclude_block,
)
from yakiire.install.skillstore.links import ensure_link, remove_link
from yakiire.install.skillstore.swap import Action, KeepEdits, kept_copy_rel, remove_skill_dir

DIR_MODES: Final = frozenset({"skills-dir", "symlink"})
REASON_POISONED: Final = "poisoned_target"
_REMOVED: Final = "removed"

type ExcludeCall = Callable[[Path, Sequence[str]], ExcludeResult]


def rows_sharing_folder(
    scope_root: Path, skill: str | None, rows: Sequence[InstalledRow]
) -> tuple[InstalledRow, ...]:
    """The live rows of mode `skills-dir` or `symlink` that own the folder of `skill` in a scope."""
    if skill is None:
        return ()
    return tuple(r for r in _rows_of_folder(scope_root, skill, rows) if r.status != _REMOVED)


def installed_hashes(scope_root: Path, skill: str, rows: Sequence[InstalledRow]) -> frozenset[str]:
    """The installed hash of every folder or link row of that folder, removed rows included."""
    return frozenset(r.installed_sha256 for r in _rows_of_folder(scope_root, skill, rows))


def _rows_of_folder(
    scope_root: Path, skill: str, rows: Sequence[InstalledRow]
) -> tuple[InstalledRow, ...]:
    return tuple(
        row
        for row in rows
        if row.mode in DIR_MODES and row.scope_root == scope_root and row.skill == skill
    )


def live_rows_sharing(row: InstalledRow, rows: Sequence[InstalledRow]) -> tuple[InstalledRow, ...]:
    """The live rows that share the folder of `row`, `row` itself included while it is live."""
    return rows_sharing_folder(row.scope_root, row.skill, rows)


def exclude_names(
    rows: Sequence[InstalledRow],
    scope_root: Path,
    *,
    extra: Sequence[str] = (),
    dropped: Sequence[str] = (),
) -> tuple[str, ...]:
    """The sorted live project skills of `scope_root`, plus `extra`, minus `dropped`."""
    live = {
        row.skill
        for row in rows
        if row.status != _REMOVED
        and row.mode in DIR_MODES
        and row.scope == "project"
        and row.scope_root == scope_root
        and row.skill is not None
    }
    return tuple(sorted((live | set(extra)) - set(dropped)))


def apply_exclude(
    writer: ExcludeCall | None, scope_root: Path, names: Sequence[str], home: Path
) -> tuple[ExcludeResult, PlanWarning | None]:
    """Write the block for `names` (empty removes it) and the `W_GIT_UNSAFE_REPO` warning if any.

    With no injected `writer` the default is `write_exclude_block` with `home` as the git home. A
    folder outside a repository is skipped silently (`skipped`, no warning).
    """
    result = (
        writer(scope_root, names)
        if writer is not None
        else write_exclude_block(scope_root, names, home=home)
    )
    return result, exclude_warning(result)


def exclude_notes(result: ExcludeResult, warning: PlanWarning | None) -> tuple[str, ...]:
    """The result notes of one block write: the action, and the warning code when git refused."""
    notes = (f"exclude-block:{result.action}",)
    return notes if warning is None else (*notes, f"warning:{warning.code}")


def link_claude(jail: FsJail, name: str) -> Literal["created", "noop", "aliased"]:
    """Make `.claude/skills/<name>` the relative link to the shared folder (see `links`)."""
    return ensure_link(jail, link_root=CLAUDE_SKILLS, canonical_root=AGENTS_SKILLS, name=name)


def drop_created_folder(
    jail: FsJail, scope_root: Path, name: str, action: Action
) -> tuple[str, ...]:
    """Delete the shared folder an install has just `created`, after its link step failed.

    Any other `action` means the folder was there before the op and may be another agent's, so it
    stays as it is. A removal that fails is the note `folder-left:<path>`, never an error: the
    caller keeps the error of the link step.
    """
    if action != "created":
        return ()
    folder = scope_root.joinpath(*STORE_DIR, name)
    try:
        remove_skill_dir(
            jail, skills_root=AGENTS_SKILLS, name=name, stored_target=folder, is_last_row=True
        )
    except (InstallError, OSError):
        return (f"folder-left:{folder}",)
    return ()


def stored_target_of(stored: tuple[Path, ...], derived: Path) -> Path:
    """The one recorded target of a removal; it must be the re-derived `derived` path."""
    if len(stored) == 1 and _same_place(stored[0], derived):
        return stored[0]
    shown = str(stored[0]) if stored else ""
    raise install_error(
        "E_PATH_ESCAPE",
        f"the recorded target ({len(stored)} paths) is not {derived}; nothing was deleted",
        {"reason": REASON_POISONED, "path": shown},
    )


def remove_dir(
    jail: FsJail,
    *,
    scope_root: Path,
    name: str,
    mode: InstallMode,
    stored: tuple[Path, ...],
    is_last_row: bool,
    keep: KeepEdits | None = None,
) -> tuple[str, ...]:
    """Remove one row's part of the shared folder; return the notes (`link:*`, `dir:*`).

    A `symlink` row removes only its own link (a foreign entry there is E_TARGET_NOT_MANAGED and
    nothing is deleted), a `skills-dir` row has no link; the folder itself goes only when
    `is_last_row`. The stored target is compared with the re-derived path before the first write.
    A folder that `keep` moves aside also gets the note `kept-copy:<path>`.
    """
    canonical = scope_root.joinpath(*STORE_DIR, name)
    notes: tuple[str, ...] = ()
    if mode == "symlink":
        stored_target_of(stored, scope_root.joinpath(*CLAUDE_DIR, name))
        link = remove_link(jail, link_root=CLAUDE_SKILLS, canonical_root=AGENTS_SKILLS, name=name)
        notes = (f"link:{link}",)
        folder = canonical
    else:
        folder = stored_target_of(stored, canonical)
    outcome = remove_skill_dir(
        jail,
        skills_root=AGENTS_SKILLS,
        name=name,
        stored_target=folder,
        is_last_row=is_last_row,
        keep=keep,
    )
    notes = (*notes, f"dir:{outcome}")
    if keep is not None and outcome == "moved":
        notes = (*notes, f"kept-copy:{jail.path(kept_copy_rel(name, keep.copy_id))}")
    return notes


def _same_place(stored: Path, derived: Path) -> bool:
    return real(stored.parent) / stored.name == real(derived.parent) / derived.name
