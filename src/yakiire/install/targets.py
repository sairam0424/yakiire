"""A removal target is re-derived from `Roots`, never trusted from a stored row (MISSED-seam).

`reconcile._remove_op` copies `row.target_path` from the installed-state row into the remove op,
and the state file is plain data on disk: a row that was edited could aim a removal at `/etc` or
`~/.ssh`. The folder a skill really lives in follows from three facts the row cannot lie about
without being caught: the scope root of `Roots` for the row's scope, the install mode and the
skill name. `verified_target` rebuilds that folder and compares it with the stored path by
EQUALITY (never by prefix, never after `..` folding, never case-folded), and `refuse_poisoned`
does the same for every remove op of a plan before the first one is acted on.

The executor of a removal (W8) must call `refuse_poisoned` first and act on the paths it returns,
never on `row.target_path` or `op.targets` directly. Rows of a native install and rows without a
skill have no folder target (`reconcile._targets` gives them none), so they return None.

This module reads nothing: no file, no `lstat`, no home, working folder or environment. It
compares lexically, so a row whose scope root is spelled differently from the root of `Roots`
(a symlinked home) is refused too, which is the safe side of the question.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.install.adapters.base import require_skill_name
from yakiire.install.errors import InstallError, install_error
from yakiire.install.reconcile import CLAUDE_DIR, STORE_DIR
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import InstalledRow, InstallMode, PlannedOp

REASON_MISMATCH: Final = "target_mismatch"
REASON_BAD_NAME: Final = "bad_name"
REASON_NO_SCOPE: Final = "scope_unavailable"
NAME_SHOWN_CHARS: Final = 40


def _refusal(reason: str, message: str, scope: Scope) -> InstallError:
    return install_error("E_PATH_ESCAPE", message, {"reason": reason, "scope": scope})


def _derive(
    scope: Scope,
    scope_root: Path,
    mode: InstallMode,
    skill: str | None,
    targets: tuple[Path, ...],
    roots: Roots,
) -> Path | None:
    if mode == "native" or skill is None:
        return None
    try:
        root = roots.scope_root(scope)
    except ConfigError as error:
        raise _refusal(REASON_NO_SCOPE, f"this run has no {scope} scope root", scope) from error
    if scope_root != root:
        raise _refusal(
            REASON_MISMATCH, "the stored scope root is not the root of that scope", scope
        )
    try:
        name = require_skill_name(skill)
    except InstallError as error:
        shown = skill[:NAME_SHOWN_CHARS]
        raise _refusal(REASON_BAD_NAME, f"{shown!r} is not a valid skill name", scope) from error
    expected = root.joinpath(*(CLAUDE_DIR if mode == "symlink" else STORE_DIR), name)
    if targets != (expected,):
        raise _refusal(REASON_MISMATCH, "the stored target is not the skill's own folder", scope)
    return expected


def verified_target(row: InstalledRow, roots: Roots) -> Path | None:
    """The folder of the row's skill, re-derived from `roots`; None when the row has no folder.

    Raises E_PATH_ESCAPE with `reason` `scope_unavailable` (a project row on a run without a
    project root), `target_mismatch` (the scope root or the stored target differs from the
    derived one) or `bad_name` (the skill name is not a valid directory name).
    """
    return _derive(row.scope, row.scope_root, row.mode, row.skill, (row.target_path,), roots)


def refuse_poisoned(ops: Iterable[PlannedOp], roots: Roots) -> tuple[Path, ...]:
    """Check every remove op of a plan and return the folders to remove, in op order.

    Each op needs `targets` to be exactly the one derived folder. The first bad op raises the
    E_PATH_ESCAPE of `verified_target`, before the caller has acted on any op; ops other than
    `remove` and ops without a folder target are not looked at.
    """
    verified: list[Path] = []
    for op in ops:
        if op.op != "remove":
            continue
        folder = _derive(op.scope, op.scope_root, op.mode, op.skill, op.targets, roots)
        if folder is not None:
            verified.append(folder)
    return tuple(verified)
