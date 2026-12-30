"""Writing `lock.json` after an apply run (S03 step 9, spec 4.2), and reading it for `--frozen`.

TWO FILES, by scope. `$YAKIIRE_HOME/lock.json` holds the user-scope installs.
`<repo>/.yakiire/lock.json` holds the installs of that repository, at its root and in the folders
below it. Each is rebuilt from the `ins_install` rows of this machine, and only by a run that
planned an item of its scope. In a repository `--frozen` checks a project item against the
repository's file, and a user item against the state folder's, or against the repository's when
the state folder's file does not list it.

WHEN. Only after a run in which no op failed. A run of noop and skip ops that the files already
confirm writes nothing, so a `--frozen` run leaves them as they are. A dry run does not get here,
and the background updater (`require_live_row`) does not rewrite them. `--frozen` compares a
skill by its hashes and not by its version, so it reports an update that changed the content of a
skill; a plugin installed as skill links is checked for presence only, so a run of noops that the
files confirm leaves its entry as it was.

HOW. A file is replaced in one step, and left alone when only `generatedAt` would change. The
repository's file is written through the folder jail of the repository, so a linked `.yakiire`
folder or lock file is refused and not followed. A lock file that cannot be read stops the write
and is left as it is; what the run installed stays installed.
"""

from __future__ import annotations

import functools
import json
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.core.clock import SystemClock, format_utc_seconds
from yakiire.install.errors import InstallError
from yakiire.install.frozen import LockSnapshot, lock_from_document, verify_frozen
from yakiire.install.lockfile import (
    LockFile,
    LockMarketplace,
    lock_from_installs,
    lock_path,
    lock_to_bytes,
    read_lock,
    write_lock,
)
from yakiire.install.plan_model import InstallPlan
from yakiire.install.sync.urls import strip_userinfo

if TYPE_CHECKING:
    from yakiire.install.apply import ApplyContext
    from yakiire.install.apply_report import ApplyReport
    from yakiire.install.roots import Roots, Scope
    from yakiire.install.seam import InstalledRow, PlannedOp

__all__ = ["frozen_view", "record_lock"]

PROJECT_LOCK_REL: Final = ".yakiire/lock.json"
PROJECT_LOCK_MODE: Final = 0o644  # a file of the repository, as readable as the others
_STAGE_REL: Final = ".yakiire/tmp"
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_IDLE_OPS: Final = frozenset({"noop", "skip"})


def record_lock(ops: Sequence[PlannedOp], report: ApplyReport, ctx: ApplyContext) -> None:
    """Bring the lock files of the scopes in `ops` up to date with the installed rows."""
    if ctx.options.require_live_row or report.exit_status != 0:
        return
    roots = ctx.roots
    if roots.state_home is None:
        return
    if all(op.op in _IDLE_OPS for op in ops) and _confirmed(ops, roots, roots.state_home):
        return
    places = _places(roots, roots.state_home)
    rows = ctx.store.installs(include_removed=False)
    held: dict[Path, list[InstalledRow]] = {}
    for scope, path in places.items():  # one path for both when the repository is the home
        held.setdefault(path, []).extend(_rows_of(scope, rows, roots))
    planned = {places[op.scope] for op in ops if op.scope in places}
    for path, found in held.items():
        if path not in planned or not (found or os.path.lexists(path)):
            continue
        if path == places["user"]:
            write_lock(path, _lock_of(found, ctx))
        else:
            _write_in_repository(path, _lock_of(found, ctx), ctx)


def frozen_view(roots: Roots, state_home: Path, warn: Callable[[str], None]) -> LockSnapshot | None:
    """What `--frozen` compares with in a run of `roots`; None when there is no lock file.

    A lock file that cannot be read is reported to `warn` and stands for an empty lock.
    """
    places = _places(roots, state_home)
    user = places["user"]
    if "project" not in places:
        return _snapshot(user, warn)
    found = _snapshot(places["project"], warn)
    if places["project"] == user or (found is None and not os.path.lexists(user)):
        return found
    entries = () if found is None else found.entries
    return LockSnapshot(entries, user_lock=functools.cache(lambda: _snapshot(user, warn)))


def _places(roots: Roots, state_home: Path) -> dict[Scope, Path]:
    places: dict[Scope, Path] = {"user": lock_path("user", roots.home, state_home)}
    if roots.project is not None:
        places["project"] = lock_path("project", roots.project, state_home)
    return places


def _snapshot(path: Path, warn: Callable[[str], None]) -> LockSnapshot | None:
    try:
        lock = read_lock(path)
    except InstallError as exc:
        warn(f"lock.json was not read: {exc}")
        return LockSnapshot(())
    return None if lock is None else lock_from_document(json.loads(lock_to_bytes(lock)))


def _confirmed(ops: Sequence[PlannedOp], roots: Roots, state_home: Path) -> bool:
    """Whether the lock files agree with every op, so that there is nothing to record."""
    view = frozen_view(roots, state_home, lambda note: None)  # the write reports what is wrong
    try:
        verify_frozen(InstallPlan(tuple(ops)), view, None)
    except InstallError:
        return False
    return True


def _rows_of(scope: Scope, rows: Sequence[InstalledRow], roots: Roots) -> list[InstalledRow]:
    if scope == "user":
        return [r for r in rows if r.scope == "user" and r.scope_root == roots.home]
    root = roots.scope_root("project")
    return [r for r in rows if r.scope == "project" and _in_repository(r.scope_root, root)]


def _in_repository(folder: Path, root: Path) -> bool:
    """`folder` is `root` or below it, with no other repository between the two."""
    chain = (folder, *folder.parents)
    return root in chain and not any((f / ".git").exists() for f in chain[: chain.index(root)])


def _one_per_copy(rows: Sequence[InstalledRow]) -> tuple[InstalledRow, ...]:
    """One row of each item, agent and content: folders of one repository can hold the same."""
    kept = {
        (r.agent, r.kind, r.marketplace, r.plugin, r.skill, r.mode)
        + (r.source_sha256, r.installed_sha256): r
        for r in sorted(rows, key=lambda r: (r.updated_at, r.id))
    }
    return tuple(kept.values())


def _lock_of(rows: Sequence[InstalledRow], ctx: ApplyContext) -> LockFile:
    """The lock of `rows`, with the address and commit of each synced marketplace they name."""
    named = {r.marketplace for r in rows}
    markets = {
        m.name: LockMarketplace(strip_userinfo(m.url), m.current_sha)
        for m in ctx.store.marketplaces()
        if m.name in named and m.current_sha and _COMMIT.fullmatch(m.current_sha)
    }
    return lock_from_installs(
        _one_per_copy(rows),
        marketplaces=markets,
        generated_at=format_utc_seconds(SystemClock().now_ms()),
    )


def _write_in_repository(path: Path, lock: LockFile, ctx: ApplyContext) -> None:
    """`write_lock` for the repository's file: staged and moved into place inside its jail."""
    existing = read_lock(path)
    data = lock_to_bytes(lock)
    stamp = lock.generated_at
    if existing is not None and lock_to_bytes(replace(existing, generated_at=stamp)) == data:
        return
    jail = ctx.jail_for("project", ctx.roots.scope_root("project"))
    staged = f"{_STAGE_REL}/{ctx.ids.new()}.lock.json"
    jail.write_file(staged, data, mode=PROJECT_LOCK_MODE)
    try:
        jail.replace(staged, PROJECT_LOCK_REL)
    except InstallError:
        jail.unlink(staged)
        raise
