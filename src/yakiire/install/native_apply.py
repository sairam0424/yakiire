"""The published plugin folder during `apply_plan` (S03 lead-1).

Claude Code loads the plugins of a directory marketplace in place, so what `native_source`
publishes is what every scope runs. This module decides when that folder changes: under
`publish_lock` it publishes the gated tree BEFORE the CLI runs, keeps it only once the op is
recorded and restores the previous copy on every other exit, and it unpublishes a plugin when its
last live native row is removed. `apply` passes its CLI, verify and record steps in as callables,
so this module never imports `apply`. It starts no process and opens no network.

It also holds the two registry rules of a native install. Before it, `vetted_registry` refuses when
Claude holds a plugin of the marketplace that yakiire did not install: the install would take over
the marketplace name, and a roll back would uninstall it (S03 config-2, gate-6). After a failed
one, `added_by` names what the CLI added, a dependency too, so nothing is left behind (gate-2).
"""

import os
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from yakiire.install.adapters.claude import (
    AGENT,
    CLAUDE_SCOPES,
    RegisteredPlugin,
    RegistryRead,
    same_folder,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate_token import GateToken
from yakiire.install.native_gate import NativePolicy
from yakiire.install.native_source import (
    PLUGINS_DIR,
    Published,
    marketplace_folder,
    publish,
    publish_lock,
    unpublish,
)
from yakiire.install.registry_guard import DISTRUSTED_STATUSES
from yakiire.install.seam import InstalledRow, PlannedOp

SHIPPED_NATIVE_POLICY: Final[NativePolicy] = "refuse"
"""What the composition root (not yet written) must pass as `ApplyOptions.native_policy`.

Direct Claude plugin install stays refused until the owner has run the probe with the real
`claude` program (owner decision of 26 December 2026, lead-1). The tests of this package use a
double for it, so nothing here shows that Claude reads the published folder. The default of
`ApplyOptions` stays `verify`: the refusal is a choice of the shipped program, to be lifted there.
"""

NOTE_RESTORE_FAILED: Final = "native_restore_failed"
NOTE_PREVIOUS_LEFT: Final = "native_previous_copy_left"
NOTE_UNPUBLISH_FAILED: Final = "native_unpublish_failed"
REASON_FOREIGN: Final = "foreign_native_install"
WRITTEN_SCOPES: Final = frozenset(CLAUDE_SCOPES.values())  # never managed, never project


def vetted_registry(
    op: PlannedOp, registry: RegistryRead, rows: Iterable[InstalledRow]
) -> RegistryRead | None:
    """What the registry held before a native install, None when it cannot be trusted.

    Every user or local entry of the op's marketplace must belong to a live native row of the same
    plugin and scope (a local entry that names its project: of that project), else
    E_TARGET_NOT_MANAGED `foreign_native_install`.
    """
    if registry.status in DISTRUSTED_STATUSES:
        return None
    live = tuple(
        row
        for row in rows
        if (row.agent, row.mode, row.marketplace) == (AGENT, "native", op.marketplace)
        and row.status != "removed"
    )
    foreign = tuple(
        entry
        for entry in _written(registry, op.marketplace)
        if not any(_covers(row, entry) for row in live)
    )
    if foreign:
        raise _foreign(op, foreign)
    return registry


def added_by(
    op: PlannedOp, before: RegistryRead, after: RegistryRead
) -> tuple[RegisteredPlugin, ...]:
    """The entries a failed install of `op` left that were not there before, one per plugin.

    Only entries of the op's marketplace at the op's scope, a local one only for its project.
    Nothing when `after` is not ok.
    """
    if after.status != "ok":
        return ()
    scope = CLAUDE_SCOPES[op.scope]
    held = frozenset(_identity(entry) for entry in before.plugins)
    added = (
        entry
        for entry in _written(after, op.marketplace)
        if entry.scope == scope
        and _identity(entry) not in held
        and (scope != "local" or _in_project(entry, op.scope_root))
    )
    return tuple({entry.plugin: entry for entry in added}.values())


def _written(registry: RegistryRead, marketplace: str) -> tuple[RegisteredPlugin, ...]:
    """The entries of `marketplace` at a scope yakiire installs to."""
    return tuple(
        entry
        for entry in registry.plugins
        if entry.marketplace == marketplace and entry.scope in WRITTEN_SCOPES
    )


def _covers(row: InstalledRow, entry: RegisteredPlugin) -> bool:
    if (row.plugin, CLAUDE_SCOPES[row.scope]) != (entry.plugin, entry.scope):
        return False
    return entry.scope != "local" or _in_project(entry, row.scope_root)


def _in_project(entry: RegisteredPlugin, root: Path) -> bool:
    """True when the entry names `root` (by realpath) or names no project."""
    return entry.project_path is None or same_folder(entry.project_path, root)


def _identity(entry: RegisteredPlugin) -> tuple[str, str, str | None]:
    project = None if entry.project_path is None else os.path.realpath(entry.project_path)
    return entry.key, entry.scope, project


def _foreign(op: PlannedOp, entries: tuple[RegisteredPlugin, ...]) -> InstallError:
    commands = "; ".join(dict.fromkeys(_uninstall_command(entry) for entry in entries))
    return install_error(
        "E_TARGET_NOT_MANAGED",
        f"{_plugin_of(op)}@{op.marketplace} was not installed: Claude Code has plugins of "
        f"{op.marketplace} that yakiire did not install, and this install would take over that "
        f"marketplace name. Uninstall them first: {commands}",
        {"reason": REASON_FOREIGN, "foreign": tuple(entry.key for entry in entries)},
    )


def _uninstall_command(entry: RegisteredPlugin) -> str:
    command = f"`claude plugin uninstall {entry.key} -s {entry.scope}`"
    if entry.scope != "local":
        return command
    return f"{command} (run in {entry.project_path or 'its project folder'})"


def change_published[S, T](
    native_root: Path,
    op: PlannedOp,
    token: GateToken,
    check: Callable[[], S],
    change: Callable[[Path, S], T],
    recorded: Callable[[T], bool],
    noted: Callable[[T, str], T],
) -> T:
    """Publish the gated tree of `op`, then run `change` on the published folder.

    `check` runs under the lock before the publish: what it raises publishes nothing, and what it
    returns reaches `change`. The publish is kept only when `recorded` says the op was recorded;
    any other result and any exception restore the previous copy. InstallError before `change` runs
    means that nothing was published (a busy lock or a refusal). A keep or restore that fails is
    told through `noted`.
    """
    plugin = _plugin_of(op)
    folder = marketplace_folder(native_root, op.marketplace) / PLUGINS_DIR / plugin
    with _locked(native_root):
        seen = check()
        try:
            handle = publish(native_root, op.marketplace, plugin, op.version, token)
        except OSError as exc:
            raise _write_failed(native_root, exc) from exc
        try:
            done = change(folder, seen)
        except BaseException as stopped:
            failed = _restore(handle)
            if failed is not None:
                stopped.add_note(f"{NOTE_RESTORE_FAILED}: {failed}")
            raise
        if not recorded(done):
            return done if _restore(handle) is None else noted(done, NOTE_RESTORE_FAILED)
        try:
            handle.keep()
        except (InstallError, OSError):
            return noted(done, NOTE_PREVIOUS_LEFT)  # not listed in the manifest, so never loaded
        return done


def unpublish_unused(
    native_root: Path, op: PlannedOp, rows: Callable[[], Iterable[InstalledRow]]
) -> str | None:
    """After a recorded native remove: unpublish the plugin when no live native row names it.

    `rows` is read under the lock, so an install that holds it is recorded by then. The remove
    stands either way: a failure is returned as a note, None means there was none.
    """
    plugin = _plugin_of(op)
    try:
        with _locked(native_root):
            if not any(
                row.mode == "native"
                and row.status != "removed"
                and (row.plugin, row.marketplace) == (plugin, op.marketplace)
                for row in rows()
            ):
                unpublish(native_root, op.marketplace, plugin)
    except (InstallError, OSError, sqlite3.Error):
        return NOTE_UNPUBLISH_FAILED
    return None


def _plugin_of(op: PlannedOp) -> str:
    return op.plugin or op.name


@contextmanager
def _locked(native_root: Path) -> Iterator[None]:
    try:
        lock = publish_lock(native_root)
    except OSError as exc:
        raise _write_failed(native_root, exc) from exc
    with lock:
        yield


def _restore(handle: Published) -> str | None:
    """Undo the publish; the type name of what stopped that, None when it worked."""
    try:
        handle.restore()
    except (InstallError, OSError) as error:
        return type(error).__name__
    return None


def _write_failed(native_root: Path, exc: OSError) -> InstallError:
    return install_error(
        "E_PATH_ESCAPE",
        f"the published plugin folder cannot be written: {exc.strerror or 'error'}",
        {"reason": "write_failed", "path": str(native_root), "errno": exc.errno},
    )
