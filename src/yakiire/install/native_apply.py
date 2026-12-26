"""The published plugin folder during `apply_plan` (S03 lead-1).

Claude Code loads the plugins of a directory marketplace in place, so what `native_source`
publishes is what every scope runs. This module decides when that folder changes: under
`publish_lock` it publishes the gated tree BEFORE the CLI runs, keeps it only once the op is
recorded and restores the previous copy on every other exit, and it unpublishes a plugin when its
last live native row is removed. `apply` passes its CLI, verify and record steps in as callables,
so this module never imports `apply`. It starts no process and opens no network.
"""

import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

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


def change_published[T](
    native_root: Path,
    op: PlannedOp,
    token: GateToken,
    change: Callable[[Path], T],
    recorded: Callable[[T], bool],
    noted: Callable[[T, str], T],
) -> T:
    """Publish the gated tree of `op`, then run `change` on the published folder.

    The publish is kept only when `recorded` says the op was recorded; any other result and any
    exception restore the previous copy. InstallError before `change` runs means that nothing was
    published (a busy lock or a refusal). A keep or restore that fails is told through `noted`.
    """
    plugin = _plugin_of(op)
    folder = marketplace_folder(native_root, op.marketplace) / PLUGINS_DIR / plugin
    with _locked(native_root):
        try:
            handle = publish(native_root, op.marketplace, plugin, op.version, token)
        except OSError as exc:
            raise _write_failed(native_root, exc) from exc
        try:
            done = change(folder)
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
