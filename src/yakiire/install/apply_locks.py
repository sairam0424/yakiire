"""The per-scope apply lock of `apply_plan` and the live-row check made under it (S03 exec-1
and jail-6).

THE APPLY LOCK. Every op that changes something, folder or native, runs under
`<scope_root>/.yakiire/apply.lock`, record included, so a remove cannot slip in before the
record; publish.lock and install.lock are separate files, only ever taken inside it. A busy lock
fails that one op with `lock_busy`. With `options.require_live_row` (the updater) an update whose
row is gone fails with E_TARGET_NOT_MANAGED `removed_meanwhile` before anything is published or
written.
"""

from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.install.dir_applier import JailFor
from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import Roots
from yakiire.install.seam import InstalledRow, PlannedOp

APPLY_LOCK_REL: Final = ".yakiire/apply.lock"
APPLY_LOCK_TIMEOUT_S: Final = 30.0
REASON_REMOVED_MEANWHILE: Final = "removed_meanwhile"


def take_apply_lock(
    op: PlannedOp,
    roots: Roots,
    jail_for: JailFor,
    *,
    timeout_s: float,
    acquire: Callable[..., AbstractContextManager[object]],
) -> AbstractContextManager[object]:
    """The held apply lock of the scope of `op`; a busy one is InstallError reason `lock_busy`.

    `acquire` is `skillstore.locks.acquire_lock`, handed in by the driver. Roots without that
    scope take no lock: the applier refuses such an op itself.
    """
    try:
        scope_root = roots.scope_root(op.scope)
    except ConfigError:
        return nullcontext()
    jail = jail_for(op.scope, scope_root)
    return acquire(jail, rel=APPLY_LOCK_REL, timeout_s=timeout_s)


def removed_meanwhile(
    op: PlannedOp,
    *,
    require_live_row: bool,
    find_row: Callable[[], InstalledRow | None],
    item: str,
) -> InstallError | None:
    """The refusal of an update whose item has no live row any more (`require_live_row`), else
    None. Ask under the apply lock only."""
    if not require_live_row or op.op != "update":
        return None
    row = find_row()
    if row is not None and row.status != "removed":
        return None
    return install_error(
        "E_TARGET_NOT_MANAGED",
        f"{op.name} was removed after this update was planned: nothing was written",
        {"reason": REASON_REMOVED_MEANWHILE, "item": item},
    )
