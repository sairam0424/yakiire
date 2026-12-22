"""The `ins_install` row of one applied op, built from facts the caller proved (S03 step 16).

Pure functions: no clock (the row id is passed in), no file and no store read. A row never takes
a hash from the plan: `PlannedOp.source_sha256` and `PlannedOp.installed_sha256` are what the
planner expected, not what was verified. The source hash is the one the gate scanned (the
`GateToken` hash) and the installed hash is the one measured after the copy (the adapter's
`OpResult`, or the verdict of the registered Claude plugin folder for a native op).

`op.mode` decides the target, never `op.kind`: a plugin skill that was flattened into a skills
folder has kind `plugin` and mode `skills-dir`.
"""

import re
from dataclasses import replace
from pathlib import Path
from typing import Final

from yakiire.install.native_gate import NativeVerdict
from yakiire.install.seam import InstalledRow, OpResult, PlannedOp, RowStatus

_SHA256: Final = re.compile(r"[0-9a-f]{64}")


def require_sha256(value: str | None, what: str) -> str:
    """`value` when it is 64 lowercase hex characters; ValueError (naming `what`) otherwise."""
    if value is None or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{what} must be 64 lowercase hex characters")
    return value


def target_of(op: PlannedOp, verdict: NativeVerdict | None = None) -> Path:
    """The path the row records: the canonical folder, the Claude link, or the registered folder.

    A skills-dir or symlink op takes `op.targets[0]` (the canonical folder, or the Claude link,
    which the recorder treats as the row's target). The applier re-derives those targets from the
    roots before it builds the op it records. A native op has no folder of its own: its target is
    `verdict.install_path`, the absolute path of the registry entry that was hashed.
    """
    if op.mode == "native":
        if verdict is None:
            raise ValueError("a native op has no target without the verified registry entry")
        return verdict.install_path
    if verdict is not None:
        raise ValueError(f"a {op.mode} op does not take a native verdict")
    if not op.targets:
        raise ValueError(f"the {op.mode} op of {op.name!r} has no target")
    return op.targets[0]


def row_id_for(existing: InstalledRow | None, fresh_id: str) -> str:
    """The id of the row to record: the stored row's id when there is one, else `fresh_id`.

    The store keeps the id of the stored row when it upserts (a reinstall after a removal too), so
    the row handed over carries that id and the events written for it point at a real row.
    `fresh_id` is a new ULID made by the caller; this module reads no clock.
    """
    if existing is not None:
        return existing.id
    if not fresh_id:
        raise ValueError("a new row needs a fresh id")
    return fresh_id


def row_for(
    op: PlannedOp,
    result: OpResult,
    *,
    source_sha256: str,
    installed_sha256: str | None,
    target_path: Path,
    row_id: str,
    status: RowStatus = "installed",
    existing: InstalledRow | None = None,
) -> InstalledRow:
    """The row for `op` once it was applied (`result.ok`).

    `source_sha256` is the gate token's hash. `installed_sha256` is `result.installed_sha256`, or
    for a native op the verdict's hash (the adapter reports none there); when the result carries a
    hash it must be the same, and a missing or malformed hash is a ValueError. The version is the
    op's, else the stored row's (`existing`), else a ValueError: no text is invented. `declared_by`
    is the op's, else the stored row's, else the row default. `existing` must have the key of the
    row it stands for.
    """
    if not result.ok:
        raise ValueError("a failed op has no row to record")
    source = require_sha256(source_sha256, "source_sha256")
    installed = require_sha256(installed_sha256, "installed_sha256")
    if result.installed_sha256 is not None and result.installed_sha256 != installed:
        raise ValueError("installed_sha256 differs from the hash the adapter reported")
    version = op.version or (existing.version if existing is not None else None)
    if not version:
        raise ValueError(f"no version for {op.name!r}: the op has none and no stored row has one")
    row = InstalledRow(
        id=row_id,
        scope=op.scope,
        scope_root=op.scope_root,
        agent=op.agent,
        kind=op.kind,
        marketplace=op.marketplace,
        version=version,
        source_sha256=source,
        installed_sha256=installed,
        mode=op.mode,
        target_path=target_path,
        status=status,
        plugin=op.plugin,
        skill=op.skill,
    )
    if existing is not None and existing.key != row.key:
        raise ValueError("the stored row has the key of another install")
    declared = op.declared_by or (existing.declared_by if existing is not None else ())
    return replace(row, declared_by=declared) if declared else row
