"""The install engine of one command: what `InstallCliDeps.engine_for(roots, choice)` returns.

`engine_for` here takes the `Ambient` first, then the two arguments of that field, and by keyword
the `ExitStack` and the warning sink, so
`functools.partial(engine_for, ambient, resources=..., warn=...)` fills it. It binds the layers and
the capped catalog, detection on the PATH of the command, the `yakiire.db` of the state folder, the
five adapters, the gate, the apply context, the withdraw sink and the two lock files.

RESOURCES. The database and the gate's read-only view are entered on `resources`; the caller
closes it when the command is over.

THE GATE. It is the supply chain gate (`install.gate_s12`) wrapped in the member-revocation
gate. A run with `--no-scan` asks the same gate, which allows nothing it did not scan. With a
synced copy, the gate and the lock verifier are both given the capped catalog, to look up the
names it has for an item; the lock verifier also finds in it the trees that hold the planned
content.

LOCK FILES. A run inside a project reads the lock files of that project, any other run those of
the state folder. A `lock.json` that cannot be read is reported and stands for an empty lock.

Every engine import stays inside a function, so importing this module loads no engine module.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from yakiire.wiring.context import (
    child_environ,
    config_for,
    runner_for,
    state_folder,
    trusted_marketplace,
)

if TYPE_CHECKING:
    import sqlite3

    from yakiire.core.clock import Clock
    from yakiire.install.add_skill import InstallDeps
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_ask import GateChoice
    from yakiire.install.cli_deps import ConfigBundle, EngineParts
    from yakiire.install.frozen import LockSnapshot
    from yakiire.install.gate import InstallGate
    from yakiire.install.gate_s12 import S12Gate
    from yakiire.install.observe import Observation
    from yakiire.install.roots import Roots, Scope
    from yakiire.install.seam import InstalledRow, LockVerifier
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.wiring.ambient import Ambient

__all__ = ["engine_for"]

# The observed states that say something about the bytes on disk (a missing folder has no hash).
_MEASURED: Final = frozenset({"missing", "intact", "drifted"})


class _NoTerminal:
    """The terminal of the gate's reads: it is never asked (the choice carries the answerers)."""

    def stdin_is_tty(self) -> bool:
        return False

    def stdout_is_tty(self) -> bool:
        return False

    def read_line(self, limit: int) -> str | None:
        return None

    def write(self, text: str) -> None:
        """Nothing is shown: notes go to the `warn` of `engine_for`."""


def _lock_deps(ambient: Ambient, roots: Roots, clock: Clock) -> LockDeps:
    """What the supply chain reads the state folder with, from `ambient`, `roots` and `clock`."""
    from yakiire.core.events import NullSink
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.lock_context import LockDeps

    cwd = roots.project if roots.project is not None else roots.cwd
    if cwd is None:
        raise ValueError("the roots name no working folder")
    return LockDeps(
        clock=clock,
        ids=UlidGenerator(clock),
        environ=child_environ(ambient, roots),
        terminal=_NoTerminal(),
        sink=NullSink(),
        cwd=cwd,
    )


def _open_database(roots: Roots, lock_deps: LockDeps, resources: ExitStack) -> sqlite3.Connection:
    """The `yakiire.db` of a safe state folder, closed with `resources`."""
    from yakiire.core.config import db_path
    from yakiire.core.db import open_db
    from yakiire.supplychain.lock_context import write_home

    home = state_folder(roots)
    write_home(home, lock_deps)
    conn = open_db(db_path(home))
    resources.callback(conn.close)
    return conn


def _catalog_of(bundle: ConfigBundle) -> Catalog | None:
    """The capped catalog of `bundle`, or None without a synced copy."""
    from yakiire.install.errors import InstallError

    try:
        return bundle.catalog_for(None)
    except InstallError:
        return None


def _gate(
    roots: Roots,
    lock_deps: LockDeps,
    resources: ExitStack,
    *,
    catalog: Catalog | None,
    no_scan: bool,
    warn: Callable[[str], None],
) -> InstallGate:
    from yakiire.install.gate_s12 import open_gate
    from yakiire.install.member_gate import MemberRevocationGate

    home = state_folder(roots)
    opened = open_gate(home, lock_deps, no_scan=no_scan, catalog=catalog)
    full: S12Gate = resources.enter_context(opened)
    for note in full.policy_warnings:
        warn(note)
    return MemberRevocationGate(full, full.revoked)


def _observation(conn: sqlite3.Connection) -> Observation:
    from yakiire.core.folderhash import FolderHasher
    from yakiire.install.observe import observe
    from yakiire.install.store import read_install_rows

    return observe(read_install_rows(conn), FolderHasher())


def _shared_hash(row: InstalledRow) -> Mapping[Path, str | None]:
    """The measurement of a linked row: the hash of the shared folder its link stands for, None
    when that folder is gone, and a value no record holds when the link points elsewhere or the
    folder holds a link or special file or cannot be hashed."""
    from yakiire.core.folderhash import FolderHasher, HashRefused
    from yakiire.install.adapters.base import AGENTS_SKILLS

    folder = row.scope_root / AGENTS_SKILLS / row.target_path.name
    if not (folder.exists() or folder.is_symlink()):
        return {row.target_path: None}
    unmatched: Mapping[Path, str | None] = {row.target_path: ""}
    try:
        if folder.is_symlink() or row.target_path.resolve() != folder.resolve():
            return unmatched
        manifest = FolderHasher().manifest(folder)
    except (HashRefused, OSError, RuntimeError):  # RuntimeError: a link loop on Python 3.12
        return unmatched
    if manifest.symlinks or manifest.special:
        return unmatched
    return {row.target_path: manifest.folder_hash}


def _disk_of(conn: sqlite3.Connection) -> Mapping[Path, str | None]:
    """The hash seen now at each recorded target that is intact, drifted or missing, None when it
    is gone; a linked one gets what `_shared_hash` gives."""
    found: dict[Path, str | None] = {}
    for entry in _observation(conn).entries:
        if entry.state == "linked":
            found = {**found, **_shared_hash(entry.row)}
        elif entry.state in _MEASURED:
            found = {**found, entry.row.target_path: entry.observed_sha256}
    return MappingProxyType(found)


def _install_deps(
    ambient: Ambient,
    roots: Roots,
    choice: GateChoice,
    bundle: ConfigBundle,
    conn: sqlite3.Connection,
    gate: InstallGate,
    clock: Clock,
) -> InstallDeps:
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.adapters import AdapterDeps, build_adapters, detect_all
    from yakiire.install.add_skill import InstallDeps
    from yakiire.install.sync.release import SyncLayout
    from yakiire.wiring.apply_context import apply_context

    ids = UlidGenerator(clock)
    adapter_deps = AdapterDeps(
        runner=runner_for(ambient, roots),
        marketplace_current=SyncLayout(state_folder(roots)).current,
    )
    marketplace = trusted_marketplace(roots)
    return InstallDeps(
        catalog_for=bundle.catalog_for,
        configured_marketplace="" if marketplace is None else marketplace.name or "",
        base_cfg=bundle.cfg,
        hosts=detect_all(build_adapters(adapter_deps), child_environ(ambient, roots)),
        state_for=lambda: _observation(conn).state,
        disk_for=partial(_disk_of, conn),
        adapters_for=lambda applier: build_adapters(
            AdapterDeps(adapter_deps.runner, adapter_deps.marketplace_current, applier)
        ),
        db=conn,
        gate=gate,
        asker=choice.asker,
        override=choice.override,
        ctx_for=lambda tokens: apply_context(roots, conn=conn, clock=clock, ids=ids, tokens=tokens),
    )


def _lock_place(roots: Roots) -> tuple[Scope, Path]:
    """The scope whose lock files a run reads, with the folder that scope is rooted in."""
    if roots.project is not None:
        return "project", roots.project
    return "user", state_folder(roots)


def _lock_snapshot(roots: Roots, warn: Callable[[str], None]) -> LockSnapshot | None:
    from yakiire.install.errors import InstallError
    from yakiire.install.frozen import LockSnapshot, lock_from_document
    from yakiire.install.lockfile import lock_path, lock_to_bytes, read_lock

    scope, scope_root = _lock_place(roots)
    path = lock_path(scope, scope_root, state_folder(roots))
    try:
        lock = read_lock(path)
    except InstallError as exc:
        warn(f"lock.json was not read: {exc}")
        return LockSnapshot(())
    return None if lock is None else lock_from_document(json.loads(lock_to_bytes(lock)))


def _skills_lock(
    roots: Roots, catalog: Catalog | None, lock_deps: LockDeps, resources: ExitStack
) -> LockVerifier | None:
    """The verifier of `skills.lock`, or None without that file or without a synced copy."""
    from yakiire.install.gate_s12 import catalog_trees, open_lock_verifier
    from yakiire.supplychain.lock_context import lock_path

    scope, scope_root = _lock_place(roots)
    home = state_folder(roots)
    path = lock_path(scope, home, scope_root)
    if catalog is None or not (path.exists() or path.is_symlink()):
        return None
    trees = catalog_trees(catalog)
    opened = open_lock_verifier(path, home, lock_deps, trees=trees, catalog=catalog)
    return resources.enter_context(opened)


def engine_for(
    ambient: Ambient,
    roots: Roots,
    choice: GateChoice,
    *,
    resources: ExitStack,
    warn: Callable[[str], None],
    clock: Clock | None = None,
) -> EngineParts:
    """The engine parts of one command for `choice`, over the folders of `roots`.

    `warn` receives the notes of the project policy and of a lock file that cannot be read.
    """
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.cli_deps import EngineParts
    from yakiire.install.withdraw import LedgerWithdrawSink
    from yakiire.wiring.apply_context import ledger_for_apply

    now = SystemClock() if clock is None else clock
    bundle = config_for(roots, child_environ(ambient, roots))
    lock_deps = _lock_deps(ambient, roots, now)
    conn = _open_database(roots, lock_deps, resources)
    catalog = _catalog_of(bundle)
    gate = _gate(roots, lock_deps, resources, catalog=catalog, no_scan=choice.no_scan, warn=warn)
    ledger = ledger_for_apply(roots, conn, now, UlidGenerator(now))
    return EngineParts(
        install_deps=_install_deps(ambient, roots, choice, bundle, conn, gate, now),
        withdraw=LedgerWithdrawSink(ledger),
        lock=_lock_snapshot(roots, warn),
        skills_lock=_skills_lock(roots, catalog, lock_deps, resources),
    )
