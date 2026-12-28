"""The one place that builds an `ApplyContext` for a real run.

The engine's `ctx_for` and the sync updater are to take their context from `apply_context`, so
both run with the shipped native policy (`native_apply.SHIPPED_NATIVE_POLICY`). `ApplyOptions`
alone would default to `verify`; whatever options a caller hands in, the policy is set here, and
the later steps that copy the options (`replace(base.options, ...)`) keep it.

Every engine import stays inside a function, so importing this module loads no engine module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from yakiire.install.roots import AGENT_DIR_DEFAULTS
from yakiire.wiring.context import state_folder

if TYPE_CHECKING:
    import sqlite3
    from pathlib import Path

    from yakiire.core.clock import Clock
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.adapters.claude import RegistryRead
    from yakiire.install.apply import ApplyContext, ApplyOptions, SkippedGateSink
    from yakiire.install.fsjail import FsJail
    from yakiire.install.gate_plan import GateKey
    from yakiire.install.gate_token import GateToken
    from yakiire.install.roots import Roots, Scope
    from yakiire.supplychain.ledger import Ledger

__all__ = ["apply_context", "ledger_for_apply"]

_CLAUDE_DIR_VARIABLE: Final = "CLAUDE_CONFIG_DIR"
_NO_TOKENS: Final[Mapping[GateKey, GateToken]] = MappingProxyType({})


def ledger_for_apply(
    roots: Roots, conn: sqlite3.Connection, clock: Clock, ids: UlidGenerator
) -> Ledger:
    """The ledger of the state folder on the run's own connection (one database): the record of
    skipped scans here, and of removals for the withdraw sink."""
    from yakiire.supplychain.homecheck import ledger_mirror_path
    from yakiire.supplychain.ledger import Ledger

    return Ledger(conn, ledger_mirror_path(state_folder(roots)), clock, ids)


def _jail_for(scope: Scope, scope_root: Path) -> FsJail:
    from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
    from yakiire.install.fsjail import FsJail

    return FsJail(scope_root, (AGENTS_SKILLS, CLAUDE_SKILLS))


def _claude_registry(roots: Roots) -> RegistryRead:
    """Claude's plugin registry, in the Claude folder of the roots."""
    from yakiire.install.adapters.claude import read_installed_plugins

    folder = roots.agent_dir(_CLAUDE_DIR_VARIABLE)
    if folder is None:
        folder = roots.home / AGENT_DIR_DEFAULTS[_CLAUDE_DIR_VARIABLE]
    return read_installed_plugins(folder / "plugins" / "installed_plugins.json")


def _skipped_gate_sink(ledger: Ledger) -> SkippedGateSink:
    from yakiire.supplychain.gate_skipped import skipped_gate_event

    def append(
        *, kind: str, name: str, origin: str, folder_hash: str | None, tier: str | None, actor: str
    ) -> object:
        event = skipped_gate_event(
            kind=kind,
            name=name,
            origin=origin,
            folder_hash=folder_hash,
            tier=tier,
            actor=actor,
        )
        return event.append_to(ledger)

    return append


def apply_context(
    roots: Roots,
    *,
    conn: sqlite3.Connection,
    clock: Clock,
    ids: UlidGenerator,
    tokens: Mapping[GateKey, GateToken] = _NO_TOKENS,
    options: ApplyOptions | None = None,
    intervals: Mapping[str, int | None] | None = None,
) -> ApplyContext:
    """A new context for one apply run over `conn`.

    `tokens` are those the run's own gate issued (the updater's bridge puts them in itself, so it
    passes none). `options` are the caller's flags; their native policy is replaced by the shipped
    one. `intervals` goes to the state files the recorder writes.
    """
    from yakiire.install.apply import ApplyContext, ApplyOptions
    from yakiire.install.doctor_checks import PUBLISHED_DIR
    from yakiire.install.events import EventWriter
    from yakiire.install.native_apply import SHIPPED_NATIVE_POLICY
    from yakiire.install.state_file import StateFiles
    from yakiire.install.store import InstallRecorder, InstallStore

    home = state_folder(roots)
    store = InstallStore(conn, clock, ids)
    recorder = InstallRecorder(
        store, EventWriter(conn, clock, ids), StateFiles(home), intervals=intervals
    )
    chosen = ApplyOptions() if options is None else options
    return ApplyContext(
        roots=roots,
        tokens=tokens,
        store=store,
        recorder=recorder,
        ids=ids,
        jail_for=_jail_for,
        registry_for=_claude_registry,
        skipped_gate=_skipped_gate_sink(ledger_for_apply(roots, conn, clock, ids)),
        options=replace(chosen, native_policy=SHIPPED_NATIVE_POLICY),
        native_root=home.joinpath(*PUBLISHED_DIR),
    )
