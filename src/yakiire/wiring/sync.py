"""`sync` over an `Ambient`: the marketplace of `local.yaml`, the install gate and the updater.

`sync_app_for(ambient)` is `cli_sync.build_sync_app` over `sync_deps_factory(ambient)`.

THE STATE FOLDER is the first thing sync_deps_factory checks, as the lock commands that write
check it (write_home): a missing one is made private when its parent folder exists. One that is
not safe ends the run as a usage error before local.yaml is read, the database is opened or
anything is fetched, and it is left as it is.

THE MARKETPLACE comes only from `<state folder>/local.yaml`. Its name, url and ref are checked
with the rules of the sync and recorded in the store before the sync reads the rows, and only that
marketplace is synced. The catalog is capped at its `marketplace.max_tier`.

THE GATE is `gate_s12` over the state folder, wrapped so that the member skills of a plugin are
asked of the revocations too; the experiment feed gets the same gate and its revocation hook.
`gate_s12` is opened for each question, so none of its handles outlives the answer, and it is
given the catalog of the release the sync reads. A feed candidate lies outside its plugin, so the
hook also asks about every catalog plugin that holds a skill of its name. A `sqlite3.Error`
while the hook asks is a refusal.

THE UPDATER is `ReconcileUpdates`. For each recorded scope root it reads the configuration of that
root (`sync.auto_update: false` there plans nothing), gates with the project policy of that root
and applies through `apply_context`.

Every engine import stays inside a function, so importing this module loads no engine module.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NoReturn

import typer

from yakiire.install.errors import InstallError
from yakiire.wiring.context import (
    child_environ,
    config_for,
    roots_for,
    runner_for,
    state_folder,
    trusted_marketplace,
)

if TYPE_CHECKING:
    import sqlite3

    from yakiire.core.clock import Clock
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_sync import SyncOptions
    from yakiire.install.gate import CandidateLike, GateOutcome
    from yakiire.install.gate_s12 import S12Gate
    from yakiire.install.layers import EffectiveConfig
    from yakiire.install.plan_model import InstallPlan
    from yakiire.install.roots import Roots
    from yakiire.install.seam import AgentDetection, AgentId, InstalledState, PlanOptions
    from yakiire.install.store import InstallStore
    from yakiire.install.sync.engine import SyncDeps
    from yakiire.install.sync.gitrun import GitTransport
    from yakiire.install.sync.updates_apply import ReconcileUpdates
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.wiring.ambient import Ambient

__all__ = ["adapters_of", "hosts_of", "sync_app_for", "sync_deps_factory"]

STATE_VARIABLE: Final = "YAKIIRE_HOME"
DEFAULT_REF: Final = "release"
UNREADABLE_REASON: Final = "gate_unreadable"


@dataclass(frozen=True, slots=True)
class _Source:
    """The marketplace a sync fetches, its values checked."""

    name: str
    url: str
    ref: str
    max_tier: str | None


def _source_of(ambient: Ambient, roots: Roots, as_json: bool) -> _Source | None:
    """The marketplace of `local.yaml`, or None when it names no url. A file that cannot be read,
    or a value the sync does not take, ends the command."""
    from yakiire.install.exitmap import exit_status

    try:
        found = trusted_marketplace(roots)
    except InstallError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(exit_status(error.code)) from None
    if found is None or found.name is None or found.url is None:
        return None
    try:
        return _checked(ambient, found.name, found.url, found.ref, found.max_tier)
    except InstallError as error:
        _refused(found.name, error.code, as_json)


def _checked(
    ambient: Ambient, name: str, url: str, ref: str | None, max_tier: str | None
) -> _Source:
    from yakiire.install.cli_sync import ALLOW_LOCAL_SWITCH, SWITCH_ON_VALUES
    from yakiire.install.sync.urls import check_marketplace_url, check_name, check_ref

    switch = ambient.environ.get(ALLOW_LOCAL_SWITCH, "").strip().lower()
    checked = check_marketplace_url(url, allow_local=switch in SWITCH_ON_VALUES)
    return _Source(check_name(name), checked.text, check_ref(ref or DEFAULT_REF), max_tier)


def _refused(name: str, code: str, as_json: bool) -> NoReturn:
    """End the command the way `sync` reports a marketplace it turned away."""
    from yakiire.core.terminal import printable
    from yakiire.install.cli_sync import render_json
    from yakiire.install.exitmap import exit_status

    status = exit_status(code)
    if as_json:
        typer.echo(render_json((), [(name, status, code)]))
    else:
        typer.echo(f"{printable(name)}: refused ({code})", err=True)
    raise typer.Exit(status)


def _trusted_store(
    conn: sqlite3.Connection, clock: Clock, ids: UlidGenerator, name: str | None
) -> InstallStore:
    """The install store, listing only the marketplace `name` (none for None)."""
    from yakiire.install.store import InstallStore, MarketplaceRecord

    class TrustedStore(InstallStore):
        def marketplaces(self) -> tuple[MarketplaceRecord, ...]:
            return tuple(row for row in super().marketplaces() if row.name == name)

    return TrustedStore(conn, clock, ids)


def _lock_deps(folder: Path, clock: Clock, ids: UlidGenerator) -> LockDeps:
    """What the supply chain is given here: no environment, no listener, `folder` as the
    working folder."""
    from yakiire.core.events import NullSink
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.terminal_gate import SystemTerminal

    return LockDeps(
        clock=clock,
        ids=ids,
        environ=MappingProxyType({}),
        terminal=SystemTerminal(),
        sink=NullSink(),
        cwd=folder,
    )


def _require_safe_state(home: Path) -> None:
    """Make the state folder `home` when it is missing; end the command with a usage error,
    changing nothing, when it is not safe."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import write_home

    clock = SystemClock()
    try:
        write_home(home, _lock_deps(home, clock, UlidGenerator(clock)))
    except HomeUnsafe as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(error.exit_code) from None


class _OwnerGate:
    """The install gate of one state folder, as an `InstallGate` with its revocation hook.

    The project policy is read from one folder at a time: the working folder of the run, then the
    scope root the updater is at (`use_policy_of`). The gate has the catalog that the function of
    `keeping` gave last.
    """

    def __init__(self, home: Path, folder: Path, clock: Clock, ids: UlidGenerator) -> None:
        self._home = home
        self._folder = folder
        self._clock = clock
        self._ids = ids
        self._catalog: Catalog | None = None

    def keeping(self, cap: Callable[[Catalog], Catalog]) -> Callable[[Catalog], Catalog]:
        """`cap`, with the catalog it gives kept for the questions that follow."""

        def capped(catalog: Catalog) -> Catalog:
            found = cap(catalog)
            self._catalog = found
            return found

        return capped

    def use_policy_of(self, folder: Path) -> None:
        self._folder = folder

    @contextmanager
    def _opened(self) -> Iterator[S12Gate]:
        from yakiire.install.gate_s12 import open_gate

        deps = _lock_deps(self._folder, self._clock, self._ids)
        with open_gate(self._home, deps, catalog=self._catalog) as gate:
            yield gate

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        """The S12 answer with the member check; a gate that cannot be read denies."""
        import sqlite3

        from yakiire.core.errors import YakiireError
        from yakiire.install.gate import GateOutcome
        from yakiire.install.member_gate import MemberRevocationGate

        try:
            with self._opened() as gate:
                return MemberRevocationGate(gate, gate.revoked).decide(candidate)
        except (YakiireError, OSError, sqlite3.Error) as error:
            observed = {"error": type(error).__name__}
            return GateOutcome("deny", UNREADABLE_REASON, observed=observed)

    def revoked(self, candidate: CandidateLike, digest: str) -> str | None:
        """The first refusal of the candidate or of a plugin that holds it, else None."""
        import sqlite3

        try:
            with self._opened() as gate:
                asked = (candidate, *self._holders_of(candidate))
                answers = (gate.revoked(each, digest) for each in asked)
                return next((each for each in answers if each is not None), None)
        except sqlite3.Error:
            return f"unchecked:{UNREADABLE_REASON}"

    def _holders_of(self, candidate: CandidateLike) -> tuple[CandidateLike, ...]:
        """For a feed candidate, each plugin of the catalog that holds a skill of its name. They
        are asked about revocations only, so each is given the most restrictive tier."""
        from yakiire.install.gate import GateCandidate
        from yakiire.install.sync.feed import FeedCandidate

        catalog = self._catalog
        if catalog is None or not isinstance(candidate, FeedCandidate):
            return ()
        holding = {skill.plugin for skill in catalog.skills_named(candidate.name)}
        return tuple(
            GateCandidate(
                "plugin", plugin.name, catalog.name, "external", plugin.path, plugin.version
            )
            for plugin in catalog.plugins
            if plugin.name in holding
        )


def adapters_of(
    ambient: Ambient, roots: Roots
) -> Callable[[DirectoryApplier | None], Mapping[AgentId, AgentAdapter]]:
    """A builder of the five adapters, in the agent folders of `roots`."""
    from yakiire.install import adapters
    from yakiire.install.adapters.claude import ClaudeAdapter
    from yakiire.install.adapters.cursor import CursorAdapter
    from yakiire.install.adapters.gemini import GeminiAdapter
    from yakiire.install.doctor_checks import PUBLISHED_DIR
    from yakiire.install.native_source import marketplace_folder

    def claude(deps: adapters.AdapterDeps) -> AgentAdapter:
        return ClaudeAdapter(
            deps.runner,
            marketplace_current=deps.marketplace_current,
            config_dir=roots.agent_dir("CLAUDE_CONFIG_DIR"),
            applier=deps.applier,
        )

    def cursor(deps: adapters.AdapterDeps) -> AgentAdapter:
        return CursorAdapter(deps.runner, applier=deps.applier)

    def gemini(deps: adapters.AdapterDeps) -> AgentAdapter:
        folder = roots.agent_dir("GEMINI_CLI_HOME")
        return GeminiAdapter(deps.runner, applier=deps.applier, gemini_home=folder)

    with_claude = adapters.registered(adapters.ADAPTER_FACTORIES, "claude-code", claude)
    with_cursor = adapters.registered(with_claude, "cursor", cursor)
    table = adapters.registered(with_cursor, "gemini", gemini)
    runner = runner_for(ambient, roots)
    native = partial(marketplace_folder, state_folder(roots).joinpath(*PUBLISHED_DIR))

    def build(applier: DirectoryApplier | None) -> Mapping[AgentId, AgentAdapter]:
        return adapters.build_adapters(adapters.AdapterDeps(runner, native, applier), table)

    return build


def hosts_of(
    ambient: Ambient, roots: Roots, adapters: Mapping[AgentId, AgentAdapter]
) -> dict[AgentId, AgentDetection]:
    """What is installed here. Cursor is asked as `agent detect` asks it: an `agent` link to
    `cursor-agent` is run by its path on the PATH, not by the linked file, which the runner
    refuses when its folder is not on the PATH."""
    from yakiire.install.adapters import detect_all
    from yakiire.install.detect import detect_agent

    env = child_environ(ambient, roots)
    cursor = detect_agent("cursor", env, runner_for(ambient, roots))
    return {**detect_all(adapters, env), "cursor": cursor}


def _config_at(ambient: Ambient, roots: Roots, folder: Path) -> EffectiveConfig:
    """The effective configuration of the scope root `folder`."""
    scoped = replace(roots, cwd=folder)
    return config_for(scoped, child_environ(ambient, scoped)).cfg


def _plan_updates(
    cfg: EffectiveConfig,
    catalog: Catalog,
    hosts: Mapping[AgentId, AgentDetection],
    state: InstalledState,
    opts: PlanOptions,
    arms: Mapping[str, object] | None = None,
    *,
    roots: Roots,
) -> InstallPlan:
    """`plan_reconcile`, or an empty plan where `sync.auto_update` is false."""
    from yakiire.core.arms import ArmDecision
    from yakiire.install.plan_model import InstallPlan
    from yakiire.install.reconcile import plan_reconcile

    if not cfg.sync.auto_update:
        return InstallPlan((), ())
    decided = {key: arm for key, arm in (arms or {}).items() if isinstance(arm, ArmDecision)}
    return plan_reconcile(cfg, catalog, hosts, state, opts, decided, roots=roots)


def _updater(
    ambient: Ambient,
    roots: Roots,
    gate: _OwnerGate,
    *,
    conn: sqlite3.Connection,
    clock: Clock,
    ids: UlidGenerator,
) -> ReconcileUpdates:
    from yakiire.install.store import InstallStore
    from yakiire.install.sync.updates_apply import ReconcileUpdates
    from yakiire.wiring.apply_context import apply_context

    adapters_for = adapters_of(ambient, roots)

    def load_config(folder: Path) -> EffectiveConfig:
        gate.use_policy_of(folder)
        return _config_at(ambient, roots, folder)

    return ReconcileUpdates(
        store=InstallStore(conn, clock, ids),
        roots=roots,
        hosts=lambda: hosts_of(ambient, roots, adapters_for(None)),
        load_config=load_config,
        apply_context=lambda _: apply_context(roots, conn=conn, clock=clock, ids=ids),
        gate=gate,
        adapters_for=adapters_for,
        db=conn,
        plan=_plan_updates,
    )


def _sync_deps(
    ambient: Ambient, roots: Roots, source: _Source | None, transport: GitTransport | None
) -> SyncDeps:
    from yakiire.core.clock import SystemClock
    from yakiire.core.config import db_path
    from yakiire.core.db import open_db
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.events import EventWriter
    from yakiire.install.state_file import StateFiles
    from yakiire.install.store import InstallRecorder, InstallStore
    from yakiire.install.sync.engine import SyncDeps, cap_by_tier
    from yakiire.install.sync.gitrun import ProcGit, sync_git_env
    from yakiire.install.sync.release import SyncLayout

    home = state_folder(roots)
    layout = SyncLayout(home)
    clock = SystemClock()
    ids = UlidGenerator(clock)
    conn = open_db(db_path(home))
    store = _trusted_store(conn, clock, ids, None if source is None else source.name)
    if source is not None:
        with store.transaction():
            store.upsert_marketplace(source.name, source.url, source.ref)
    events = EventWriter(conn, clock, ids)
    recorder = InstallRecorder(InstallStore(conn, clock, ids), events, StateFiles(home))
    gate = _OwnerGate(home, home if roots.cwd is None else roots.cwd, clock, ids)
    if transport is None:
        transport = ProcGit(sync_git_env(cwd=layout.root, source=ambient.environ))
    return SyncDeps(
        transport=transport,
        layout=layout,
        store=store,
        events=events,
        refresh_state=recorder.refresh_state,
        gate=gate,
        clock=clock,
        cap_catalog=gate.keeping(cap_by_tier(None if source is None else source.max_tier)),
        revoked=gate.revoked,
        updater=_updater(ambient, roots, gate, conn=conn, clock=clock, ids=ids),
    )


def sync_deps_factory(
    ambient: Ambient, *, transport: GitTransport | None = None
) -> Callable[[SyncOptions], SyncDeps]:
    """The `deps_factory` of `build_sync_app`; `transport` replaces git."""

    def build(options: SyncOptions) -> SyncDeps:
        roots = replace(roots_for(ambient, None, None), state_home=options.home)
        _require_safe_state(options.home)
        source = _source_of(ambient, roots, options.json)
        return _sync_deps(ambient, roots, source, transport)

    return build


def _sync_environ(ambient: Ambient) -> Mapping[str, str]:
    """What `cli_sync` reads the state folder and its switches from."""
    state = ambient.roots.state_home
    if ambient.environ.get(STATE_VARIABLE) or state is None:
        return ambient.environ
    return MappingProxyType({**ambient.environ, STATE_VARIABLE: str(state)})


def sync_app_for(
    ambient: Ambient,
    *,
    transport: GitTransport | None = None,
    spawner: Callable[..., int] | None = None,
) -> typer.Typer:
    """The `sync` group over `ambient`; `transport` replaces git and `spawner` the detached
    start of `--background`."""
    from yakiire.core import proc
    from yakiire.install.cli_sync import build_sync_app

    return build_sync_app(
        sync_deps_factory(ambient, transport=transport),
        proc.spawn_detached if spawner is None else spawner,
        env=_sync_environ(ambient),
    )
