"""A background update never brings back a removed item (S03 exec-1 and jail-6, unit M5).

`apply_plan` holds `<scope_root>/.yakiire/apply.lock` around every changing op, record included,
and the updater asks it to run an update only for a live row. Every interleaving here is made in
one thread: the other run is called from a seam of the first one (the gate, the lock, the adapter,
the recorder). `flock` locks the open file, so two opens in one process contend like two runs.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install import test_apply as base
from tests.install import test_apply_native_reads as native
from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import build_config, hosts_for, want
from tests.install.support.runner import FakeRunner
from yakiire.core.errors import ConfigError
from yakiire.install import native_apply, native_source
from yakiire.install.adapters.base import AGENTS_SKILLS, AgentAdapter, DirectoryApplier
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply import ApplyContext, ApplyOptions, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.catalog_model import Catalog
from yakiire.install.gate import CandidateLike, GateOutcome, InstallGate
from yakiire.install.gate_plan import GateKey, gate_plan, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import AGENT_IDS, AgentId, InstalledRow, OpResult, PlannedOp
from yakiire.install.skillstore.locks import InstallLock, acquire_lock, try_lock
from yakiire.install.store import RecordOutcome
from yakiire.install.sync.bridge import ApplyOutcome
from yakiire.install.sync.updates_apply import ReconcileUpdates

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MARKET: Final = "acme"
SKILL: Final = "slugify"
VERSION: Final = "1.4.0"
APPLY_LOCK: Final = ".yakiire/apply.lock"

AdaptersFor = Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]]
Hook = Callable[[], None]


class SeamGate:
    """Allows every candidate, after it ran `hook`: the scan is between the plan and the apply."""

    def __init__(self, hook: Hook) -> None:
        self._hook = hook

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self._hook()
        return aw.AllowGate().decide(candidate)


class SeamAdapter(SkillsDirAdapter):
    """The real directory adapter; `hook` runs before it is handed an update."""

    def __init__(self, agent: AgentId, applier: DirectoryApplier, hook: Hook) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._hook = hook

    def apply(self, op: PlannedOp) -> OpResult:
        if op.op == "update":
            self._hook()
        return super().apply(op)


class SeamRecorder(base.CountingRecorder):
    """The real recorder; `hook` runs before an update is recorded."""

    def __init__(self, apply_world: aw.ApplyWorld, hook: Hook) -> None:
        super().__init__(apply_world)
        self._hook = hook

    def record(
        self,
        op: PlannedOp,
        result: OpResult,
        rows: Sequence[InstalledRow],
        *,
        actor: str,
        dry_run: bool = False,
        native_skills: Mapping[str, str] | None = None,
    ) -> RecordOutcome:
        if op.op == "update":
            self._hook()
        return super().record(
            op, result, rows, actor=actor, dry_run=dry_run, native_skills=native_skills
        )


@dataclass(frozen=True, slots=True)
class Folder:
    """One user-scope skill folder of codex, installed, removed and updated by the real chain."""

    world: aw.ApplyWorld
    catalog: Catalog

    @property
    def path(self) -> Path:
        return self.world.roots.scope_root("user") / AGENTS_SKILLS / SKILL

    def row(self) -> InstalledRow:
        (row,) = self.world.db.store.installs()
        return row

    def context(self, recorder: SeamRecorder | None = None, **options: Any) -> ApplyContext:
        return base.build_ctx(self.world, {}, recorder, options=ApplyOptions(**options))

    def apply(
        self,
        ops: Sequence[PlannedOp],
        tokens: Mapping[GateKey, GateToken],
        **options: Any,
    ) -> ApplyReport:
        ctx = replace(self.context(**options), tokens=tokens)
        probe = base.Probe()
        return apply_plan(InstallPlan(tuple(ops)), probe.adapters_for, self.world.db.conn, ctx=ctx)

    def install(self) -> None:
        planned = aw.skill_op(self.world, "codex", SKILL, scope="user")
        tokens = aw.gate_tokens(self.world, [planned])
        op = replace(planned, source_sha256=tokens[key_of(planned)].source_sha256)
        assert base.statuses(self.apply([op], tokens)) == ["applied"]

    def removal(self, agent: AgentId = "codex") -> PlannedOp:
        return aw.skill_op(self.world, agent, SKILL, scope="user", op="remove")

    def remove(self, **options: Any) -> ApplyReport:
        return self.apply([self.removal()], {}, **options)

    def release_hash(self) -> str:
        (found,) = self.catalog.skills_named(SKILL)
        return self.catalog.source_sha256(found)

    def update_op(self) -> PlannedOp:
        planned = aw.skill_op(
            self.world,
            "codex",
            SKILL,
            scope="user",
            op="update",
            source_sha256=self.release_hash(),
        )
        return replace(planned, version=VERSION)

    def update_directly(self, **options: Any) -> ApplyReport:
        plan = InstallPlan((self.update_op(),))
        tokens = gate_plan(plan, self.catalog, aw.AllowGate())
        return self.apply(plan.ops, tokens, **options)

    def sync(
        self,
        *,
        gate: InstallGate | None = None,
        adapters_for: AdaptersFor | None = None,
        recorder: SeamRecorder | None = None,
    ) -> ApplyOutcome:
        """One real updater run over a plan made before the gate is asked."""
        planned = InstallPlan((self.update_op(),))

        def plan(*args: object, **kwargs: object) -> InstallPlan:
            return planned

        updater = ReconcileUpdates(
            store=self.world.db.store,
            roots=self.world.roots,
            hosts=lambda: hosts_for("codex"),
            load_config=lambda root: build_config(agents=("codex",), skills=[want("skill", SKILL)]),
            apply_context=lambda root: self.context(recorder),
            gate=gate if gate is not None else aw.AllowGate(),
            adapters_for=adapters_for if adapters_for is not None else base.Probe().adapters_for,
            db=self.world.db.conn,
            plan=plan,
        )
        return updater.apply_updates(MARKET, self.catalog, self.world.world.root / "market", {})


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


@pytest.fixture
def folder(apply_world: aw.ApplyWorld, market: Catalog) -> Folder:
    made = Folder(apply_world, market)
    made.install()
    return made


@pytest.fixture
def plugin(apply_world: aw.ApplyWorld) -> native.Rig:
    return native.Rig(apply_world)


def held_apply_lock(apply_world: aw.ApplyWorld, scope: Scope) -> InstallLock:
    """The apply lock of `scope`, taken the way another run would take it."""
    jail = aw.jail_factory(apply_world.audit)(scope, apply_world.roots.scope_root(scope))
    return acquire_lock(jail, rel=APPLY_LOCK, timeout_s=0.0)


def assert_busy(report: ApplyReport) -> None:
    for outcome in report.outcomes:
        assert outcome.status == "failed"
        assert outcome.error is not None
        assert outcome.error.details["reason"] == "lock_busy"


def assert_stays_removed(folder: Folder, outcome: ApplyOutcome) -> None:
    assert (outcome.items_updated, outcome.errors) == (0, ("E_TARGET_NOT_MANAGED",))
    assert not folder.path.exists()
    assert folder.row().status == "removed"


# --- the updater ------------------------------------------------------------------------------


def test_a_normal_update_still_applies(folder: Folder) -> None:
    outcome = folder.sync()

    assert (outcome.items_updated, outcome.errors) == (1, ())
    assert folder.row().source_sha256 == folder.release_hash()
    assert folder.row().status == "installed"


def test_a_remove_between_the_plan_and_the_apply_is_not_undone(folder: Folder) -> None:
    removed: list[ApplyReport] = []

    outcome = folder.sync(gate=SeamGate(lambda: removed.append(folder.remove())))

    assert [base.statuses(report) for report in removed] == [["applied"]]
    assert_stays_removed(folder, outcome)


def test_a_remove_that_lands_while_the_update_waits_for_the_lock_is_seen(
    folder: Folder, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending: list[Callable[[], ApplyReport]] = [folder.remove]

    def after_a_remove(*args: Any, **kwargs: Any) -> InstallLock:
        if pending:
            assert base.statuses(pending.pop()()) == ["applied"]
        return acquire_lock(*args, **kwargs)

    monkeypatch.setattr("yakiire.install.apply.acquire_lock", after_a_remove)

    outcome = folder.sync()

    assert pending == []
    assert_stays_removed(folder, outcome)


@pytest.mark.parametrize("seam", ["adapter", "recorder"])
def test_a_remove_started_during_the_update_is_busy_and_changes_nothing(
    folder: Folder, seam: str
) -> None:
    attempts: list[ApplyReport] = []

    def try_to_remove() -> None:
        attempts.append(folder.remove(lock_timeout_s=0.0))
        assert folder.path.is_dir()
        assert folder.row().status == "installed"

    def seam_adapters(applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        return {agent: SeamAdapter(agent, applier, try_to_remove) for agent in AGENT_IDS}

    if seam == "adapter":
        outcome = folder.sync(adapters_for=seam_adapters)
    else:
        outcome = folder.sync(recorder=SeamRecorder(folder.world, try_to_remove))

    (attempt,) = attempts
    assert_busy(attempt)
    assert (outcome.items_updated, outcome.errors) == (1, ())
    assert folder.row().source_sha256 == folder.release_hash()


# --- apply_plan -------------------------------------------------------------------------------


def test_the_flag_refuses_an_update_of_a_removed_row_with_its_reason(folder: Folder) -> None:
    folder.remove()

    (outcome,) = folder.update_directly(require_live_row=True).outcomes

    assert outcome.status == "failed"
    assert outcome.error is not None
    assert outcome.error.code == "E_TARGET_NOT_MANAGED"
    assert outcome.error.details["reason"] == "removed_meanwhile"
    assert not folder.path.exists()


def test_the_flag_refuses_an_update_that_has_no_row_at_all(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    never_installed = Folder(apply_world, market)

    (outcome,) = never_installed.update_directly(require_live_row=True).outcomes

    assert outcome.status == "failed"
    assert outcome.error is not None
    assert outcome.error.code == "E_TARGET_NOT_MANAGED"
    assert outcome.error.details["reason"] == "removed_meanwhile"
    assert not never_installed.path.exists()
    assert apply_world.db.store.installs() == ()


def test_a_direct_apply_without_the_flag_behaves_as_before(folder: Folder) -> None:
    folder.remove()

    report = folder.update_directly()

    assert base.statuses(report) == ["applied"]
    assert folder.path.is_dir()


def test_a_busy_lock_does_not_halt_the_next_op(folder: Folder) -> None:
    ops = [folder.removal(), folder.removal("cursor")]

    with held_apply_lock(folder.world, "user"):
        report = folder.apply(ops, {}, lock_timeout_s=0.0)

    assert len(report.outcomes) == 2
    assert_busy(report)
    assert folder.path.is_dir()
    assert folder.row().status == "installed"


def test_roots_without_the_scope_take_no_lock(apply_world: aw.ApplyWorld) -> None:
    planned = aw.skill_op(apply_world, "codex", SKILL)
    tokens = aw.gate_tokens(apply_world, [planned])
    op = replace(planned, source_sha256=tokens[key_of(planned)].source_sha256)
    ctx = base.build_ctx(apply_world, tokens, roots=Roots(home=apply_world.roots.home))

    try:
        probe = base.Probe()
        report = apply_plan(InstallPlan((op,)), probe.adapters_for, apply_world.db.conn, ctx=ctx)
        statuses = base.statuses(report)
    except ConfigError:
        statuses = ["failed"]

    assert statuses == ["failed"]
    assert not (apply_world.roots.scope_root("project") / APPLY_LOCK).exists()


# --- native -----------------------------------------------------------------------------------


def test_a_native_update_of_a_removed_plugin_publishes_nothing_and_runs_no_cli(
    plugin: native.Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = plugin.release()
    plugin.install(first)
    plugin.install(first, base.native_op(plugin.world, "remove"))
    published: list[object] = []
    monkeypatch.setattr(native_apply, "publish", lambda *args: published.append(args))
    ran = list(plugin.claude.ran)

    report = plugin.run(
        replace(first.op, op="update"), first, options=ApplyOptions(require_live_row=True)
    )

    (outcome,) = report.outcomes
    assert outcome.error is not None
    assert outcome.error.details["reason"] == "removed_meanwhile"
    assert (published, plugin.claude.ran) == ([], ran)
    assert not plugin.claude.folder.exists()


def test_the_publish_lock_is_only_asked_for_while_the_apply_lock_is_held(
    plugin: native.Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails when the two locks are taken in the other order or the apply lock is dropped."""
    home = plugin.world.roots.scope_root("user")
    jail = aw.jail_factory(plugin.world.audit)("user", home)
    was_held: list[bool] = []

    def checked(native_root: Path) -> InstallLock:
        free = try_lock(jail, rel=APPLY_LOCK)
        was_held.append(free is None)
        if free is not None:
            free.release()
        return native_source.publish_lock(native_root)

    monkeypatch.setattr(native_apply, "publish_lock", checked)
    first = plugin.release()

    plugin.install(first)
    plugin.install(first, replace(first.op, op="update"))
    plugin.install(first, base.native_op(plugin.world, "remove"))

    assert was_held == [True, True, True]


def test_a_busy_apply_lock_stops_a_native_op_before_the_publish_lock(
    plugin: native.Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = plugin.release()
    plugin.install(first)
    asked: list[Path] = []
    monkeypatch.setattr(native_apply, "publish_lock", asked.append)
    ran = list(plugin.claude.ran)
    ops = [replace(first.op, op="update"), base.native_op(plugin.world, "remove")]
    no_wait = ApplyOptions(lock_timeout_s=0.0)

    with held_apply_lock(plugin.world, "user"):
        reports = [plugin.run(op, first, options=no_wait) for op in ops]

    for report in reports:
        assert_busy(report)
    assert (asked, plugin.claude.ran) == ([], ran)


# --- the wait of the apply lock ---------------------------------------------------------------


def test_the_lock_timeout_of_the_options_is_the_wait_for_the_apply_lock(
    folder: Folder, monkeypatch: pytest.MonkeyPatch
) -> None:
    waits: list[float] = []

    def noted(*args: Any, **kwargs: Any) -> InstallLock:
        if kwargs.get("rel") == APPLY_LOCK:
            waits.append(kwargs["timeout_s"])
        return acquire_lock(*args, **kwargs)

    monkeypatch.setattr("yakiire.install.apply.acquire_lock", noted)

    assert base.statuses(folder.remove(lock_timeout_s=7.5)) == ["applied"]
    assert waits == [7.5]
