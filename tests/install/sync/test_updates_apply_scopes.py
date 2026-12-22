"""The scopes, the version pin and the failing scope of the update bridge (W10-F6, finding 7).

The planner is the real `plan_reconcile`, the gate is real `gate_plan` over an allowing gate, and
the apply function is a recorder, so each test sees exactly what the bridge planned, gated and
handed on. The rows are recorded at an OLD hash so the real plan finds an `update` in every root.

Mutants this module is written against (each turns a named test red): every recorded root is
planned with the roots of the run (a project root other than the run's, or a run with no project
root, gets no update); the apply context keeps the roots of the run; the version pin is ignored
(a pinned item is updated to the newer release); every versioned op is dropped; a roots, config or
plan refusal of one scope root is raised and stops the roots after it; only an `InstallError` is
caught (a `ConfigError` stops the sweep).
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, get_args

import pytest

from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import (
    REPO_REF,
    VERSION,
    applied_state,
    build_config,
    hosts_for,
    state_with,
    want,
)
from yakiire.core.arms import ArmDecision
from yakiire.core.errors import ConfigError
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.apply import ApplyContext, ApplyOptions
from yakiire.install.apply_report import ApplyReport, OpOutcome
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import install_error
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledState,
    ItemKind,
    ItemRequest,
    PlanOptions,
    ReloadHint,
    ReloadKind,
)
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder
from yakiire.install.sync.bridge import ApplyOutcome
from yakiire.install.sync.updates_apply import ReconcileUpdates

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MARKET: Final = "acme"
OLD_HASH: Final = "f" * 64
PINNED: Final = "1.2.0"
RELOAD_KIND: Final[ReloadKind] = get_args(ReloadKind)[0]
VERSION_CONFLICT: Final = "E_VERSION_CONFLICT"
CONFIG_CODE: Final = "E_CONFIG_PARSE"

# What one stage ("config", "plan" or "context") raises for one scope root.
Failures = Mapping[tuple[str, Path], Exception]


@dataclass(slots=True)
class Seen:
    """What the bridge handed to its seams (a recorder is mutable by nature)."""

    gated: list[str] = field(default_factory=list)
    configs: list[Path] = field(default_factory=list)
    planned_with: list[Roots] = field(default_factory=list)
    applied: list[tuple[InstallPlan, ApplyContext]] = field(default_factory=list)

    def landed(self) -> list[tuple[str, Path]]:
        return [(op.name, op.scope_root) for found, _ in self.applied for op in found.ops]


class SpyGate:
    """An allowing gate that remembers the names it was asked about."""

    def __init__(self, seen: Seen) -> None:
        self._seen = seen
        self._allow = aw.AllowGate()

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self._seen.gated.append(candidate.name)
        return self._allow.decide(candidate)


@dataclass(frozen=True, slots=True)
class Rig:
    """One bridge over the real planner and a recording apply."""

    bridge: ReconcileUpdates
    seen: Seen
    catalog: Catalog
    release_dir: Path

    def run(self) -> ApplyOutcome:
        return self.bridge.apply_updates(MARKET, self.catalog, self.release_dir, {})


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def hint_of(name: str, agent: AgentId = "codex") -> ReloadHint:
    return ReloadHint(agent, RELOAD_KIND, f"reload {name}")


def build_rig(
    apply_world: aw.ApplyWorld,
    catalog: Catalog,
    *,
    config_of: Callable[[Path], EffectiveConfig],
    run_roots: Roots | None = None,
    failures: Failures | None = None,
) -> Rig:
    seen = Seen()
    db = apply_world.db
    base_roots = run_roots if run_roots is not None else apply_world.roots
    broken = failures if failures is not None else {}

    def raise_for(stage: str, scope_root: Path) -> None:
        error = broken.get((stage, scope_root))
        if error is not None:
            raise error

    def load_config(scope_root: Path) -> EffectiveConfig:
        seen.configs.append(scope_root)
        raise_for("config", scope_root)
        return config_of(scope_root)

    def planner(
        cfg: EffectiveConfig,
        found: Catalog,
        hosts: Mapping[AgentId, AgentDetection],
        state: InstalledState,
        opts: PlanOptions,
        arms: Mapping[str, ArmDecision] | None = None,
        *,
        roots: Roots,
    ) -> InstallPlan:
        seen.planned_with.append(roots)
        raise_for("plan", seen.configs[-1])
        return plan_reconcile(cfg, found, hosts, state, opts, arms, roots=roots)

    def context(scope_root: Path) -> ApplyContext:
        raise_for("context", scope_root)
        # the roots of the RUN on purpose: the bridge must put in the roots it planned with
        return ApplyContext(
            roots=base_roots,
            tokens={},
            store=db.store,
            recorder=InstallRecorder(
                db.store, db.events, StateFiles(apply_world.world.yakiire_home)
            ),
            ids=UlidGenerator(db.clock),
            jail_for=aw.jail_factory(apply_world.audit),
            options=ApplyOptions(),
        )

    def apply(
        found: InstallPlan,
        adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]],
        conn: object,
        *,
        ctx: ApplyContext,
    ) -> ApplyReport:
        seen.applied.append((found, ctx))
        return ApplyReport(
            tuple(OpOutcome(op, "applied", reload=hint_of(op.name, op.agent)) for op in found.ops)
        )

    bridge = ReconcileUpdates(
        store=db.store,
        roots=base_roots,
        hosts=lambda: hosts_for("codex"),
        load_config=load_config,
        apply_context=context,
        gate=SpyGate(seen),
        adapters_for=lambda applier: {},
        db=db.conn,
        plan=planner,
        apply=apply,
    )
    return Rig(bridge, seen, catalog, apply_world.world.root / "market")


def requested(kind: ItemKind, *, pin: str | None = None, name: str | None = None) -> ItemRequest:
    """A request declared by the REPO layer, so it is planned in the project scope root."""
    chosen = name if name is not None else ("slugify" if kind == "skill" else "misc-utils")
    return want(kind, chosen, version=pin, declared_by=(REPO_REF,))


def config_with(*requests: ItemRequest) -> EffectiveConfig:
    return build_config(
        agents=("codex",),
        plugins=[found for found in requests if found.kind == "plugin"],
        skills=[found for found in requests if found.kind == "skill"],
    )


def root_named(apply_world: aw.ApplyWorld, name: str) -> Path:
    return apply_world.world.root / name


def record_rows(
    apply_world: aw.ApplyWorld, catalog: Catalog, cfg: EffectiveConfig, scope_root: Path, tag: str
) -> None:
    """Record the rows a fully applied `cfg` leaves in `scope_root`, at an OLD hash (a user scope
    root is the home, any other root is a project root), so the real plan finds an update."""
    at_home = scope_root == apply_world.roots.home
    roots = Roots(home=apply_world.roots.home, project=None if at_home else scope_root)
    first = plan_reconcile(
        cfg, catalog, hosts_for("codex"), InstalledState(), PlanOptions(), None, roots=roots
    )
    for row in state_with(applied_state(first), source_sha256=OLD_HASH).rows:
        apply_world.db.store.upsert_install(replace(row, id=f"{tag}-{row.id}"))


# --- finding 7a: one Roots per recorded scope root ---------------------------------------------


def test_each_recorded_project_root_is_planned_and_applied_with_its_own_roots(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    first, second = root_named(apply_world, "repo-a"), root_named(apply_world, "repo-b")
    cfg = config_with(requested("skill"))
    record_rows(apply_world, market, cfg, first, "a")
    record_rows(apply_world, market, cfg, second, "b")
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert (outcome.items_updated, outcome.errors) == (2, ())
    assert rig.seen.landed() == [("slugify", first), ("slugify", second)]
    assert [roots.project for roots in rig.seen.planned_with] == [first, second]
    assert [ctx.roots.project for _, ctx in rig.seen.applied] == [first, second]


def test_a_project_root_is_planned_and_applied_when_the_run_has_no_project_root(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    project = root_named(apply_world, "repo-a")
    cfg = config_with(requested("skill"))
    record_rows(apply_world, market, cfg, project, "a")
    no_project = replace(apply_world.roots, project=None)
    rig = build_rig(apply_world, market, config_of=lambda root: cfg, run_roots=no_project)

    outcome = rig.run()

    assert (outcome.items_updated, outcome.errors) == (1, ())
    assert rig.seen.landed() == [("slugify", project)]
    assert [ctx.roots.project for _, ctx in rig.seen.applied] == [project]


def test_a_recorded_user_root_keeps_the_roots_of_the_run(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    home = apply_world.roots.home
    cfg = config_with(want("skill", "slugify"))
    record_rows(apply_world, market, cfg, home, "u")
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert (outcome.items_updated, outcome.errors) == (1, ())
    assert rig.seen.landed() == [("slugify", home)]
    assert rig.seen.planned_with == [apply_world.roots]
    assert [ctx.roots for _, ctx in rig.seen.applied] == [apply_world.roots]


def test_a_recorded_root_that_cannot_be_planned_is_reported_and_the_others_go_on(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    good = root_named(apply_world, "repo-a")
    relative = Path("moved/repo")
    cfg = config_with(requested("skill"))
    record_rows(apply_world, market, cfg, good, "a")
    (row,) = apply_world.db.store.installs(include_removed=False)
    apply_world.db.store.upsert_install(
        replace(row, id="relative-1", scope_root=relative, target_path=relative / "slugify")
    )
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert rig.seen.landed() == [("slugify", good)]
    assert (outcome.items_updated, outcome.errors) == (1, (CONFIG_CODE,))


# --- finding 7b: a pinned version is not updated unattended ------------------------------------


@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_a_pinned_item_is_not_updated_to_a_newer_release_and_is_reported(
    apply_world: aw.ApplyWorld, market: Catalog, kind: ItemKind
) -> None:
    project = root_named(apply_world, "repo-a")
    cfg = config_with(requested(kind, pin=PINNED))
    record_rows(apply_world, market, cfg, project, "a")
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert (rig.seen.landed(), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (0, (), (VERSION_CONFLICT,))


@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_a_pin_equal_to_the_release_version_is_updated(
    apply_world: aw.ApplyWorld, market: Catalog, kind: ItemKind
) -> None:
    project = root_named(apply_world, "repo-a")
    cfg = config_with(requested(kind, pin=VERSION))
    record_rows(apply_world, market, cfg, project, "a")
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert rig.seen.landed() != []
    assert (outcome.errors, outcome.items_updated > 0) == ((), True)


def test_a_pinned_item_does_not_hold_back_an_unpinned_one(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    project = root_named(apply_world, "repo-a")
    cfg = config_with(requested("skill", pin=PINNED), requested("skill", name="analyze"))
    record_rows(apply_world, market, cfg, project, "a")
    rig = build_rig(apply_world, market, config_of=lambda root: cfg)

    outcome = rig.run()

    assert rig.seen.landed() == [("analyze", project)]
    assert rig.seen.gated == ["analyze"]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


# --- finding 7c: one scope root never aborts the rest ------------------------------------------


def failure_of(kind: str) -> Exception:
    if kind == "config_error":
        return ConfigError("the scope root has no readable config")
    return install_error(CONFIG_CODE, "the scope root has no readable config")


@pytest.mark.parametrize("stage", ["config", "plan", "context"])
@pytest.mark.parametrize("kind", ["config_error", "install_error"])
def test_a_failing_scope_root_does_not_stop_the_roots_around_it(
    apply_world: aw.ApplyWorld, market: Catalog, stage: str, kind: str
) -> None:
    first, middle, last = (root_named(apply_world, name) for name in ("repo-a", "repo-b", "repo-c"))
    cfg = config_with(requested("skill"))
    for tag, root in (("a", first), ("b", middle), ("c", last)):
        record_rows(apply_world, market, cfg, root, tag)
    failures = {(stage, middle): failure_of(kind)}
    rig = build_rig(apply_world, market, config_of=lambda root: cfg, failures=failures)

    outcome = rig.run()

    assert rig.seen.landed() == [("slugify", first), ("slugify", last)]
    assert (outcome.items_updated, outcome.errors) == (2, (CONFIG_CODE,))
    assert outcome.hints == (hint_of("slugify"),)
