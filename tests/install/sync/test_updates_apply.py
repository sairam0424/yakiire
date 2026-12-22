"""The updater of a sync over the W8 lanes (S03 5.8 step 8, W10-U9b).

The world is real where it counts: a real catalog on the temp tree, the real schema in memory, the
real `gate_plan` and the real `plan_reconcile` (for the candidate tests). The doubles are the plan
and the apply functions of the first group (so the test sees exactly what the bridge handed them)
and a gate that allows or denies by name.

Mutants this module is written against (each turns a named test red): every op of the plan is
applied; `prune=True` or `force=True`; the planner is called with `arms=None`; an update of
another marketplace or of an unrecorded scope root is applied; a reload hint is dropped or run
(the returned hints are the only trace of it); a gate refusal or a preflight refusal is raised
instead of returned; a refused key stops the keys that passed; a failed candidate is not named;
a plan, config or context refusal of one scope root is raised and stops the roots after it; the
hint of an op that landed and then failed is dropped; the planner state is built with removed rows.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, get_args

import pytest

from tests.install.skillstore.persist_helpers import Db
from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import (
    applied_state,
    build_config,
    decision,
    hosts_for,
    state_with,
    want,
)
from yakiire.core.arms import ArmDecision
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AGENTS_SKILLS, AgentAdapter, DirectoryApplier
from yakiire.install.apply import ApplyContext, ApplyOptions
from yakiire.install.apply_report import ApplyReport, OpOutcome
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.gate_plan import key_of
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledRow,
    InstalledState,
    OpKind,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ReloadKind,
)
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder
from yakiire.install.sync.bridge import ApplyOutcome, UpdateBridge
from yakiire.install.sync.updates_apply import ReconcileUpdates

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MARKET: Final = "acme"
FOREIGN: Final = "other"
VERSION: Final = "1.4.0"
EXP_ID: Final = "01JEXP"
CANDIDATE_NOTE: Final = f"experiment:{EXP_ID}:candidate"
RELOAD_KIND: Final[ReloadKind] = get_args(ReloadKind)[0]


@dataclass(slots=True)
class Calls:
    """What the bridge handed to its seams (a recorder is mutable by nature)."""

    plans: list[tuple[EffectiveConfig, PlanOptions, Mapping[str, ArmDecision] | None]] = field(
        default_factory=list
    )
    states: list[InstalledState] = field(default_factory=list)
    configs: list[Path] = field(default_factory=list)
    contexts_for: list[Path] = field(default_factory=list)
    applied: list[tuple[InstallPlan, ApplyContext]] = field(default_factory=list)
    gated: list[str] = field(default_factory=list)


class NamedGate:
    """An InstallGate that allows every candidate except the skills named in `deny` (a deny) and
    `ask` (an ask: a question the bridge, which has no asker, cannot answer)."""

    def __init__(
        self, calls: Calls, deny: frozenset[str] = frozenset(), ask: frozenset[str] = frozenset()
    ) -> None:
        self._calls = calls
        self._deny = deny
        self._ask = ask
        self._allow = aw.AllowGate()

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self._calls.gated.append(candidate.name)
        if candidate.name in self._deny:
            return GateOutcome("deny", "the scanner said no")
        if candidate.name in self._ask:
            return GateOutcome("ask", "a person must answer")
        return self._allow.decide(candidate)


Failing = Callable[[PlannedOp], InstallError | None]


def never_fails(op: PlannedOp) -> InstallError | None:
    return None


def hint_of(op: PlannedOp) -> ReloadHint:
    return ReloadHint(op.agent, RELOAD_KIND, f"reload {op.name}")


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


@dataclass(frozen=True, slots=True)
class Kit:
    """One bridge, the doubles it was built on and the temp world around it."""

    bridge: ReconcileUpdates
    calls: Calls
    world: aw.ApplyWorld
    catalog: Catalog

    def user_root(self) -> Path:
        return self.world.roots.scope_root("user")

    def project_root(self) -> Path:
        return self.world.roots.scope_root("project")

    def run(self, decisions: Mapping[str, ArmDecision] | None = None) -> ApplyOutcome:
        return self.bridge.apply_updates(
            MARKET,
            self.catalog,
            self.world.world.root / "market",
            {} if decisions is None else decisions,
        )


def release_hash(catalog: Catalog, skill: str) -> str:
    (found,) = catalog.skills_named(skill)
    return catalog.source_sha256(found)


def make_op(
    catalog: Catalog,
    apply_world: aw.ApplyWorld,
    *,
    op: OpKind = "update",
    skill: str = "slugify",
    marketplace: str = MARKET,
    scope: Scope = "user",
    notes: tuple[str, ...] = (),
    scope_root: Path | None = None,
) -> PlannedOp:
    root = scope_root if scope_root is not None else apply_world.roots.scope_root(scope)
    return PlannedOp(
        op=op,
        agent="codex",
        kind="skill",
        name=skill,
        marketplace=marketplace,
        version=VERSION,
        mode="skills-dir",
        scope=scope,
        scope_root=root,
        targets=(root / AGENTS_SKILLS / skill,),
        skill=skill,
        source_sha256=release_hash(catalog, skill),
        declared_by=("company:config/company.yaml",),
        notes=notes,
    )


def record_row(
    apply_world: aw.ApplyWorld,
    scope: Scope,
    *,
    marketplace: str = MARKET,
    status: str = "installed",
) -> None:
    root = apply_world.roots.scope_root(scope)
    apply_world.db.store.upsert_install(
        InstalledRow(
            id=f"row-{scope}-{marketplace}",
            scope=scope,
            scope_root=root,
            agent="codex",
            kind="skill",
            marketplace=marketplace,
            version="1.0.0",
            source_sha256="b" * 64,
            installed_sha256="c" * 64,
            mode="skills-dir",
            target_path=root / AGENTS_SKILLS / "slugify",
            status="removed" if status == "removed" else "installed",
            skill="slugify",
        )
    )


def build_kit(
    apply_world: aw.ApplyWorld,
    catalog: Catalog,
    *,
    plan: Callable[..., InstallPlan],
    failing: Failing = never_fails,
    deny: frozenset[str] = frozenset(),
    ask: frozenset[str] = frozenset(),
    preflight: InstallError | None = None,
    context_options: ApplyOptions | None = None,
    config_error: tuple[int, InstallError] | None = None,
    context_error: tuple[int, InstallError] | None = None,
    failed_reload: bool = False,
) -> Kit:
    calls = Calls()
    db: Db = apply_world.db
    options = context_options if context_options is not None else ApplyOptions()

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
        calls.states.append(state)
        calls.plans.append((cfg, opts, arms))
        return plan(cfg, found, hosts, state, opts, arms, roots=roots)

    def load_config(scope_root: Path) -> EffectiveConfig:
        calls.configs.append(scope_root)
        if config_error is not None and config_error[0] == len(calls.configs) - 1:
            raise config_error[1]
        return build_config(agents=("codex",), skills=[want("skill", "slugify")])

    def context(scope_root: Path) -> ApplyContext:
        calls.contexts_for.append(scope_root)
        if context_error is not None and context_error[0] == len(calls.contexts_for) - 1:
            raise context_error[1]
        return ApplyContext(
            roots=apply_world.roots,
            tokens={},
            store=db.store,
            recorder=InstallRecorder(
                db.store, db.events, StateFiles(apply_world.world.yakiire_home)
            ),
            ids=UlidGenerator(db.clock),
            jail_for=aw.jail_factory(apply_world.audit),
            options=options,
        )

    def apply(
        found: InstallPlan,
        adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]],
        conn: object,
        *,
        ctx: ApplyContext,
    ) -> ApplyReport:
        calls.applied.append((found, ctx))
        if preflight is not None:
            raise preflight
        outcomes: list[OpOutcome] = []
        for op in found.ops:
            error = failing(op)
            if error is None:
                outcomes.append(OpOutcome(op, "applied", reload=hint_of(op)))
            else:
                reload = hint_of(op) if failed_reload else None
                outcomes.append(OpOutcome(op, "failed", error=error, reload=reload))
        return ApplyReport(tuple(outcomes))

    bridge = ReconcileUpdates(
        store=db.store,
        roots=apply_world.roots,
        hosts=lambda: hosts_for("codex"),
        load_config=load_config,
        apply_context=context,
        gate=NamedGate(calls, deny, ask),
        adapters_for=lambda applier: {},
        db=db.conn,
        plan=planner,
        apply=apply,
    )
    return Kit(bridge, calls, apply_world, catalog)


def scripted(*ops: PlannedOp) -> Callable[..., InstallPlan]:
    """A plan double: the same plan for every scope root, whatever it is asked."""

    def plan(*args: object, **kwargs: object) -> InstallPlan:
        return InstallPlan(ops)

    return plan


def failing_on_second_call(error: InstallError, *ops: PlannedOp) -> Callable[..., InstallPlan]:
    """A plan double: the plan of `ops` on the first call, `error` on the second."""
    calls: list[None] = []

    def plan(*args: object, **kwargs: object) -> InstallPlan:
        calls.append(None)
        if len(calls) == 2:
            raise error
        return InstallPlan(ops)

    return plan


def applied_ops(kit: Kit) -> list[PlannedOp]:
    return [op for found, _ in kit.calls.applied for op in found.ops]


# --- which ops reach apply --------------------------------------------------------------------


def test_the_bridge_is_an_update_bridge(apply_world: aw.ApplyWorld, market: Catalog) -> None:
    bridge: UpdateBridge = build_kit(apply_world, market, plan=scripted()).bridge
    assert bridge is not None


def test_only_update_ops_of_the_marketplace_in_a_recorded_scope_reach_apply(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    record_row(apply_world, "project")
    stranger = apply_world.world.root / "unrecorded"
    keep = [
        make_op(market, apply_world, scope="user"),
        make_op(market, apply_world, scope="project"),
    ]
    dropped = [
        make_op(market, apply_world, op="install"),
        make_op(market, apply_world, op="repair"),
        make_op(market, apply_world, op="remove"),
        make_op(market, apply_world, op="noop"),
        make_op(market, apply_world, marketplace=FOREIGN),
        make_op(market, apply_world, scope_root=stranger),
    ]
    kit = build_kit(apply_world, market, plan=scripted(*dropped, *keep))

    outcome = kit.run()

    assert sorted(applied_ops(kit), key=lambda op: op.scope) == sorted(
        keep, key=lambda op: op.scope
    )
    assert outcome.items_updated == 2


def test_one_apply_per_recorded_scope_root_and_none_for_the_unrecorded(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    record_row(apply_world, "project", marketplace=FOREIGN)
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(
            make_op(market, apply_world, scope="user"),
            make_op(market, apply_world, scope="project"),
        ),
    )

    kit.run()

    assert kit.calls.configs == [kit.user_root()]
    assert kit.calls.contexts_for == [kit.user_root()]
    assert [op.scope_root for op in applied_ops(kit)] == [kit.user_root()]
    assert len(kit.calls.applied) == 1


def test_two_recorded_scope_roots_give_two_apply_calls(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    record_row(apply_world, "project")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(
            make_op(market, apply_world, scope="user"),
            make_op(market, apply_world, scope="project"),
        ),
    )

    kit.run()

    assert len(kit.calls.applied) == 2
    assert {tuple(op.scope_root for op in found.ops) for found, _ in kit.calls.applied} == {
        (kit.user_root(),),
        (kit.project_root(),),
    }


def test_no_recorded_row_means_no_plan_and_a_removed_row_does_not_count(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user", status="removed")
    kit = build_kit(apply_world, market, plan=scripted(make_op(market, apply_world)))

    outcome = kit.run()

    assert (kit.calls.plans, kit.calls.applied) == ([], [])
    assert outcome == ApplyOutcome(0, (), {}, ())


def test_a_plan_with_no_update_never_reaches_apply(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(apply_world, market, plan=scripted(make_op(market, apply_world, op="install")))

    outcome = kit.run()

    assert kit.calls.applied == []
    assert (outcome.items_updated, outcome.errors, dict(outcome.failures)) == (0, (), {})


# --- what the planner and the applier are told ------------------------------------------------


def test_the_plan_never_prunes_and_never_forces_and_the_context_force_is_turned_off(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world)),
        context_options=ApplyOptions(force=True),
    )

    kit.run()

    ((_, opts, _),) = kit.calls.plans
    ((_, ctx),) = kit.calls.applied
    assert (opts.prune, opts.force) == (False, False)
    assert ctx.options.force is False


def test_the_arm_decisions_of_the_feed_reach_the_planner_unchanged(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(apply_world, market, plan=scripted())
    decisions = {"slugify": decision("slugify")}

    kit.run(decisions)

    ((_, _, arms),) = kit.calls.plans
    assert arms is decisions


def test_the_context_carries_the_tokens_of_the_gated_ops_and_no_others(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    update = make_op(market, apply_world)
    kit = build_kit(
        apply_world, market, plan=scripted(update, make_op(market, apply_world, op="install"))
    )

    kit.run()

    ((_, ctx),) = kit.calls.applied
    assert set(ctx.tokens) == {key_of(update)}
    assert kit.calls.gated == ["slugify"]


# --- the result -------------------------------------------------------------------------------


def test_hints_are_returned_once_and_the_items_are_counted(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    update = make_op(market, apply_world)
    twin = replace(update, agent="claude-code")
    kit = build_kit(apply_world, market, plan=scripted(update, twin, update))

    outcome = kit.run()

    assert outcome.items_updated == 3
    assert outcome.hints == (hint_of(update), hint_of(twin))
    assert (dict(outcome.failures), outcome.errors) == ({}, ())


def test_a_failed_candidate_update_is_named_by_its_experiment(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    candidate = make_op(market, apply_world, notes=(CANDIDATE_NOTE,))
    plain = make_op(market, apply_world, skill="trace")

    def failing(op: PlannedOp) -> InstallError | None:
        return install_error("E_AGENT_CMD_FAILED", "no") if op is candidate else None

    kit = build_kit(apply_world, market, plan=scripted(candidate, plain), failing=failing)

    outcome = kit.run({"slugify": decision("slugify")})

    assert dict(outcome.failures) == {EXP_ID: "E_AGENT_CMD_FAILED"}
    assert (outcome.errors, outcome.items_updated) == ((), 1)


def test_a_failed_plain_update_gives_an_error_code_and_not_an_experiment(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world)),
        failing=lambda op: install_error("E_AGENT_CMD_FAILED", "no"),
    )

    outcome = kit.run({"slugify": decision("slugify")})

    assert (dict(outcome.failures), outcome.errors) == ({}, ("E_AGENT_CMD_FAILED",))


def test_a_note_for_an_experiment_the_feed_did_not_decide_names_nothing(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world, notes=(CANDIDATE_NOTE,))),
        failing=lambda op: install_error("E_AGENT_CMD_FAILED", "no"),
    )

    outcome = kit.run({})

    assert (dict(outcome.failures), outcome.errors) == ({}, ("E_AGENT_CMD_FAILED",))


# --- refusals are reported, never raised ------------------------------------------------------


def test_a_gate_refusal_gives_an_error_and_applies_nothing(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world)),
        deny=frozenset({"slugify"}),
    )

    outcome = kit.run()

    assert kit.calls.applied == []
    assert (outcome.errors, dict(outcome.failures), outcome.items_updated) == (
        ("E_SECURITY_GATE",),
        {},
        0,
    )


def test_a_refused_key_does_not_stop_the_keys_that_passed(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    refused = make_op(market, apply_world, skill="trace")
    passed = make_op(market, apply_world)
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(refused, passed),
        deny=frozenset({"trace"}),
    )

    outcome = kit.run()

    assert applied_ops(kit) == [passed]
    assert (outcome.errors, outcome.items_updated) == (("E_SECURITY_GATE",), 1)


def test_a_refused_candidate_is_named_by_its_experiment(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world, notes=(CANDIDATE_NOTE,))),
        deny=frozenset({"slugify"}),
    )

    outcome = kit.run({"slugify": decision("slugify")})

    assert (dict(outcome.failures), outcome.errors) == ({EXP_ID: "E_SECURITY_GATE"}, ())


def test_a_preflight_refusal_of_apply_gives_an_error_and_no_exception(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world)),
        preflight=install_error("E_SECURITY_GATE", "a poisoned target"),
    )

    outcome = kit.run()

    assert (outcome.errors, outcome.items_updated, outcome.hints) == (("E_SECURITY_GATE",), 0, ())


def test_an_error_that_is_not_an_install_error_is_not_swallowed(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")

    def broken(*args: object, **kwargs: object) -> InstallPlan:
        raise RuntimeError("a bug")

    kit = build_kit(apply_world, market, plan=broken)

    with pytest.raises(RuntimeError):
        kit.run()


# --- the real planner -------------------------------------------------------------------------


def installed_release_state(apply_world: aw.ApplyWorld, market: Catalog) -> None:
    """Record the release as installed at an OLD hash, so the real plan finds an update."""
    cfg = build_config(agents=("codex",), skills=[want("skill", "slugify")])
    first = plan_reconcile(
        cfg,
        market,
        hosts_for("codex"),
        InstalledState(),
        PlanOptions(),
        None,
        roots=apply_world.roots,
    )
    for row in state_with(applied_state(first), source_sha256="f" * 64).rows:
        apply_world.db.store.upsert_install(row)


def test_a_real_plan_with_a_release_update_applies_that_update(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    installed_release_state(apply_world, market)
    kit = build_kit(apply_world, market, plan=plan_reconcile)

    outcome = kit.run()

    (update,) = applied_ops(kit)
    assert (update.op, update.source_sha256) == ("update", release_hash(market, "slugify"))
    assert (outcome.items_updated, outcome.errors, dict(outcome.failures)) == (1, (), {})


def test_a_real_plan_with_a_candidate_arm_plans_from_the_candidate_tree(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    installed_release_state(apply_world, market)
    seen: list[InstallPlan] = []

    def spy(
        cfg: EffectiveConfig,
        found: Catalog,
        hosts: Mapping[AgentId, AgentDetection],
        state: InstalledState,
        opts: PlanOptions,
        arms: Mapping[str, ArmDecision] | None = None,
        *,
        roots: Roots,
    ) -> InstallPlan:
        result = plan_reconcile(cfg, found, hosts, state, opts, arms, roots=roots)
        seen.append(result)
        return result

    kit = build_kit(apply_world, market, plan=spy)

    outcome = kit.run({"slugify": decision("slugify")})

    ((planned,),) = [found.ops for found in seen]
    assert (planned.op, planned.source_sha256, planned.notes) == (
        "update",
        "c" * 64,
        (CANDIDATE_NOTE,),
    )
    # until the experiment-aware gate exists (CT-08) gate_plan refuses the candidate hash, and the
    # refusal is a report: the release stays installed and nothing was applied
    assert kit.calls.applied == []
    assert dict(outcome.failures) == {EXP_ID: "E_SECURITY_GATE"}


# --- the refusal of one scope root does not undo the others ------------------------------------


def two_scopes(apply_world: aw.ApplyWorld, market: Catalog) -> tuple[PlannedOp, PlannedOp]:
    record_row(apply_world, "user")
    record_row(apply_world, "project")
    return (
        make_op(market, apply_world, scope="user"),
        make_op(market, apply_world, scope="project"),
    )


def test_a_plan_refusal_of_one_scope_root_keeps_what_the_other_root_applied(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    ops = two_scopes(apply_world, market)
    refusal = install_error("E_UNKNOWN_SKILL", "the release dropped a wanted skill")
    kit = build_kit(apply_world, market, plan=failing_on_second_call(refusal, *ops))

    outcome = kit.run()

    (landed,) = applied_ops(kit)
    assert len(kit.calls.plans) == 2
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (
        1,
        (hint_of(landed),),
        ("E_UNKNOWN_SKILL",),
    )


def test_a_config_refusal_of_one_scope_root_keeps_what_the_other_root_applied(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    ops = two_scopes(apply_world, market)
    refusal = install_error("E_CONFIG_PARSE", "a broken project config")
    kit = build_kit(apply_world, market, plan=scripted(*ops), config_error=(1, refusal))

    outcome = kit.run()

    (landed,) = applied_ops(kit)
    assert (len(kit.calls.configs), len(kit.calls.plans)) == (2, 1)
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (
        1,
        (hint_of(landed),),
        ("E_CONFIG_PARSE",),
    )


def test_a_context_refusal_of_one_scope_root_keeps_what_the_other_root_applied(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    ops = two_scopes(apply_world, market)
    refusal = install_error("E_SECURITY_GATE", "a poisoned scope root")
    kit = build_kit(apply_world, market, plan=scripted(*ops), context_error=(1, refusal))

    outcome = kit.run()

    (landed,) = applied_ops(kit)
    assert (len(kit.calls.contexts_for), len(kit.calls.applied)) == (2, 1)
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (
        1,
        (hint_of(landed),),
        ("E_SECURITY_GATE",),
    )


# --- what counts as a hint, an ask and the state the planner sees ------------------------------


def test_the_hint_of_an_op_that_landed_and_then_failed_is_still_returned(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    landed = make_op(market, apply_world)
    plain = make_op(market, apply_world, skill="trace")

    def failing(op: PlannedOp) -> InstallError | None:
        return install_error("E_SECURITY_GATE", "event not written") if op is landed else None

    kit = build_kit(
        apply_world, market, plan=scripted(landed, plain), failing=failing, failed_reload=True
    )

    outcome = kit.run()

    assert outcome.hints == (hint_of(landed), hint_of(plain))
    assert (outcome.items_updated, outcome.errors) == (1, ("E_SECURITY_GATE",))


def test_a_gate_ask_with_nobody_to_answer_it_is_a_refusal(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(
        apply_world,
        market,
        plan=scripted(make_op(market, apply_world)),
        ask=frozenset({"slugify"}),
    )

    outcome = kit.run()

    assert kit.calls.gated == ["slugify"]
    assert kit.calls.applied == []
    assert (outcome.errors, dict(outcome.failures), outcome.items_updated) == (
        ("E_SECURITY_GATE",),
        {},
        0,
    )


def test_the_state_the_planner_sees_holds_no_removed_row(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user", status="removed")
    record_row(apply_world, "project")
    kit = build_kit(apply_world, market, plan=scripted())

    kit.run()

    (state,) = kit.calls.states
    assert [row.scope for row in state.rows] == ["project"]


def test_a_catalog_of_another_marketplace_is_refused_before_any_plan(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    kit = build_kit(apply_world, market, plan=scripted(make_op(market, apply_world)))
    with pytest.raises(InstallError) as caught:
        kit.bridge.apply_updates(FOREIGN, kit.catalog, kit.world.world.root / "market", {})
    assert caught.value.code == "E_MARKETPLACE_INVALID"
    assert kit.calls.plans == [] and kit.calls.applied == []
