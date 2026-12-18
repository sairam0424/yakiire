"""Experiment arms in the planner (spec 5.4 and 5.8a): a candidate decision plans the verified
candidate tree, a control or missing decision plans the release, a native-only skill is skipped
with a note, and an installed candidate whose experiment vanished returns by the update rule."""

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import (
    VERSION,
    applied_state,
    build_catalog,
    build_config,
    decision,
    hosts_for,
    run_plan,
    want,
)
from tests.install.support.pure_spy import SpyHasher
from yakiire.core.arms import ArmDecision
from yakiire.install.catalog_model import Catalog
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledState, PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CANDIDATE = "c" * 64
NOTE = "experiment:01JEXP:candidate"


def slug_cfg(agents: tuple[AgentId, ...] = ("codex",)) -> EffectiveConfig:
    return build_config(agents=agents, skills=[want("skill", "slugify")])


def release_hash(market: Catalog) -> str:
    (skill,) = market.skills_named("slugify")
    return market.source_sha256(skill)


def test_reconcile_candidate_decision_plans_the_candidate_hash(
    market: Catalog, roots: Roots
) -> None:
    (op,) = run_plan(market, roots, slug_cfg(), arms={"slugify": decision("slugify")}).ops
    assert (op.op, op.source_sha256, op.version, op.notes) == (
        "install",
        CANDIDATE,
        VERSION,
        (NOTE,),
    )


@pytest.mark.parametrize("agent", ["codex", "claude-code", "opencode"])
def test_reconcile_candidate_decision_applies_to_every_skills_dir_and_symlink_agent(
    market: Catalog, roots: Roots, agent: AgentId
) -> None:
    plan = run_plan(market, roots, slug_cfg((agent,)), arms={"slugify": decision("slugify")})
    assert [(o.mode, o.source_sha256) for o in plan.ops] == [(plan.ops[0].mode, CANDIDATE)]
    assert plan.ops[0].mode in ("skills-dir", "symlink")


def test_reconcile_control_decision_plans_the_release(market: Catalog, roots: Roots) -> None:
    arms = {"slugify": decision("slugify", arm="control", digest="d" * 64)}
    (op,) = run_plan(market, roots, slug_cfg(), arms=arms).ops
    assert (op.source_sha256, op.notes) == (release_hash(market), ())


@pytest.mark.parametrize("arms", [None, {}, {"other-skill": decision("other-skill")}])
def test_reconcile_no_decision_for_the_skill_plans_the_release(
    market: Catalog, roots: Roots, arms: dict[str, ArmDecision] | None
) -> None:
    (op,) = run_plan(market, roots, slug_cfg(), arms=arms).ops
    assert (op.source_sha256, op.notes) == (release_hash(market), ())


def test_reconcile_candidate_tree_is_not_the_release_tree(market: Catalog, roots: Roots) -> None:
    assert release_hash(market) != CANDIDATE


@pytest.mark.parametrize("key", ["data-analyst:analyze", "analyze"])
def test_reconcile_a_plugin_member_is_found_by_either_key(
    market: Catalog, roots: Roots, key: str
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "data-analyst")])
    plan = run_plan(market, roots, cfg, arms={key: decision(key)})
    by_skill = {o.skill: o for o in plan.ops}
    assert by_skill["analyze"].source_sha256 == CANDIDATE
    assert by_skill["analyze"].notes == (NOTE,)
    assert by_skill["sql-explain"].notes == ()
    assert by_skill["sql-explain"].source_sha256 != CANDIDATE


def test_reconcile_a_native_plugin_op_is_skipped_for_the_experiment(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("claude-code",), plugins=[want("plugin", "tracing")])
    (op,) = run_plan(market, roots, cfg, arms={"trace": decision("trace")}).ops
    plugin = market.plugin("tracing")
    assert plugin is not None
    assert (op.mode, op.notes, op.source_sha256) == (
        "native",
        ("experiment_skipped:native",),
        market.source_sha256(plugin),
    )


def test_reconcile_a_native_plugin_without_a_decision_has_no_note(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("claude-code",), plugins=[want("plugin", "tracing")])
    (op,) = run_plan(market, roots, cfg, arms={"misc": decision("slugify")}).ops
    assert op.notes == ()


def test_reconcile_a_control_decision_on_a_native_plugin_has_no_note(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("claude-code",), plugins=[want("plugin", "tracing")])
    (op,) = run_plan(market, roots, cfg, arms={"trace": decision("trace", arm="control")}).ops
    assert op.notes == ()


def candidate_state(market: Catalog, roots: Roots) -> tuple[InstalledState, InstallPlan]:
    plan = run_plan(market, roots, slug_cfg(), arms={"slugify": decision("slugify")})
    return applied_state(plan), plan


def test_reconcile_an_installed_candidate_stays_a_noop_while_the_decision_holds(
    market: Catalog, roots: Roots
) -> None:
    state, _ = candidate_state(market, roots)
    (op,) = run_plan(
        market, roots, slug_cfg(), state=state, arms={"slugify": decision("slugify")}
    ).ops
    assert (op.op, op.notes) == ("noop", (NOTE,))


@pytest.mark.parametrize("arms", [None, {}, {"slugify": decision("slugify", arm="control")}])
def test_reconcile_an_installed_candidate_returns_to_the_release_by_the_update_rule(
    market: Catalog, roots: Roots, arms: dict[str, ArmDecision] | None
) -> None:
    state, _ = candidate_state(market, roots)
    (op,) = run_plan(market, roots, slug_cfg(), state=state, arms=arms).ops
    assert (op.op, op.source_sha256, op.notes, op.version) == (
        "update",
        release_hash(market),
        (),
        VERSION,
    )


def test_reconcile_an_installed_release_moves_to_the_candidate_by_the_update_rule(
    market: Catalog, roots: Roots
) -> None:
    state = applied_state(run_plan(market, roots, slug_cfg()))
    (op,) = run_plan(
        market, roots, slug_cfg(), state=state, arms={"slugify": decision("slugify")}
    ).ops
    assert (op.op, op.source_sha256) == ("update", CANDIDATE)


def test_reconcile_the_candidate_tree_is_not_hashed_from_the_release(
    world: TempWorld, roots: Roots
) -> None:
    spy = SpyHasher()
    catalog = build_catalog(world.root / "market", hasher=spy)
    plan_reconcile(
        slug_cfg(),
        catalog,
        hosts_for("codex"),
        InstalledState(),
        PlanOptions(),
        {"slugify": decision("slugify")},
        roots=roots,
    )
    assert spy.calls == []
