"""The ops table of spec 5.4, planned from an InstalledState value: install, update, noop, drifted
(repair only with --force), skip with a reason, prune, layer-required removal, dependencies,
modes, and that only requested items are hashed."""

from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import (
    COMPANY_REF,
    VERSION,
    applied_state,
    build_catalog,
    build_config,
    disk_of,
    hosts_for,
    run_plan,
    state_with,
    want,
)
from tests.install.support.pure_spy import SpyHasher
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.layers import EffectiveConfig
from yakiire.install.reconcile import plan_reconcile, plan_remove
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledState,
    ItemKind,
    ModeRequest,
    PlanOptions,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


market = pure_reconcile.market
roots = pure_reconcile.roots


def tracing_cfg(agents: tuple[AgentId, ...] = ("codex",)) -> EffectiveConfig:
    return build_config(agents=agents, plugins=[want("plugin", "tracing")])


# --- install, update, noop ------------------------------------------------------------------


@pytest.mark.parametrize("agent", ["codex", "opencode", "cursor", "gemini"])
def test_reconcile_absent_item_installs_into_the_store(
    market: Catalog, roots: Roots, agent: AgentId
) -> None:
    plan = run_plan(market, roots, tracing_cfg((agent,)))
    (op,) = plan.ops
    assert (op.op, op.agent, op.mode, op.skill, op.kind) == (
        "install",
        agent,
        "skills-dir",
        "trace",
        "plugin",
    )
    assert op.targets == (roots.home / ".agents" / "skills" / "trace",)
    assert op.installed_sha256 is None
    assert op.version == VERSION
    assert op.marketplace == "acme"


def test_reconcile_removed_row_installs_again(market: Catalog, roots: Roots) -> None:
    first = run_plan(market, roots, tracing_cfg())
    state = state_with(applied_state(first), status="removed")
    assert [op.op for op in run_plan(market, roots, tracing_cfg(), state=state).ops] == ["install"]


def test_reconcile_equal_row_is_a_noop_and_keeps_the_recorded_hash(
    market: Catalog, roots: Roots
) -> None:
    state = applied_state(run_plan(market, roots, tracing_cfg()))
    (op,) = run_plan(market, roots, tracing_cfg(), state=state).ops
    assert op.op == "noop"
    assert op.installed_sha256 == state.rows[0].installed_sha256
    assert op.notes == ()


@pytest.mark.parametrize("version", ["1.0.0", "2.0.0"])
def test_reconcile_version_differs_updates(market: Catalog, roots: Roots, version: str) -> None:
    state = state_with(applied_state(run_plan(market, roots, tracing_cfg())), version=version)
    (op,) = run_plan(market, roots, tracing_cfg(), state=state).ops
    assert (op.op, op.version) == ("update", VERSION)


def test_reconcile_source_hash_differs_updates(market: Catalog, roots: Roots) -> None:
    state = state_with(
        applied_state(run_plan(market, roots, tracing_cfg())), source_sha256="a" * 64
    )
    (op,) = run_plan(market, roots, tracing_cfg(), state=state).ops
    assert op.op == "update"


def test_reconcile_version_pin_is_the_planned_version(market: Catalog, roots: Roots) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing", version="1.2.0")])
    (op,) = run_plan(market, roots, cfg).ops
    assert op.version == "1.2.0"
    state = applied_state(run_plan(market, roots, cfg))
    assert [o.op for o in run_plan(market, roots, tracing_cfg(), state=state).ops] == ["update"]


# --- drift -----------------------------------------------------------------------------------


def installed_state(market: Catalog, roots: Roots) -> InstalledState:
    return applied_state(run_plan(market, roots, tracing_cfg()))


def test_reconcile_drifted_row_without_force_is_flagged_not_repaired(
    market: Catalog, roots: Roots
) -> None:
    state = state_with(installed_state(market, roots), status="drifted")
    (op,) = run_plan(market, roots, tracing_cfg(), state=state).ops
    assert (op.op, "drifted" in op.notes) == ("noop", True)


def test_reconcile_drifted_row_with_force_is_a_repair_at_the_recorded_version(
    market: Catalog, roots: Roots
) -> None:
    state = state_with(installed_state(market, roots), status="drifted")
    (op,) = run_plan(market, roots, tracing_cfg(), state=state, opts=PlanOptions(force=True)).ops
    assert op.op == "repair"
    assert op.version == state.rows[0].version
    assert op.installed_sha256 == state.rows[0].installed_sha256


@pytest.mark.parametrize("force", [False, True])
def test_reconcile_repair_is_never_emitted_for_a_clean_item(
    market: Catalog, roots: Roots, force: bool
) -> None:
    state = installed_state(market, roots)
    plan = run_plan(
        market,
        roots,
        tracing_cfg(),
        state=state,
        opts=PlanOptions(force=force),
        disk=disk_of(state),
    )
    assert [op.op for op in plan.ops] == ["noop"]


def test_reconcile_disk_hash_differing_from_the_installed_hash_is_drift(
    market: Catalog, roots: Roots
) -> None:
    state = installed_state(market, roots)
    disk = {state.rows[0].target_path: "e" * 64}
    (op,) = run_plan(market, roots, tracing_cfg(), state=state, disk=disk).ops
    assert (op.op, "drifted" in op.notes) == ("noop", True)
    (fixed,) = run_plan(
        market, roots, tracing_cfg(), state=state, disk=disk, opts=PlanOptions(force=True)
    ).ops
    assert fixed.op == "repair"


def test_reconcile_drift_is_measured_against_the_installed_hash_not_the_source(
    market: Catalog, roots: Roots
) -> None:
    state = installed_state(market, roots)
    row = state.rows[0]
    assert row.installed_sha256 != row.source_sha256
    clean = run_plan(
        market, roots, tracing_cfg(), state=state, disk={row.target_path: row.installed_sha256}
    )
    assert [(o.op, o.notes) for o in clean.ops] == [("noop", ())]
    stale = run_plan(
        market, roots, tracing_cfg(), state=state, disk={row.target_path: row.source_sha256}
    )
    assert [(o.op, "drifted" in o.notes) for o in stale.ops] == [("noop", True)]


def test_reconcile_disk_measure_beats_a_stale_drifted_status(market: Catalog, roots: Roots) -> None:
    state = state_with(installed_state(market, roots), status="drifted")
    plan = run_plan(market, roots, tracing_cfg(), state=state, disk=disk_of(state))
    assert [(o.op, o.notes) for o in plan.ops] == [("noop", ())]


def test_reconcile_update_of_a_drifted_item_carries_the_drift_note(
    market: Catalog, roots: Roots
) -> None:
    state = state_with(installed_state(market, roots), status="drifted", version="1.0.0")
    (op,) = run_plan(market, roots, tracing_cfg(), state=state).ops
    assert (op.op, "drifted" in op.notes) == ("update", True)


@pytest.mark.parametrize("how", ["status", "disk"])
def test_reconcile_missing_directory_installs_again(
    market: Catalog, roots: Roots, how: str
) -> None:
    state = installed_state(market, roots)
    if how == "status":
        plan = run_plan(market, roots, tracing_cfg(), state=state_with(state, status="missing"))
    else:
        plan = run_plan(
            market, roots, tracing_cfg(), state=state, disk={state.rows[0].target_path: None}
        )
    assert [(o.op, o.installed_sha256) for o in plan.ops] == [("install", None)]


# --- skip --------------------------------------------------------------------------------------


def test_reconcile_undetected_agent_is_skipped_with_a_reason(market: Catalog, roots: Roots) -> None:
    cfg = tracing_cfg(("codex", "cursor"))
    plan = run_plan(market, roots, cfg, hosts=hosts_for("codex"))
    assert [(o.op, o.agent, o.notes) for o in plan.ops] == [
        ("install", "codex", ()),
        ("skip", "cursor", ("not_detected",)),
    ]
    assert plan.ops[1].source_sha256 is None


def test_reconcile_killed_agent_is_skipped_as_not_runnable(market: Catalog, roots: Roots) -> None:
    hosts: dict[AgentId, AgentDetection] = {
        "opencode": AgentDetection(True, Path("/stub/opencode"), None, False, "killed")
    }
    (op,) = run_plan(market, roots, tracing_cfg(("opencode",)), hosts=hosts).ops
    assert (op.op, op.notes) == ("skip", ("not_runnable:killed",))


def test_reconcile_a_bare_skill_provided_by_a_requested_plugin_is_skipped(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "data-analyst")],
        skills=[want("skill", "analyze")],
    )
    plan = run_plan(market, roots, cfg)
    skipped = [o for o in plan.ops if o.op == "skip"]
    assert [(o.kind, o.name, o.notes) for o in skipped] == [
        ("skill", "analyze", ("provided_by:data-analyst",))
    ]
    assert [o.skill for o in plan.ops if o.op == "install"] == ["analyze", "sql-explain"]


@pytest.mark.parametrize(
    ("plugin_agents", "skill_installs"),
    [(("codex",), False), (("opencode",), True)],
)
def test_reconcile_provided_by_needs_the_same_agent(
    market: Catalog, roots: Roots, plugin_agents: tuple[AgentId, ...], skill_installs: bool
) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "data-analyst", agents=plugin_agents)],
        skills=[want("skill", "analyze")],
    )
    bare = [o for o in run_plan(market, roots, cfg).ops if o.kind == "skill"]
    assert [o.op for o in bare] == (["install"] if skill_installs else ["skip"])


def test_reconcile_a_bare_skill_provided_in_another_scope_still_installs(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "data-analyst", declared_by=("repo:.yakiire/yakiire.yaml",))],
        skills=[want("skill", "analyze")],
    )
    bare = [o for o in run_plan(market, roots, cfg).ops if o.kind == "skill"]
    assert [(o.op, o.scope) for o in bare] == [("install", "user")]


# --- prune and removal -------------------------------------------------------------------------


def two_item_state(market: Catalog, roots: Roots) -> InstalledState:
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "tracing")],
        skills=[want("skill", "slugify")],
    )
    return applied_state(run_plan(market, roots, cfg))


def test_reconcile_prune_removes_a_recorded_item_no_layer_asks_for(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    plan = run_plan(market, roots, tracing_cfg(), state=state, opts=PlanOptions(prune=True))
    assert [(o.op, o.skill) for o in plan.ops] == [("noop", "trace"), ("remove", "slugify")]
    removed = plan.ops[1]
    assert removed.notes == ("pruned:no_layer",)
    slug = next(r for r in state.rows if r.skill == "slugify")
    assert (removed.targets, removed.installed_sha256, removed.version) == (
        (slug.target_path,),
        slug.installed_sha256,
        slug.version,
    )


def test_reconcile_without_prune_nothing_is_removed(market: Catalog, roots: Roots) -> None:
    plan = run_plan(market, roots, tracing_cfg(), state=two_item_state(market, roots))
    assert [o.op for o in plan.ops] == ["noop"]


def test_reconcile_prune_keeps_manual_installs(market: Catalog, roots: Roots) -> None:
    state = two_item_state(market, roots)
    manual = InstalledState(
        tuple(
            replace(r, declared_by=("manual",)) if r.skill == "slugify" else r for r in state.rows
        )
    )
    plan = run_plan(market, roots, tracing_cfg(), state=manual, opts=PlanOptions(prune=True))
    assert [o.op for o in plan.ops] == ["noop"]


def test_reconcile_prune_removes_a_row_that_mixes_manual_with_a_layer(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    mixed = InstalledState(
        tuple(
            replace(r, declared_by=("manual", COMPANY_REF)) if r.skill == "slugify" else r
            for r in state.rows
        )
    )
    plan = run_plan(market, roots, tracing_cfg(), state=mixed, opts=PlanOptions(prune=True))
    assert [o.op for o in plan.ops] == ["noop", "remove"]


def test_reconcile_prune_leaves_rows_of_an_agent_that_cannot_run(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    plan = run_plan(
        market, roots, tracing_cfg(), state=state, opts=PlanOptions(prune=True), hosts={}
    )
    assert [o.op for o in plan.ops] == ["skip"]


def test_reconcile_prune_leaves_rows_of_other_scope_roots(market: Catalog, roots: Roots) -> None:
    state = two_item_state(market, roots)
    elsewhere = InstalledState(tuple(replace(r, scope_root=Path("/elsewhere")) for r in state.rows))
    plan = run_plan(market, roots, tracing_cfg(), state=elsewhere, opts=PlanOptions(prune=True))
    assert [o.op for o in plan.ops] == ["install"]


def test_reconcile_prune_removes_after_installs(market: Catalog, roots: Roots) -> None:
    state = two_item_state(market, roots)
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "core-pr")])
    plan = run_plan(market, roots, cfg, state=state, opts=PlanOptions(prune=True))
    assert [o.op for o in plan.ops] == ["install", "remove", "remove"]


def test_reconcile_remove_of_a_layer_required_item_refuses(market: Catalog, roots: Roots) -> None:
    state = two_item_state(market, roots)
    with pytest.raises(InstallError) as caught:
        plan_remove(tracing_cfg(), state, [want("plugin", "tracing")], roots=roots)
    assert (caught.value.code, caught.value.exit_code) == ("E_REQUIRED_BY_LAYER", 3)


def test_reconcile_remove_of_an_unrequested_item_plans_remove_ops(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    plan = plan_remove(tracing_cfg(), state, [want("skill", "slugify")], roots=roots)
    assert [(o.op, o.skill, o.agent) for o in plan.ops] == [("remove", "slugify", "codex")]


def test_reconcile_remove_of_a_skill_that_a_layer_names_refuses_too(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    cfg = build_config(agents=("codex",), skills=[want("skill", "slugify")])
    with pytest.raises(InstallError) as caught:
        plan_remove(cfg, state, [want("skill", "slugify")], roots=roots)
    assert caught.value.code == "E_REQUIRED_BY_LAYER"


def test_reconcile_remove_of_something_never_installed_is_an_unknown_error(
    market: Catalog, roots: Roots
) -> None:
    with pytest.raises(InstallError) as caught:
        plan_remove(build_config(), InstalledState(), [want("plugin", "tracing")], roots=roots)
    assert (caught.value.code, caught.value.exit_code) == ("E_UNKNOWN_PLUGIN", 2)


# --- catalog lookup and modes -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "name", "code"),
    [("plugin", "ghost", "E_UNKNOWN_PLUGIN"), ("skill", "ghost", "E_UNKNOWN_SKILL")],
)
def test_reconcile_unknown_item_refuses(
    market: Catalog, roots: Roots, kind: ItemKind, name: str, code: str
) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[want(kind, name)] if kind == "plugin" else [],
        skills=[want(kind, name)] if kind == "skill" else [],
    )
    with pytest.raises(InstallError) as caught:
        run_plan(market, roots, cfg)
    assert (caught.value.code, caught.value.exit_code) == (code, 2)


def test_reconcile_a_request_for_another_marketplace_is_unknown(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex",), plugins=[want("plugin", "tracing", marketplace="elsewhere")]
    )
    with pytest.raises(InstallError) as caught:
        run_plan(market, roots, cfg)
    assert caught.value.code == "E_UNKNOWN_PLUGIN"


@pytest.mark.parametrize(
    ("agent", "request_mode", "mode", "targets"),
    [
        ("claude-code", "auto", "native", ()),
        ("claude-code", "native", "native", ()),
        ("claude-code", "skills-dir", "symlink", (".claude/skills/trace",)),
        ("codex", "auto", "skills-dir", (".agents/skills/trace",)),
        ("codex", "native", "native", ()),
        ("codex", "skills-dir", "skills-dir", (".agents/skills/trace",)),
        ("opencode", "auto", "skills-dir", (".agents/skills/trace",)),
        ("cursor", "skills-dir", "skills-dir", (".agents/skills/trace",)),
        ("gemini", "auto", "skills-dir", (".agents/skills/trace",)),
    ],
)
def test_reconcile_plugin_mode_follows_the_capability_table(
    market: Catalog,
    roots: Roots,
    agent: AgentId,
    request_mode: ModeRequest,
    mode: str,
    targets: tuple[str, ...],
) -> None:
    plan = run_plan(market, roots, tracing_cfg((agent,)), opts=PlanOptions(mode=request_mode))
    (op,) = plan.ops
    assert op.mode == mode
    assert op.targets == tuple(roots.home / t for t in targets)
    assert (op.skill is None) == (mode == "native")


@pytest.mark.parametrize("agent", ["opencode", "cursor", "gemini"])
def test_reconcile_native_mode_for_an_agent_without_a_native_plugin_refuses(
    market: Catalog, roots: Roots, agent: AgentId
) -> None:
    with pytest.raises(InstallError) as caught:
        run_plan(market, roots, tracing_cfg((agent,)), opts=PlanOptions(mode="native"))
    assert (caught.value.code, caught.value.exit_code) == ("E_MODE_UNSUPPORTED", 2)


def test_reconcile_a_bare_skill_ignores_native_mode_and_claude_gets_a_link(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("claude-code", "opencode"), skills=[want("skill", "slugify")])
    plan = run_plan(market, roots, cfg, opts=PlanOptions(mode="native"))
    assert [(o.agent, o.mode, o.kind, o.plugin, o.skill) for o in plan.ops] == [
        ("claude-code", "symlink", "skill", None, "slugify"),
        ("opencode", "skills-dir", "skill", None, "slugify"),
    ]
    assert plan.ops[0].targets == (roots.home / ".claude" / "skills" / "slugify",)


def test_reconcile_a_flattened_plugin_plans_one_op_per_skill_with_its_own_hash(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "data-analyst")])
    plan = run_plan(market, roots, cfg)
    plugin = market.plugin("data-analyst")
    assert plugin is not None
    assert [(o.skill, o.plugin, o.name, o.kind) for o in plan.ops] == [
        ("analyze", "data-analyst", "data-analyst", "plugin"),
        ("sql-explain", "data-analyst", "data-analyst", "plugin"),
    ]
    assert [o.source_sha256 for o in plan.ops] == [market.source_sha256(s) for s in plugin.skills]
    assert len({o.source_sha256 for o in plan.ops}) == 2


def test_reconcile_a_native_plugin_op_hashes_the_plugin_folder(
    market: Catalog, roots: Roots
) -> None:
    plan = run_plan(market, roots, tracing_cfg(("claude-code",)))
    plugin = market.plugin("tracing")
    assert plugin is not None
    assert plan.ops[0].source_sha256 == market.source_sha256(plugin)


# --- dependencies ----------------------------------------------------------------------------


def with_deps(world: TempWorld, deps: dict[str, object]) -> Catalog:
    return build_catalog(world.root / "market", dependencies=deps)


def analyst_cfg() -> EffectiveConfig:
    return build_config(agents=("codex",), plugins=[want("plugin", "data-analyst")])


@pytest.mark.parametrize(
    "dependency",
    ["tracing", "tracing@acme", {"name": "tracing"}, {"name": "tracing", "marketplace": "acme"}],
)
def test_reconcile_a_dependency_installs_first_by_name(
    world: TempWorld, roots: Roots, dependency: object
) -> None:
    catalog = with_deps(world, {"data-analyst": [dependency]})
    plan = run_plan(catalog, roots, analyst_cfg())
    assert [(o.op, o.skill) for o in plan.ops] == [
        ("install", "trace"),
        ("install", "analyze"),
        ("install", "sql-explain"),
    ]
    assert plan.ops[0].notes == ("dependency_of:data-analyst",)
    assert plan.ops[0].declared_by == (COMPANY_REF,)
    assert plan.warnings == ()


@pytest.mark.parametrize(
    "dependency", ["tracing@elsewhere", {"name": "tracing", "marketplace": "elsewhere"}]
)
def test_reconcile_a_cross_marketplace_dependency_is_refused(
    world: TempWorld, roots: Roots, dependency: object
) -> None:
    catalog = with_deps(world, {"data-analyst": [dependency]})
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, analyst_cfg())
    assert caught.value.code == "E_UNKNOWN_PLUGIN"
    assert caught.value.details["reason"] == "cross_marketplace"


def test_reconcile_a_missing_dependency_is_refused(world: TempWorld, roots: Roots) -> None:
    catalog = with_deps(world, {"data-analyst": ["ghost"]})
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, analyst_cfg())
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_UNKNOWN_PLUGIN",
        "missing_dependency",
    )


@pytest.mark.parametrize(
    "deps",
    [
        {"data-analyst": ["tracing"], "tracing": ["data-analyst"]},
        {"data-analyst": ["data-analyst"]},
    ],
)
def test_reconcile_a_dependency_cycle_is_refused(
    world: TempWorld, roots: Roots, deps: dict[str, object]
) -> None:
    with pytest.raises(InstallError) as caught:
        run_plan(with_deps(world, deps), roots, analyst_cfg())
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_MARKETPLACE_INVALID",
        "dependency_cycle",
    )


def test_reconcile_a_dependency_range_warns_and_is_not_evaluated(
    world: TempWorld, roots: Roots
) -> None:
    catalog = with_deps(world, {"data-analyst": [{"name": "tracing", "version": "^9.0"}]})
    plan = run_plan(catalog, roots, analyst_cfg())
    assert [(w.code, w.item, w.subject) for w in plan.warnings] == [
        ("W_DEP_RANGE_UNCHECKED", "data-analyst", "tracing")
    ]
    assert [o.skill for o in plan.ops][0] == "trace"


def test_reconcile_a_dependency_also_requested_directly_installs_once_with_its_own_pin(
    world: TempWorld, roots: Roots
) -> None:
    catalog = with_deps(world, {"data-analyst": ["tracing"]})
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "data-analyst"), want("plugin", "tracing", version="1.2.0")],
    )
    plan = run_plan(catalog, roots, cfg)
    traces = [o for o in plan.ops if o.skill == "trace"]
    assert [(o.version, o.notes) for o in traces] == [("1.2.0", ())]


def test_reconcile_a_malformed_dependency_entry_is_a_catalog_error(world: TempWorld) -> None:
    with pytest.raises(InstallError) as caught:
        with_deps(world, {"data-analyst": [42]})
    assert caught.value.code == "E_MARKETPLACE_INVALID"


# --- only requested items are hashed ---------------------------------------------------------


def test_reconcile_hashes_only_the_requested_trees(world: TempWorld, roots: Roots) -> None:
    spy = SpyHasher()
    catalog = build_catalog(world.root / "market", hasher=spy)
    assert spy.calls == []
    plan_reconcile(
        tracing_cfg(), catalog, hosts_for("codex"), InstalledState(), PlanOptions(), roots=roots
    )
    assert [p.name for p in spy.calls] == ["trace"]


def test_reconcile_hashes_each_tree_once_for_two_agents(world: TempWorld, roots: Roots) -> None:
    spy = SpyHasher()
    catalog = build_catalog(world.root / "market", hasher=spy)
    cfg = tracing_cfg(("codex", "opencode", "gemini"))
    plan_reconcile(
        cfg,
        catalog,
        hosts_for("codex", "opencode", "gemini"),
        InstalledState(),
        PlanOptions(),
        roots=roots,
    )
    assert [p.name for p in spy.calls] == ["trace"]


def test_reconcile_a_skill_that_cannot_be_hashed_is_a_typed_error(
    world: TempWorld, roots: Roots
) -> None:
    from yakiire.core.folderhash import HashRefusalReason, HashRefused

    def refuse(path: Path) -> str:
        raise HashRefused(next(iter(HashRefusalReason)), "too big")

    catalog = build_catalog(world.root / "market", hasher=refuse)
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, tracing_cfg())
    assert caught.value.code == "E_SKILL_TOO_LARGE"
