"""Closed pins: an unattended update holds back what it cannot prove unpinned (W10-F9).

W10-F6 and W10-F8 guessed which items an op writes (its plugin, its skill, its targets, the skills
the NEW catalog gives a native plugin). Two guesses were still wrong: a skill op that writes the
same shared folder as a pinned plugin's op (`.agents/skills` is shared by the agents that read it)
or that belongs to a pinned plugin which has no op in this run, and a native plugin install that
carries a pinned skill the new release moved to another plugin (the installed skill set of a native
install is unknown). The bridge now fails closed for a scope root that holds a version pin:

  (a) an op that writes the same (scope root, skill folder) as a held-back op is held back too;
  (b) a skill op also writes its parent plugin, so the pin of the parent plugin holds it back;
  (c) a native plugin install is held back by a pinned skill the plugin does not provide.

A scope root with no pin is updated as before. The real planner feeds the first test; the others
script the plan so that each rule can be taken away alone.

Mutants this module is written against (each turns a named test red): rule (a) dropped (the ops
that share a folder with a held-back op are applied, in either order, or only one hop away); rule
(b) dropped (the skill op of a pinned plugin is applied when the plugin has no op); rule (c) dropped
(a native install is applied while a pinned skill moved out of it, or left the catalog); a pin on
another plugin holds back a native install; a scope without pins holds back anything.
"""

from dataclasses import replace
from pathlib import Path
from typing import Final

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
from tests.install.sync.test_updates_apply import make_op, record_row
from tests.install.sync.test_updates_apply_pins import (
    HELD_SKILL,
    ONE_SKILL,
    OTHER_SKILL,
    PLUGIN_OF_ONE,
    PLUGIN_WITH_TWO,
    UNRELATED_PLUGIN,
    UNRELATED_SKILL,
    applied_items,
    plugin_op,
    scripted_rig,
)
from tests.install.sync.test_updates_apply_scopes import (
    OLD_HASH,
    PINNED,
    VERSION_CONFLICT,
    config_with,
    requested,
    root_named,
)
from yakiire.install.catalog_model import Catalog
from yakiire.install.layers import EffectiveConfig
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledState, PlannedOp, PlanOptions
from yakiire.install.sync.updates_apply import UPDATE_PLAN_OPTIONS

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AGENTS: Final[tuple[AgentId, ...]] = ("codex", "cursor")
GONE_SKILL: Final = "vanished-skill"


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def native_op(catalog: Catalog, apply_world: aw.ApplyWorld, plugin: str, skill: str) -> PlannedOp:
    """An update op that installs the whole `plugin` natively (it carries every skill of it)."""
    found = catalog.plugin(plugin) or pytest.fail(f"{plugin} is not in the catalog")
    return replace(
        plugin_op(catalog, apply_world, plugin, skill),
        skill=None,
        mode="native",
        targets=(),
        source_sha256=catalog.source_sha256(found),
    )


def record_agent_rows(
    apply_world: aw.ApplyWorld,
    catalog: Catalog,
    cfg: EffectiveConfig,
    project: Path,
    agents: tuple[AgentId, ...],
) -> None:
    """Record the rows a fully applied `cfg` leaves in `project` for `agents`, at an OLD hash."""
    roots = Roots(home=apply_world.roots.home, project=project)
    first = plan_reconcile(
        cfg, catalog, hosts_for(*agents), InstalledState(), PlanOptions(), None, roots=roots
    )
    for row in state_with(applied_state(first), source_sha256=OLD_HASH).rows:
        apply_world.db.store.upsert_install(replace(row, id=f"a-{row.id}"))


def real_updates(
    apply_world: aw.ApplyWorld,
    catalog: Catalog,
    cfg: EffectiveConfig,
    project: Path,
    agents: tuple[AgentId, ...],
) -> tuple[PlannedOp, ...]:
    """The update ops the REAL planner makes for `cfg` over the recorded rows, asked the way the
    bridge asks (the roots of the project root, no prune, no force)."""
    state = InstalledState(apply_world.db.store.installs(include_removed=False))
    roots = Roots(home=apply_world.roots.home, project=project)
    plan = plan_reconcile(
        cfg, catalog, hosts_for(*agents), state, UPDATE_PLAN_OPTIONS, None, roots=roots
    )
    return tuple(op for op in plan.ops if op.op == "update")


# --- the real planner ----------------------------------------------------------------------------


def test_a_pinned_plugin_holds_back_the_skill_of_another_agent_that_shares_its_folder(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    project = root_named(apply_world, "repo-a")
    cfg = build_config(
        agents=AGENTS,
        plugins=[
            want(
                "plugin", PLUGIN_OF_ONE, version=PINNED, agents=("codex",), declared_by=(REPO_REF,)
            )
        ],
        skills=[want("skill", ONE_SKILL, agents=("cursor",), declared_by=(REPO_REF,))],
    )
    record_agent_rows(apply_world, market, cfg, project, AGENTS)
    ops = real_updates(apply_world, market, cfg, project, AGENTS)
    folders = [target for op in ops for target in op.targets]
    assert len(folders) == len(ops) == 2, [(op.agent, op.kind, op.name, op.targets) for op in ops]
    assert len(set(folders)) == 1, "the scenario is a shared folder"
    assert {op.kind for op in ops} == {"plugin", "skill"}
    rig = scripted_rig(apply_world, market, cfg, *ops)

    outcome = rig.run()

    assert (applied_items(rig), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (0, (), (VERSION_CONFLICT,))


# --- (b) the parent plugin of a skill op ---------------------------------------------------------


def test_a_pinned_plugin_with_no_op_in_this_run_holds_back_the_skill_op_it_provides(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin", pin=PINNED))
    pinned_parent = make_op(market, apply_world, skill=ONE_SKILL)
    other_parent = make_op(market, apply_world, skill=UNRELATED_SKILL)
    assert (pinned_parent.kind, pinned_parent.plugin, pinned_parent.version) == (
        "skill",
        None,
        VERSION,
    )
    rig = scripted_rig(apply_world, market, cfg, pinned_parent, other_parent)

    outcome = rig.run()

    assert applied_items(rig) == [(UNRELATED_SKILL, UNRELATED_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


# --- (a) the folder of a held-back op ------------------------------------------------------------


@pytest.mark.parametrize("sharing_first", [False, True])
def test_an_op_that_writes_the_folder_of_a_held_back_op_is_held_back_too(
    apply_world: aw.ApplyWorld, market: Catalog, sharing_first: bool
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin", pin=PINNED))
    held = plugin_op(market, apply_world, PLUGIN_OF_ONE, ONE_SKILL)
    sharing = plugin_op(market, apply_world, UNRELATED_PLUGIN, UNRELATED_SKILL, folder=ONE_SKILL)
    kept = plugin_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL)
    assert sharing.targets == held.targets
    ops = (sharing, held, kept) if sharing_first else (held, sharing, kept)
    rig = scripted_rig(apply_world, market, cfg, *ops)

    outcome = rig.run()

    assert applied_items(rig) == [(PLUGIN_WITH_TWO, OTHER_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


def test_the_folders_of_an_op_held_back_for_its_folder_hold_back_the_ops_that_share_them(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin", pin=PINNED))
    held = plugin_op(market, apply_world, PLUGIN_OF_ONE, ONE_SKILL)
    last = plugin_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL, folder=UNRELATED_SKILL)
    middle = replace(
        plugin_op(market, apply_world, UNRELATED_PLUGIN, UNRELATED_SKILL, folder=ONE_SKILL),
        targets=(*held.targets, *last.targets),
    )
    kept = plugin_op(market, apply_world, PLUGIN_WITH_TWO, HELD_SKILL)
    rig = scripted_rig(apply_world, market, cfg, last, middle, held, kept)

    outcome = rig.run()

    assert applied_items(rig) == [(PLUGIN_WITH_TWO, HELD_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


# --- (c) a native install and the skills it may carry --------------------------------------------


@pytest.mark.parametrize("pinned_skill", [ONE_SKILL, GONE_SKILL])
def test_a_native_install_is_held_back_by_a_pinned_skill_that_the_plugin_does_not_provide(
    apply_world: aw.ApplyWorld, market: Catalog, pinned_skill: str
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("skill", pin=PINNED, name=pinned_skill))
    native = native_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL)
    kept = plugin_op(market, apply_world, UNRELATED_PLUGIN, UNRELATED_SKILL)
    provided = {skill.name for skill in (market.plugin(PLUGIN_WITH_TWO) or pytest.fail()).skills}
    assert pinned_skill not in provided
    rig = scripted_rig(apply_world, market, cfg, native, kept)

    outcome = rig.run()

    assert applied_items(rig) == [(UNRELATED_PLUGIN, UNRELATED_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


def test_a_pin_on_another_plugin_does_not_hold_back_a_native_install(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin", pin=PINNED, name=UNRELATED_PLUGIN))
    native = native_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL)
    rig = scripted_rig(apply_world, market, cfg, native)

    outcome = rig.run()

    assert applied_items(rig) == [(PLUGIN_WITH_TWO, None)]
    assert (outcome.items_updated, outcome.errors) == (1, ())


# --- no pin ---------------------------------------------------------------------------------------


def test_a_scope_with_no_pin_updates_every_op_it_planned(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin"), requested("skill"))
    native = native_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL)
    bare = make_op(market, apply_world, skill=ONE_SKILL)
    flattened = plugin_op(market, apply_world, UNRELATED_PLUGIN, UNRELATED_SKILL)
    rig = scripted_rig(apply_world, market, cfg, native, bare, flattened)

    outcome = rig.run()

    assert applied_items(rig) == [
        (PLUGIN_WITH_TWO, None),
        (ONE_SKILL, ONE_SKILL),
        (UNRELATED_PLUGIN, UNRELATED_SKILL),
    ]
    assert (outcome.items_updated, outcome.errors) == (3, ())
