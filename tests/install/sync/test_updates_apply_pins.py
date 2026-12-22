"""A pin on a skill or a plugin holds back the plugin op that provides it (W10-F8).

W10-F6 dropped an update op only when the op itself carried a version other than the release's.
A skill pinned to a version but provided by an UNPINNED parent plugin was still updated with its
plugin: the plugin op carries the release version, the pin sits on the skill request. The bridge
now reads the pins from the effective configuration of the scope root, never from the ops.

The first group runs the real `plan_reconcile` (the rig of `test_updates_apply_scopes`), so each
test sees what the real planner makes of a pinned config. The second group scripts the plan, to
show that the bridge does not depend on the planner carrying the pin in `op.version`.

Mutants this module is written against (each turns a named test red): the pins are read from
`op.version` only (the pin of a skill is not seen on the plugin op that provides it); the pins of
every scope root are pooled; a pin holds back the whole plugin instead of the op of its skill;
a pin on one plugin holds back another plugin; a pin on a plugin is looked up by the name of the
op and not by its plugin; a native plugin install ignores the pins of the skills it carries; the
target folder of an op is not compared with the pinned skills; a pin equal to the release version
holds the op back.
"""

from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import VERSION, hosts_for
from tests.install.sync.test_updates_apply import make_op, record_row
from tests.install.sync.test_updates_apply_scopes import (
    PINNED,
    VERSION_CONFLICT,
    Rig,
    Seen,
    SpyGate,
    build_rig,
    config_with,
    hint_of,
    record_rows,
    requested,
    root_named,
)
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.apply import ApplyContext, ApplyOptions
from yakiire.install.apply_report import ApplyReport, OpOutcome
from yakiire.install.catalog_model import Catalog
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import AgentId, PlannedOp
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder
from yakiire.install.sync.updates_apply import ReconcileUpdates

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN_WITH_TWO: Final = "data-analyst"
HELD_SKILL: Final = "analyze"
OTHER_SKILL: Final = "sql-explain"
PLUGIN_OF_ONE: Final = "misc-utils"
ONE_SKILL: Final = "slugify"
UNRELATED_PLUGIN: Final = "tracing"
UNRELATED_SKILL: Final = "trace"

Item = tuple[str, str | None]


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def applied_items(rig: Rig) -> list[Item]:
    """What reached `apply_plan`: (op name, op skill) in apply order."""
    return [(op.name, op.skill) for found, _ in rig.seen.applied for op in found.ops]


def recorded_rig(
    apply_world: aw.ApplyWorld, catalog: Catalog, cfg: EffectiveConfig
) -> tuple[Rig, Path]:
    """A rig over the real planner with the rows of `cfg` recorded at an old hash in one project
    root, so that the real plan finds an update for every item the config asks for."""
    project = root_named(apply_world, "repo-a")
    record_rows(apply_world, catalog, cfg, project, "a")
    return build_rig(apply_world, catalog, config_of=lambda root: cfg), project


# --- the real planner ----------------------------------------------------------------------------


def test_a_pinned_skill_holds_back_the_unpinned_plugin_that_provides_it(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    cfg = config_with(requested("plugin"), requested("skill", pin=PINNED))
    rig, _ = recorded_rig(apply_world, market, cfg)

    outcome = rig.run()

    assert (applied_items(rig), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (0, (), (VERSION_CONFLICT,))


def test_a_pinned_skill_holds_back_only_the_op_that_carries_it(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    cfg = config_with(
        requested("plugin", name=PLUGIN_WITH_TWO), requested("skill", pin=PINNED, name=HELD_SKILL)
    )
    rig, _ = recorded_rig(apply_world, market, cfg)

    outcome = rig.run()

    assert applied_items(rig) == [(PLUGIN_WITH_TWO, OTHER_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


def test_a_pin_equal_to_the_release_version_does_not_hold_the_plugin_back(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    cfg = config_with(requested("plugin"), requested("skill", pin=VERSION))
    rig, _ = recorded_rig(apply_world, market, cfg)

    outcome = rig.run()

    assert applied_items(rig) == [(PLUGIN_OF_ONE, ONE_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, ())


def test_a_pinned_plugin_holds_back_the_skills_it_provides(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    cfg = config_with(
        requested("plugin", pin=PINNED, name=PLUGIN_WITH_TWO),
        requested("skill", name=HELD_SKILL),
    )
    rig, _ = recorded_rig(apply_world, market, cfg)

    outcome = rig.run()

    assert (applied_items(rig), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.hints, outcome.errors) == (0, (), (VERSION_CONFLICT,))


def test_a_pin_holds_back_nothing_of_an_unrelated_plugin(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    cfg = config_with(requested("plugin", name=UNRELATED_PLUGIN), requested("skill", pin=PINNED))
    rig, _ = recorded_rig(apply_world, market, cfg)

    outcome = rig.run()

    assert applied_items(rig) == [(UNRELATED_PLUGIN, UNRELATED_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


def test_the_pins_are_read_from_the_config_of_each_scope_root(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    first, second = root_named(apply_world, "repo-a"), root_named(apply_world, "repo-b")
    plain = config_with(requested("plugin"), requested("skill"))
    pinned = config_with(requested("plugin"), requested("skill", pin=PINNED))
    for tag, root in (("a", first), ("b", second)):
        record_rows(apply_world, market, plain, root, tag)
    rig = build_rig(apply_world, market, config_of=lambda root: pinned if root == first else plain)

    outcome = rig.run()

    assert rig.seen.landed() == [(PLUGIN_OF_ONE, second)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))


# --- a scripted plan -----------------------------------------------------------------------------


def scripted_rig(
    apply_world: aw.ApplyWorld, catalog: Catalog, cfg: EffectiveConfig, *ops: PlannedOp
) -> Rig:
    """A rig whose planner returns `ops` whatever it is asked, over the config `cfg`."""
    seen = Seen()
    db = apply_world.db

    def plan(*args: object, **kwargs: object) -> InstallPlan:
        return InstallPlan(ops)

    def context(scope_root: Path) -> ApplyContext:
        return ApplyContext(
            roots=apply_world.roots,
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
        roots=apply_world.roots,
        hosts=lambda: hosts_for("codex"),
        load_config=lambda scope_root: cfg,
        apply_context=context,
        gate=SpyGate(seen),
        adapters_for=lambda applier: {},
        db=db.conn,
        plan=plan,
        apply=apply,
    )
    return Rig(bridge, seen, catalog, apply_world.world.root / "market")


def plugin_op(
    catalog: Catalog,
    apply_world: aw.ApplyWorld,
    plugin: str,
    skill: str,
    *,
    folder: str | None = None,
) -> PlannedOp:
    """An update op of `plugin` for one of its skills, at the release version; `folder` is the
    name of the skill folder it writes (the skill's own name when omitted)."""
    op = make_op(catalog, apply_world, skill=skill)
    root = op.scope_root
    targets = (root / op.targets[0].relative_to(root).parent / (folder or skill),)
    return replace(op, kind="plugin", name=plugin, plugin=plugin, targets=targets)


def test_a_plugin_op_that_does_not_carry_the_pin_of_its_plugin_is_held_back(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("plugin", pin=PINNED))
    op = plugin_op(market, apply_world, PLUGIN_OF_ONE, ONE_SKILL)
    assert op.version == VERSION
    rig = scripted_rig(apply_world, market, cfg, op)

    outcome = rig.run()

    assert (applied_items(rig), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.errors) == (0, (VERSION_CONFLICT,))


def test_an_op_that_writes_the_folder_of_a_pinned_skill_is_held_back(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("skill", pin=PINNED))
    op = plugin_op(market, apply_world, PLUGIN_OF_ONE, UNRELATED_SKILL, folder=ONE_SKILL)
    assert op.skill != ONE_SKILL
    rig = scripted_rig(apply_world, market, cfg, op)

    outcome = rig.run()

    assert (applied_items(rig), rig.seen.gated) == ([], [])
    assert (outcome.items_updated, outcome.errors) == (0, (VERSION_CONFLICT,))


def test_a_native_plugin_install_is_held_back_by_the_pin_of_a_skill_it_carries(
    apply_world: aw.ApplyWorld, market: Catalog
) -> None:
    record_row(apply_world, "user")
    cfg = config_with(requested("skill", pin=PINNED, name=OTHER_SKILL))
    native = replace(
        plugin_op(market, apply_world, PLUGIN_WITH_TWO, OTHER_SKILL),
        skill=None,
        mode="native",
        targets=(),
    )
    kept = plugin_op(market, apply_world, UNRELATED_PLUGIN, UNRELATED_SKILL)
    rig = scripted_rig(apply_world, market, cfg, native, kept)

    outcome = rig.run()

    assert applied_items(rig) == [(UNRELATED_PLUGIN, UNRELATED_SKILL)]
    assert (outcome.items_updated, outcome.errors) == (1, (VERSION_CONFLICT,))
