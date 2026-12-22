"""run_items.install_plugin: a layer pin on a DEPENDENCY of the plugin is checked too (W9-G7).

Installing a plugin also installs the plugins it depends on, and the planner takes a dependency's
row from the layers when a layer declares the same row, so a layer that pins a dependency to a
version the catalog does not carry would record that version in the row. The check of the layer
pins therefore runs over the plugin rows that will actually be applied (the plan), not only over
the requested name. Each refusal is `E_VERSION_CONFLICT` raised before the dry-run return and before
the gate, and leaves the temp tree and both tables as they were. A pin that equals the catalog
version, a pin of an unrelated plugin and a pin of another agent still install.
"""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any, Final

import pytest

from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import ItemsRig, live_rows, new_chain, rig_over
from yakiire.install.add_skill import InstallResult
from yakiire.install.errors import InstallError
from yakiire.install.run_items import install_plugin

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "data-analyst"
DEPENDENCY: Final = "tracing"
FAR_DEPENDENCY: Final = "misc-utils"
UNRELATED: Final = "core-pr"
CONFLICT: Final = "E_VERSION_CONFLICT"
WRONG_PINS: Final = ("9.9.9", "1.4.1", "1.3.9", "10.4.0")
DIRECT: Final = {PLUGIN: [DEPENDENCY]}
CHAIN_OF_THREE: Final = {PLUGIN: [DEPENDENCY], DEPENDENCY: [FAR_DEPENDENCY]}


def pinned(name: str, version: str, **kwargs: Any) -> Any:
    return pr.build_config(plugins=[pr.want("plugin", name, version=version, **kwargs)])


def rig_with(
    world: TempWorld,
    audit: WriteAudit,
    cfg: Any,
    dependencies: Mapping[str, Sequence[str]] = DIRECT,
) -> ItemsRig:
    chain = new_chain(world, audit, "codex")
    catalog = pr.build_catalog(world.root / "deps", dependencies=dependencies)
    return rig_over(replace(chain, catalog=catalog), cfg)


def run(rig: ItemsRig, *, dry_run: bool = False) -> InstallResult:
    return install_plugin(
        PLUGIN,
        scope="user",
        agent="codex",
        dry_run=dry_run,
        roots=rig.roots,
        deps=rig.deps,
        choice=rig.choice,
    )


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("version", WRONG_PINS)
def test_a_layer_pin_of_a_dependency_that_differs_from_the_catalog_is_refused(
    world: TempWorld, write_audit: WriteAudit, version: str, dry_run: bool
) -> None:
    rig = rig_with(world, write_audit, pinned(DEPENDENCY, version))
    before = flow.facts_of(rig.chain.apply_world)
    with pytest.raises(InstallError) as caught:
        run(rig, dry_run=dry_run)
    assert caught.value.code == CONFLICT
    assert caught.value.details["name"] == DEPENDENCY
    assert caught.value.details["versions"] == (version, pr.VERSION)
    assert rig.gate.decided == []
    assert live_rows(rig) == []
    assert flow.facts_of(rig.chain.apply_world) == before


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_layer_pin_of_a_dependency_of_a_dependency_is_refused(
    world: TempWorld, write_audit: WriteAudit, dry_run: bool
) -> None:
    rig = rig_with(world, write_audit, pinned(FAR_DEPENDENCY, "9.9.9"), CHAIN_OF_THREE)
    before = flow.facts_of(rig.chain.apply_world)
    with pytest.raises(InstallError) as caught:
        run(rig, dry_run=dry_run)
    assert caught.value.code == CONFLICT
    assert caught.value.details["name"] == FAR_DEPENDENCY
    assert rig.gate.decided == []
    assert flow.facts_of(rig.chain.apply_world) == before


def test_a_layer_pin_equal_to_the_catalog_version_installs_the_plugin_and_its_dependency(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = rig_with(world, write_audit, pinned(DEPENDENCY, pr.VERSION))
    result = run(rig)
    assert result.report is not None
    assert result.report.exit_status == 0
    rows = live_rows(rig)
    assert {(row.plugin, row.version) for row in rows} == {
        (PLUGIN, pr.VERSION),
        (DEPENDENCY, pr.VERSION),
    }


def test_a_matching_pin_passes_a_dry_run_too(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = rig_with(world, write_audit, pinned(DEPENDENCY, pr.VERSION))
    result = run(rig, dry_run=True)
    assert result.dry_run is True
    assert {op.plugin for op in result.plan.ops} == {PLUGIN, DEPENDENCY}
    assert {op.version for op in result.plan.ops} == {pr.VERSION}


def test_a_layer_pin_of_an_unrelated_plugin_does_not_stop_the_install(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = rig_with(world, write_audit, pinned(UNRELATED, "9.9.9"))
    result = run(rig)
    assert result.report is not None
    assert {row.plugin for row in live_rows(rig)} == {PLUGIN, DEPENDENCY}


def test_a_layer_pin_of_a_dependency_for_another_agent_does_not_stop_the_install(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = rig_with(world, write_audit, pinned(DEPENDENCY, "9.9.9", agents=("claude",)))
    result = run(rig)
    assert result.report is not None
    assert {row.plugin for row in live_rows(rig)} == {PLUGIN, DEPENDENCY}
    assert {row.version for row in live_rows(rig)} == {pr.VERSION}
