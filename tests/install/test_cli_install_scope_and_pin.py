"""`yakiire install`: no silent scope, and a version pin that is checked (W9-G3).

Two findings of the security review of the install command, each pinned by a hostile test:

* SCOPE. A run without a REF reconciles the whole effective configuration (user and project rows
  alike) and `prune_items` has no scope filter, so `--scope` cannot narrow it. An EXPLICIT
  `--scope`, also `--scope user` that equals the default, is refused with a fixed usage error
  before anything is planned (PROPOSAL: the spec text does not say that `--scope` narrows a
  whole-config run). With a REF, `--scope` keeps its meaning.
* PIN. `plugin:NAME==VERSION` names the version of the row, so it must equal the version the
  catalog carries; a different pin is `E_VERSION_CONFLICT` (exit 2), raised before the planner
  runs, for a dry run too, and before ANY REF of the run is applied. A skill REF and a bare name
  have no pin shape: they are refused as bad references. The same rule holds on the sibling paths:
  `plugin add NAME==VERSION` and `run_items.install_plugin` itself (the only guard of that path),
  and a pin DECLARED BY A LAYER (the whole-config run, and a REF install of that plugin), because
  the planner records a layer pin in the row too (PROPOSAL: the spec text, `version = pin or
  entry.version`, does not compare a pin with the catalog; owner question in the PR body).

Each refusal leaves the whole temp tree and the rows of both tables as they were (`facts_of`).
Every CliRunner call runs in a plain terminal (`cli_env`, through `run_install`).
"""

from typing import Any, Final

import pytest

from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_env import flat_text
from tests.install.support.cli_install_rig import deps_for, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.items_cli import run_kind
from tests.install.support.items_rig import new_chain, rig_over
from yakiire.install import exitmap
from yakiire.install.cli_install import SCOPE_NEEDS_REF
from yakiire.install.errors import InstallError
from yakiire.install.run_items import install_plugin

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "data-analyst"
OTHER: Final = "tracing"
BASE: Final = ("--agent", "codex")
CONFLICT: Final = "E_VERSION_CONFLICT"
WRONG_PINS: Final = ("9.9.9", "1.4.1", "1.3.9", "10.4.0")


def whole_config() -> Any:
    return pr.build_config(plugins=[pr.want("plugin", name) for name in (OTHER, "misc-utils")])


def smaller_config() -> Any:
    return pr.build_config(plugins=[pr.want("plugin", OTHER)])


# --- the scope of a run without a reference ----------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--scope", "user"],
        ["--scope", "project"],
        ["--scope", "user", "--prune"],
        ["--scope", "project", "--prune"],
        ["--scope", "project", "--dry-run"],
        ["--scope", "user", "--frozen"],
        ["--scope", "user", "--agent", "codex"],
    ],
)
def test_an_explicit_scope_without_a_reference_is_refused_before_any_write(
    world: TempWorld, write_audit: WriteAudit, argv: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    assert run_install(deps_for(chain, whole_config())).exit_code == 0
    seeded = run_install(deps_for(chain), f"plugin:{PLUGIN}", *BASE, "--scope", "project")
    assert seeded.exit_code == 0, seeded.output
    rows_before = live(chain)
    assert {(row.plugin, row.scope) for row in rows_before} >= {
        (PLUGIN, "project"),
        (OTHER, "user"),
    }
    facts_before = flow.facts_of(chain.apply_world)
    result = run_install(deps_for(chain, smaller_config()), *argv)
    assert result.exit_code == exitmap.EXIT_USAGE == 2, result.output
    assert SCOPE_NEEDS_REF in flat_text(result.output)
    assert flow.facts_of(chain.apply_world) == facts_before
    assert live(chain) == rows_before


def test_a_whole_config_run_without_a_scope_still_reconciles_every_scope(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain, whole_config()))
    assert result.exit_code == 0, result.output
    assert {row.plugin for row in live(chain)} == {OTHER, "misc-utils"}


@pytest.mark.parametrize("scope", ["user", "project"])
def test_an_explicit_scope_with_a_reference_keeps_its_meaning(
    world: TempWorld, write_audit: WriteAudit, scope: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), f"plugin:{PLUGIN}", *BASE, "--scope", scope)
    assert result.exit_code == 0, result.output
    assert {(row.plugin, row.scope) for row in live(chain)} == {(PLUGIN, scope)}


def test_a_bad_scope_without_a_reference_is_still_a_usage_error(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    result = run_install(deps_for(chain, whole_config()), "--scope", "galaxy")
    assert result.exit_code == 2, result.output
    assert flow.facts_of(chain.apply_world) == facts_before


# --- the version pin of a plugin reference -----------------------------------------------------


def test_a_pin_equal_to_the_catalog_version_installs_the_plugin(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), f"plugin:{PLUGIN}=={pr.VERSION}", *BASE)
    assert result.exit_code == 0, result.output
    rows = live(chain)
    assert {row.plugin for row in rows} == {PLUGIN}
    assert {row.version for row in rows} == {pr.VERSION}


@pytest.mark.parametrize("pin", WRONG_PINS)
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_pin_that_differs_from_the_catalog_version_writes_nothing(
    world: TempWorld, write_audit: WriteAudit, pin: str, dry_run: bool
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    argv = [f"plugin:{PLUGIN}=={pin}", *BASE, *(["--dry-run"] if dry_run else [])]
    result = run_install(deps_for(chain), *argv)
    assert result.exit_code == exitmap.exit_status(CONFLICT) == 2, result.output
    assert result.stderr.startswith(f"error: {CONFLICT}:")
    assert pin in result.stderr
    assert pr.VERSION in result.stderr
    assert result.stdout == ""
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


def test_a_wrong_pin_of_a_later_reference_stops_the_run_before_the_first_is_applied(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    argv = (f"plugin:{OTHER}", f"plugin:{PLUGIN}==9.9.9", *BASE)
    result = run_install(deps_for(chain), *argv)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(f"error: {CONFLICT}:")
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


@pytest.mark.parametrize("ref", [f"skill:pr-review=={pr.VERSION}", f"{PLUGIN}=={pr.VERSION}"])
def test_a_pin_on_a_skill_or_a_bare_reference_is_a_bad_reference(
    world: TempWorld, write_audit: WriteAudit, ref: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    result = run_install(deps_for(chain), ref, *BASE)
    assert result.exit_code == 2, result.output
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


def test_a_pin_for_a_plugin_the_catalog_lacks_is_the_unknown_plugin_error(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), f"plugin:no-such-plugin=={pr.VERSION}", *BASE)
    assert result.exit_code == exitmap.exit_status("E_UNKNOWN_PLUGIN") == 2
    assert result.stderr.startswith("error: E_UNKNOWN_PLUGIN")


# --- the same pin rule on the sibling paths ----------------------------------------------------


def test_plugin_add_with_a_different_pin_is_refused_and_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    result = run_kind("plugin", deps_for(chain), "add", f"{PLUGIN}==9.9.9", *BASE)
    assert result.exit_code == exitmap.exit_status(CONFLICT) == 2, result.output
    assert result.stderr.startswith(f"error: {CONFLICT}:")
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


def test_plugin_add_with_the_catalog_version_pin_installs_it(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_kind("plugin", deps_for(chain), "add", f"{PLUGIN}=={pr.VERSION}", *BASE)
    assert result.exit_code == 0, result.output
    assert {row.version for row in live(chain)} == {pr.VERSION}


@pytest.mark.parametrize("dry_run", [False, True])
def test_the_library_call_refuses_a_pin_that_differs_from_the_catalog(
    world: TempWorld, write_audit: WriteAudit, dry_run: bool
) -> None:
    chain = new_chain(world, write_audit, "codex")
    rig = rig_over(chain, pr.build_config())
    facts_before = flow.facts_of(chain.apply_world)
    with pytest.raises(InstallError) as caught:
        install_plugin(
            PLUGIN,
            scope="user",
            agent="codex",
            dry_run=dry_run,
            roots=rig.roots,
            version="9.9.9",
            deps=rig.deps,
            choice=rig.choice,
        )
    assert caught.value.code == CONFLICT
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


# --- a pin declared by a layer -----------------------------------------------------------------


def pinned_config(version: str, name: str = PLUGIN, **kwargs: Any) -> Any:
    return pr.build_config(plugins=[pr.want("plugin", name, version=version, **kwargs)])


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_layer_pin_that_differs_from_the_catalog_stops_a_whole_config_run(
    world: TempWorld, write_audit: WriteAudit, dry_run: bool
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    argv = ["--dry-run"] if dry_run else []
    result = run_install(deps_for(chain, pinned_config("9.9.9")), *argv)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(f"error: {CONFLICT}:")
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


def test_a_layer_pin_equal_to_the_catalog_version_is_recorded(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain, pinned_config(pr.VERSION)))
    assert result.exit_code == 0, result.output
    assert {(row.plugin, row.version) for row in live(chain)} == {(PLUGIN, pr.VERSION)}


def test_a_layer_pin_of_the_requested_plugin_stops_a_reference_install(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    facts_before = flow.facts_of(chain.apply_world)
    result = run_install(deps_for(chain, pinned_config("9.9.9")), f"plugin:{PLUGIN}", *BASE)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(f"error: {CONFLICT}:")
    assert live(chain) == []
    assert flow.facts_of(chain.apply_world) == facts_before


def test_a_layer_pin_of_another_plugin_does_not_stop_a_reference_install(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain, pinned_config("9.9.9", OTHER)), f"plugin:{PLUGIN}", *BASE)
    assert result.exit_code == 0, result.output
    assert {row.plugin for row in live(chain)} == {PLUGIN}


def test_a_layer_pin_of_another_agent_does_not_stop_a_run_for_this_agent(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    config = pinned_config("9.9.9", agents=("claude",))
    result = run_install(deps_for(chain, config), *BASE)
    assert result.exit_code == 0, result.output
    assert live(chain) == []
