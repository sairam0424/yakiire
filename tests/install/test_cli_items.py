"""The plugin and skill apps: add, remove, list and info (W9-U5b).

The world is the real chain of the apply tests behind injected CLI dependencies, as for
`yakiire install`. Every CliRunner call runs in a plain terminal (`cli_env`, through
`items_cli.run_kind`). The sections: add touches only the named item; neither add command starts a
sync (and the same world does start one for `install`); remove takes only the named item and
`--purge` says the lock entry stays; list and info read attributes, write nothing and show only
the rows under the roots of the run; hostile catalog text is shown escaped; the static shape of
`cli_items.py`.
"""

import ast
import json
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import cli_env, fixtures
from tests.install.support import cli_world as cw
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, live
from tests.install.support.env import TempWorld
from tests.install.support.flow_world import Chain
from tests.install.support.items_cli import (
    HOSTILE_OWNER,
    HOSTILE_TIER,
    run_install_ref,
    run_kind,
    sync_deps,
    tree_digest,
    with_foreign_root_rows,
    with_hostile_catalog,
    without_project,
)
from tests.install.support.items_rig import new_chain
from yakiire.install import cli_items, exitmap
from yakiire.install.cli_items import PURGE_NOTICE, build_plugin_app, build_skill_app

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AGENT: Final = ("--agent", "codex")
PLUGINS: Final = ("data-analyst", "tracing")
SKILLS: Final = ("slugify", "trace")
ITEMS: Final = [("plugin", PLUGINS), ("skill", SKILLS)]


def names_of(kind: str, chain: Chain) -> set[str | None]:
    rows = live(chain)
    return {row.plugin if kind == "plugin" else row.skill for row in rows}


# --- add ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kind", "names"), ITEMS, ids=["plugin", "skill"])
def test_add_installs_only_the_named_item(
    world: TempWorld, write_audit: WriteAudit, kind: str, names: tuple[str, str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    cfg = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    deps = deps_for(chain, cfg)
    result = run_kind(kind, deps, "add", names[0], *AGENT)
    assert result.exit_code == 0, result.output
    assert names[0] in result.stdout
    assert names_of(kind, chain) == {names[0]}


@pytest.mark.parametrize(("kind", "names"), ITEMS, ids=["plugin", "skill"])
def test_add_dry_run_writes_nothing(
    world: TempWorld, write_audit: WriteAudit, kind: str, names: tuple[str, str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    before = tree_digest(chain.apply_world.world.root)
    result = run_kind(kind, deps_for(chain), "add", names[0], *AGENT, "--dry-run")
    assert result.exit_code == 0, result.output
    assert names[0] in result.stdout
    assert live(chain) == []
    assert tree_digest(chain.apply_world.world.root) == before


def test_neither_add_command_nor_any_other_command_starts_a_sync_where_install_would(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    spawn = cw.RecordingSpawn()
    deps = sync_deps(chain, spawn)
    steps = [
        ("plugin", ("add", PLUGINS[0], *AGENT)),
        ("skill", ("add", SKILLS[0], *AGENT, "--no-sync")),
        ("plugin", ("list",)),
        ("plugin", ("list", "--available")),
        ("plugin", ("info", PLUGINS[0])),
        ("skill", ("list",)),
        ("skill", ("info", SKILLS[0])),
        ("skill", ("remove", SKILLS[0], *AGENT)),
        ("plugin", ("remove", PLUGINS[0], *AGENT)),
    ]
    for kind, argv in steps:
        result = run_kind(kind, deps, *argv)
        assert result.exit_code == 0, (kind, argv, result.output)
    assert spawn.requests == []
    control = run_install_ref(deps, "plugin:tracing", *AGENT)
    assert control.exit_code == 0, control.output
    assert len(spawn.requests) == 1


# --- remove ------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kind", "names"), ITEMS, ids=["plugin", "skill"])
def test_remove_takes_only_the_named_item_and_purge_says_the_lock_entry_stays(
    world: TempWorld, write_audit: WriteAudit, kind: str, names: tuple[str, str]
) -> None:
    first, second = names
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    for name in names:
        assert run_kind(kind, deps, "add", name, *AGENT).exit_code == 0
    assert names_of(kind, chain) == {first, second}
    dry = run_kind(kind, deps, "remove", first, *AGENT, "--dry-run")
    assert dry.exit_code == 0, dry.output
    assert names_of(kind, chain) == {first, second}
    purged = run_kind(kind, deps, "remove", first, "--purge", *AGENT)
    assert purged.exit_code == 0, purged.output
    assert PURGE_NOTICE in purged.stderr
    assert names_of(kind, chain) == {second}
    plain = run_kind(kind, deps, "remove", second, *AGENT)
    assert plain.exit_code == 0, plain.output
    assert PURGE_NOTICE not in plain.stderr
    assert live(chain) == []


@pytest.mark.parametrize(("kind", "names"), ITEMS, ids=["plugin", "skill"])
def test_remove_of_an_item_that_is_not_installed_is_a_usage_error(
    world: TempWorld, write_audit: WriteAudit, kind: str, names: tuple[str, str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_kind(kind, deps, "add", names[1], *AGENT).exit_code == 0
    result = run_kind(kind, deps, "remove", names[0], *AGENT)
    code = "E_UNKNOWN_PLUGIN" if kind == "plugin" else "E_UNKNOWN_SKILL"
    assert result.exit_code == exitmap.exit_status(code) == 2
    assert code in result.stderr
    assert names_of(kind, chain) == {names[1]}


def test_remove_of_an_item_a_layer_asks_for_is_refused_and_removes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, pr.build_config(plugins=[pr.want("plugin", PLUGINS[1])]))
    assert run_kind("plugin", deps, "add", PLUGINS[1], *AGENT).exit_code == 0
    result = run_kind("plugin", deps, "remove", PLUGINS[1], *AGENT)
    assert result.exit_code == exitmap.exit_status("E_REQUIRED_BY_LAYER")
    assert "E_REQUIRED_BY_LAYER" in result.stderr
    assert names_of("plugin", chain) == {PLUGINS[1]}


def test_remove_in_a_scope_without_a_root_is_the_path_escape_error_and_removes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_kind("skill", deps, "add", SKILLS[0], *AGENT).exit_code == 0
    result = run_kind(
        "skill", without_project(chain, deps), "remove", SKILLS[0], "--scope", "project"
    )
    assert result.exit_code == exitmap.exit_status("E_PATH_ESCAPE")
    assert "E_PATH_ESCAPE" in result.stderr
    assert names_of("skill", chain) == {SKILLS[0]}


@pytest.mark.parametrize("kind", ["plugin", "skill"])
def test_remove_names_a_plain_name_and_the_scope_filter_spares_other_scopes(
    world: TempWorld, write_audit: WriteAudit, kind: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_kind(kind, deps, "add", dict(ITEMS)[kind][0], *AGENT).exit_code == 0
    suffixed = run_kind(kind, deps, "remove", f"{dict(ITEMS)[kind][0]}@elsewhere", *AGENT)
    assert suffixed.exit_code == 2
    other_scope = run_kind(kind, deps, "remove", dict(ITEMS)[kind][0], *AGENT, "--scope", "project")
    assert other_scope.exit_code != 0
    assert names_of(kind, chain) == {dict(ITEMS)[kind][0]}


# --- list and info -----------------------------------------------------------------------------


def test_list_shows_the_installed_plugins_and_skills_and_the_catalog_with_available(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    empty = run_kind("plugin", deps, "list")
    assert empty.exit_code == 0 and cli_items.NOTHING_INSTALLED in empty.stdout
    assert run_kind("plugin", deps, "add", PLUGINS[0], *AGENT).exit_code == 0
    assert run_kind("skill", deps, "add", SKILLS[0], *AGENT).exit_code == 0
    plugins = run_kind("plugin", deps, "list")
    assert plugins.exit_code == 0, plugins.output
    assert PLUGINS[0] in plugins.stdout and "codex" in plugins.stdout
    assert PLUGINS[1] not in plugins.stdout
    as_json = json.loads(run_kind("plugin", deps, "list", "--json").stdout)
    assert [item["name"] for item in as_json["items"]] == [PLUGINS[0]]
    skills = json.loads(run_kind("skill", deps, "list", "--format", "json").stdout)
    assert SKILLS[0] in {item["name"] for item in skills["items"]}
    offered = run_kind("plugin", deps, "list", "--available")
    assert offered.exit_code == 0, offered.output
    for plugin in chain.catalog.plugins:
        assert plugin.name in offered.stdout
    offered_skills = run_kind("skill", deps, "list", "--available").stdout
    for plugin in chain.catalog.plugins:
        for skill in plugin.skills:
            assert skill.name in offered_skills


def test_info_shows_the_catalog_entry_and_the_installed_rows_and_refuses_the_unknown(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_kind("plugin", deps, "add", PLUGINS[0], *AGENT).exit_code == 0
    plugin = chain.catalog.plugin(PLUGINS[0])
    assert plugin is not None
    shown = run_kind("plugin", deps, "info", PLUGINS[0])
    assert shown.exit_code == 0, shown.output
    assert plugin.version in shown.stdout and "installed" in shown.stdout
    for skill in plugin.skills:
        assert skill.name in shown.stdout
    skill_info = json.loads(run_kind("skill", deps, "info", "trace", "--json").stdout)
    assert [fact["plugin"] for fact in skill_info["catalog"]] == ["tracing"]
    unknown = run_kind("plugin", deps, "info", "no-such-plugin")
    assert unknown.exit_code == 2 and "E_UNKNOWN_PLUGIN" in unknown.stderr
    unknown_skill = run_kind("skill", deps, "info", "no-such-skill")
    assert unknown_skill.exit_code == 2 and "E_UNKNOWN_SKILL" in unknown_skill.stderr
    bad = run_kind("plugin", deps, "info", "Bad Name!")
    assert bad.exit_code == 2


@pytest.mark.parametrize(
    "argv",
    [
        ("plugin", ("list",)),
        ("plugin", ("list", "--available")),
        ("plugin", ("info", PLUGINS[0])),
        ("skill", ("list",)),
        ("skill", ("list", "--available", "--json")),
        ("skill", ("info", SKILLS[0])),
        ("skill", ("info", "no-such-skill")),
    ],
    ids=lambda argv: " ".join(argv[1]),
)
def test_the_read_commands_write_nothing(
    world: TempWorld, write_audit: WriteAudit, argv: tuple[str, tuple[str, ...]]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_kind("plugin", deps, "add", PLUGINS[0], *AGENT).exit_code == 0
    assert run_kind("skill", deps, "add", SKILLS[0], *AGENT).exit_code == 0
    rows = live(chain)
    before = tree_digest(chain.apply_world.world.root)
    run_kind(argv[0], deps, *argv[1])
    assert tree_digest(chain.apply_world.world.root) == before
    assert live(chain) == rows


def test_hostile_catalog_text_is_shown_escaped_on_one_line_each(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = with_hostile_catalog(chain, deps_for(chain), "data-analyst", "analyze")
    shown = (
        run_kind("plugin", deps, "info", "data-analyst").stdout
        + run_kind("plugin", deps, "list", "--available").stdout
        + run_kind("skill", deps, "info", "analyze").stdout
        + run_kind("plugin", deps, "info", "data-analyst", "--json").stdout
    )
    assert "\x1b" not in shown and "\x07" not in shown
    assert shown.isascii()
    assert r"\x1b" in shown
    assert not any(line.startswith("error:") for line in shown.splitlines())
    assert HOSTILE_OWNER not in shown


@pytest.mark.parametrize("kind", ["plugin", "skill"])
def test_list_and_info_hide_the_rows_of_another_project_root(
    world: TempWorld, write_audit: WriteAudit, kind: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    name = dict(ITEMS)[kind][0]
    assert run_kind(kind, deps, "add", name, *AGENT).exit_code == 0
    fed: list[int] = []
    mixed_deps = with_foreign_root_rows(deps, fed)
    for argv in (("list",), ("list", "--json"), ("info", name), ("info", name, "--json")):
        plain = run_kind(kind, deps, *argv)
        mixed = run_kind(kind, mixed_deps, *argv)
        assert plain.exit_code == mixed.exit_code == 0, mixed.output
        assert mixed.stdout == plain.stdout, argv
        assert "(project)" not in mixed.stdout
    assert fed and all(count > 0 for count in fed)


@pytest.mark.parametrize("kind", ["plugin", "skill"])
def test_list_shows_the_project_rows_of_the_run_once_beside_a_foreign_project(
    world: TempWorld, write_audit: WriteAudit, kind: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    name = dict(ITEMS)[kind][0]
    assert run_kind(kind, deps, "add", name, *AGENT, "--scope", "project").exit_code == 0
    mixed = run_kind(kind, with_foreign_root_rows(deps, []), "list")
    own = [line for line in mixed.stdout.splitlines() if name in line]
    assert len(own) == 1 and "(project)" in own[0], mixed.stdout
    assert mixed.stdout == run_kind(kind, deps, "list").stdout


def test_info_text_keeps_a_blank_between_every_label_and_its_value(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    shown = run_kind("plugin", deps_for(chain), "info", PLUGINS[0]).stdout
    line = next(line for line in shown.splitlines() if line.startswith("depends_on"))
    assert line.split(None, 1)[0] == "depends_on", line


def test_a_hostile_tier_in_the_available_list_is_shown_escaped(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = with_hostile_catalog(chain, deps_for(chain), "data-analyst", "analyze")
    shown = run_kind("plugin", deps, "list", "--available").stdout
    assert "\x1b" not in shown and "\x07" not in shown
    assert shown.isascii()
    assert r"\x1b" in shown and r"\x07" in shown
    assert HOSTILE_TIER not in shown


# --- help, usage and the inert build -----------------------------------------------------------


def test_each_app_shows_the_help_of_its_own_kind(world: TempWorld) -> None:
    plugin_help = cli_env.render_help(build_plugin_app(), ["add"])
    skill_help = cli_env.render_help(build_skill_app(), ["add"])
    assert "The name of the plugin." in plugin_help and "--no-sync" in plugin_help
    assert "The name of the skill." in skill_help
    remove_help = cli_env.render_help(build_plugin_app(), ["remove"])
    assert "--purge" in remove_help and "--prune" not in remove_help
    assert "--frozen" not in plugin_help and "--prune" not in plugin_help


@pytest.mark.parametrize("kind", ["plugin", "skill"])
@pytest.mark.parametrize(
    "argv",
    [
        ["add", "Bad Name!"],
        ["add", "x", "--agent", "vim"],
        ["add", "x", "--scope", "galaxy"],
        ["add", "x", "--mode", "teleport"],
        ["remove", "Bad Name!"],
        ["info", "Bad Name!"],
        ["list", "--json", "--format", "text"],
    ],
    ids=lambda argv: " ".join(argv),
)
def test_a_bad_argument_is_a_usage_error_that_changes_nothing(
    world: TempWorld, write_audit: WriteAudit, kind: str, argv: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_kind(kind, deps_for(chain), *argv)
    assert result.exit_code == 2
    assert "internal error" not in result.output
    assert live(chain) == []


@pytest.mark.parametrize("option", [["--strict"], ["--force"], ["--mode", "skills-dir"]])
def test_a_skill_add_refuses_the_options_a_skill_has_no_use_for(
    world: TempWorld, write_audit: WriteAudit, option: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_kind("skill", deps_for(chain), "add", SKILLS[0], *AGENT, *option)
    assert result.exit_code == 2
    assert "do not apply to a skill request" in result.output
    assert live(chain) == []


@pytest.mark.parametrize("kind", ["plugin", "skill"])
@pytest.mark.parametrize(
    "argv", [["add", "x"], ["remove", "x"], ["list"], ["info", "x"]], ids=lambda a: a[0]
)
def test_the_apps_built_with_no_dependencies_are_inert(kind: str, argv: list[str]) -> None:
    result = cli_env.invoke(build_plugin_app() if kind == "plugin" else build_skill_app(), argv)
    assert result.exit_code == exitmap.exit_status("E_AGENT_CMD_FAILED")
    assert "not wired in this build" in result.stderr


# --- the shape of the module -------------------------------------------------------------------

FORBIDDEN_CALLS: Final = frozenset(
    {
        "print",
        "echo",
        "write",
        "candidate_of",
        "skill_item",
        "plugin_item",
        "purge_scope",
        "prune_items",
        "maybe_spawn_sync",
    }
)
TOP_LEVEL_ALLOWED: Final = frozenset(
    {
        "cli_args",
        "cli_ask",
        "cli_deps",
        "cli_exit",
        "cli_help",
        "cli_install",
        "cli_out",
        "cli_report",
        "errors",
        "roots",
        "seam",
    }
)


def module_tree() -> ast.Module:
    return ast.parse(Path(cli_items.__file__).read_text(encoding="utf-8"))


def test_cli_items_prints_only_through_cli_out_and_calls_no_whole_scope_or_tier_cap_function() -> (
    None
):
    called = set()
    for node in ast.walk(module_tree()):
        if isinstance(node, ast.Call):
            func = node.func
            called.add(func.id if isinstance(func, ast.Name) else getattr(func, "attr", ""))
    assert called.isdisjoint(FORBIDDEN_CALLS), sorted(called & FORBIDDEN_CALLS)


def test_cli_items_imports_no_engine_module_at_the_top_of_the_file() -> None:
    top: set[str] = set()
    for node in module_tree().body:
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("yakiire.install."):
            top.add((node.module or "").split(".")[2])
    assert top <= TOP_LEVEL_ALLOWED, sorted(top - TOP_LEVEL_ALLOWED)
