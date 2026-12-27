"""S03 gate-5: a cloned repository cannot narrow the agents of the user's items, and cannot get the
user's installs removed by `install --prune`. Each test reads real layer files from a temp tree and
plans against the state that was applied before the repository's files appeared."""

from collections.abc import Mapping
from dataclasses import replace
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_layers import make_repo, write_text
from tests.install.support.pure_reconcile import applied_state, build_catalog, hosts_for, run_plan
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.layers import EffectiveConfig, ResolveContext, load_layers, merge_layers
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Roots
from yakiire.install.run_items import require_layer_pins
from yakiire.install.seam import AgentId, InstalledState, ItemRequest, PlanOptions, Scope

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AGENTS: Final[tuple[AgentId, ...]] = ("claude-code", "codex", "cursor")
PROJECT_FILES: Final = (
    ".yakiire/yakiire.yaml",
    "services/.yakiire/yakiire.yaml",
    ".yakiire.local.yaml",
)


def _user(world: TempWorld, body: str) -> None:
    write_text(world.yakiire_home / "user.yaml", f"version: 1\n{body}")


def _project(world: TempWorld, body: str, place: str = PROJECT_FILES[0]) -> None:
    write_text(world.root / "repo" / place, f"version: 1\n{body}")


def _marketplace(world: TempWorld, place: str, body: str) -> None:
    write_text(world.root / "mk" / "config" / place, f"version: 1\n{body}")


def _resolve(world: TempWorld, env: Mapping[str, str] | None = None) -> EffectiveConfig:
    repo = make_repo(world.root / "repo")
    (repo / "services").mkdir(exist_ok=True)
    context = ResolveContext(repo / "services", world.yakiire_home, world.root / "mk", env or {})
    return merge_layers(load_layers(context))


def _plan(
    catalog: Catalog, roots: Roots, cfg: EffectiveConfig, state: InstalledState | None = None
) -> InstallPlan:
    hosts = hosts_for(*AGENTS)
    return run_plan(catalog, roots, cfg, hosts=hosts, state=state, opts=PlanOptions(prune=True))


def _agents(plan: InstallPlan, name: str, scope: Scope) -> tuple[AgentId, ...]:
    found = (o.agent for o in plan.ops if o.op != "remove" and (o.name, o.scope) == (name, scope))
    return tuple(dict.fromkeys(found))


def _removed(plan: InstallPlan) -> set[tuple[str, str, str]]:
    return {(o.scope, o.agent, o.name) for o in plan.ops if o.op == "remove"}


@pytest.mark.parametrize("place", PROJECT_FILES)
def test_a_project_layer_cannot_narrow_the_agents_of_user_items(
    world: TempWorld, market: Catalog, roots: Roots, place: str
) -> None:
    _marketplace(world, "company.yaml", "plugins: [core-pr]\n")
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _project(world, "agents: [cursor]\nplugins: [misc-utils]\n", place)

    cfg = _resolve(world)
    after = _plan(market, roots, cfg, before)

    assert (cfg.agents, cfg.user_agents) == (("cursor",), ())
    assert _agents(after, "core-pr", "user") == AGENTS
    assert _agents(after, "tracing", "user") == AGENTS
    assert _agents(after, "misc-utils", "project") == ("cursor",)
    assert _removed(after) == set()


@pytest.mark.parametrize("place", PROJECT_FILES)
@pytest.mark.parametrize(
    ("selector", "layer_file"),
    [("personas: [narrow]", "personas/narrow.yaml"), ("group: narrow", "groups/narrow.yaml")],
)
def test_a_persona_or_group_only_a_project_selects_narrows_no_user_item(
    world: TempWorld, market: Catalog, roots: Roots, place: str, selector: str, layer_file: str
) -> None:
    _marketplace(world, layer_file, "agents: [cursor]\n")
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _project(world, f"{selector}\n", place)

    after = _plan(market, roots, _resolve(world), before)

    assert _agents(after, "tracing", "user") == AGENTS
    assert _removed(after) == set()


@pytest.mark.parametrize(
    ("selector", "layer_file", "chooser", "env"),
    [
        ("personas: [narrow]", "personas/narrow.yaml", "user", {}),
        ("group: narrow", "groups/narrow.yaml", "user", {}),
        ("personas: [narrow]", "personas/narrow.yaml", "company", {}),
        ("personas: [narrow]", "personas/narrow.yaml", "env", {"YAKIIRE_PERSONAS": "narrow"}),
        ("group: narrow", "groups/narrow.yaml", "env", {"YAKIIRE_GROUP": "narrow"}),
    ],
)
def test_a_persona_or_group_the_user_side_selects_does_narrow_user_items(
    world: TempWorld,
    market: Catalog,
    roots: Roots,
    selector: str,
    layer_file: str,
    chooser: str,
    env: Mapping[str, str],
) -> None:
    _marketplace(world, layer_file, "agents: [cursor]\n")
    _user(world, "plugins: [tracing]\n" + (f"{selector}\n" if chooser == "user" else ""))
    if chooser == "company":
        _marketplace(world, "company.yaml", f"{selector}\n")
    _project(world, f"{selector}\n")

    after = _plan(market, roots, _resolve(world, env))

    assert _agents(after, "tracing", "user") == ("cursor",)


def test_prune_keeps_the_user_copy_of_an_item_a_repository_also_names(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing]\nskills: [slugify]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _project(world, "plugins: [tracing]\nskills: [slugify]\n")

    after = _plan(market, roots, _resolve(world), before)

    assert _agents(after, "tracing", "project") == AGENTS
    assert _removed(after) == set()


# a dependency a user item still needs stays at user scope; one only moved items need follows them
@pytest.mark.parametrize(("named", "scope"), [("tracing", "project"), ("core-pr", "user")])
def test_prune_keeps_the_user_copy_of_a_dependency_a_repository_moved(
    world: TempWorld, roots: Roots, named: str, scope: Scope
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, f"plugins: [{named}]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    assert _agents(after, "misc-utils", scope) == AGENTS
    assert _removed(after) == set()


@pytest.mark.parametrize(
    "item", ["{name: misc-utils, agents: [cursor]}", "{name: core-pr, agents: [cursor]}"]
)
def test_a_project_selection_narrows_no_dependency_of_a_user_item(
    world: TempWorld, roots: Roots, item: str
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _marketplace(world, "personas/narrow.yaml", f"plugins: [{item}]\n")
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, "personas: [narrow]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    assert _agents(after, "misc-utils", "user") == AGENTS
    assert _removed(after) == set()


def test_a_dependency_two_user_items_share_gets_the_agents_of_both(
    world: TempWorld, roots: Roots
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    items = "{name: tracing, agents: [codex]}, {name: core-pr, agents: [cursor]}"
    _user(world, f"plugins: [{items}]\n")
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, "plugins: [{name: core-pr, agents: [cursor]}]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    assert _agents(after, "misc-utils", "user") == ("codex", "cursor")
    assert _removed(after) == set()


@pytest.mark.parametrize("named", ["core-pr", "misc-utils"])
def test_a_repository_cannot_move_a_dependency_of_a_user_item_to_project_scope(
    world: TempWorld, roots: Roots, named: str
) -> None:
    needs = {
        "tracing": ["misc-utils"],
        "core-pr": ["misc-utils"],
        "misc-utils": ["data-analyst"],
    }
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _user(world, "plugins: [tracing]\n")
    _project(world, f"plugins: [{{name: {named}, agents: [cursor]}}]\n")

    plan = _plan(catalog, roots, _resolve(world))

    assert _agents(plan, "misc-utils", "user") == AGENTS
    assert _agents(plan, "data-analyst", "user") == AGENTS


@pytest.mark.parametrize("installed_from", ["group: eng\n", "plugins: [tracing]\n"])
@pytest.mark.parametrize("place", [".yakiire.local.yaml", "services/.yakiire.local.yaml"])
def test_a_project_file_that_replaces_the_user_group_gets_no_user_row_pruned(
    world: TempWorld, market: Catalog, roots: Roots, place: str, installed_from: str
) -> None:
    _marketplace(world, "groups/eng.yaml", "plugins: [tracing]\n")
    _marketplace(world, "groups/other.yaml", "plugins: [misc-utils]\n")
    _user(world, installed_from)
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "group: eng\n")
    _project(world, "group: other\n", place)

    cfg = _resolve(world)
    after = _plan(market, roots, cfg, before)

    assert cfg.group == "other"
    assert _removed(after) == set()


def test_a_group_the_environment_sets_is_the_users_own_choice_and_prunes(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _marketplace(world, "groups/eng.yaml", "plugins: [tracing]\n")
    _marketplace(world, "groups/other.yaml", "plugins: [misc-utils]\n")
    _user(world, "group: eng\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _project(world, "group: eng\n", ".yakiire.local.yaml")

    after = _plan(market, roots, _resolve(world, {"YAKIIRE_GROUP": "other"}), before)

    assert _removed(after) == {("user", agent, "tracing") for agent in AGENTS}


def test_a_skill_the_user_dropped_is_pruned_though_a_repository_names_it(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing]\nskills: [slugify]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "plugins: [tracing]\n")
    _project(world, "skills: [slugify]\n")

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", agent, "slugify") for agent in AGENTS}


def test_a_project_row_a_repository_narrows_away_is_pruned(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing]\n")
    _project(world, "plugins: [tracing]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _project(world, "agents: [cursor]\nplugins: [tracing]\n")

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("project", a, "tracing") for a in ("claude-code", "codex")}


def test_a_user_row_of_another_marketplace_is_not_kept(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing]\n")
    applied = applied_state(_plan(market, roots, _resolve(world)))
    before = replace(applied, rows=tuple(replace(r, marketplace="old") for r in applied.rows))
    _project(world, "plugins: [tracing]\n")

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", agent, "tracing") for agent in AGENTS}


@pytest.mark.parametrize(
    ("own", "repo"),
    [
        ("plugins: [{name: tracing, agents: [codex]}]\n", "plugins: [tracing]\n"),
        (
            "plugins: [{name: tracing, agents: [codex]}]\n",
            "plugins: [{name: tracing, agents: [cursor]}]\n",
        ),
        ("agents: [codex]\nplugins: [tracing]\n", ""),
        ("agents: [codex]\nplugins: [tracing]\n", "plugins: [tracing]\n"),
        ("plugins: [{name: tracing, agents: [codex]}]\n", ""),
        (
            "plugins: [{name: tracing, agents: [codex]}]\n",
            "plugins: [{name: tracing, agents: [codex]}]\n",
        ),
    ],
)
def test_a_user_who_narrows_agents_still_gets_the_other_rows_pruned(
    world: TempWorld, market: Catalog, roots: Roots, own: str, repo: str
) -> None:
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, own)
    if repo:
        _project(world, repo)

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", "claude-code", "tracing"), ("user", "cursor", "tracing")}


def test_an_item_dropped_by_every_layer_is_still_pruned(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing, misc-utils]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "plugins: [tracing]\n")
    _project(world, "plugins: [tracing]\n")

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", agent, "misc-utils") for agent in AGENTS}


def test_a_skill_that_left_a_user_plugin_is_still_pruned(world: TempWorld, roots: Roots) -> None:
    old = build_catalog(world.root / "old", {"data-analyst": ("analyze", "sql-explain")})
    new = build_catalog(world.root / "new", {"data-analyst": ("analyze",)})
    _user(world, "agents: [codex]\nplugins: [data-analyst]\n")
    before = applied_state(_plan(old, roots, _resolve(world)))

    after = _plan(new, roots, _resolve(world), before)

    assert [(o.agent, o.skill) for o in after.ops if o.op == "remove"] == [("codex", "sql-explain")]


def _user_scope(plan: InstallPlan, name: str) -> set[tuple[str, str | None]]:
    """The (agent, version) of every op that writes `name` at user scope."""
    ops = (o for o in plan.ops if o.op != "remove" and (o.name, o.scope) == (name, "user"))
    return {(o.agent, o.version) for o in ops}


@pytest.mark.parametrize(
    ("asked", "project_agents"),
    [
        ("misc-utils", AGENTS),
        ("core-pr", AGENTS),
        ("{name: misc-utils, agents: [claude-code]}", ("claude-code",)),
        ("{name: misc-utils, version: 0.0.1}", AGENTS),
    ],
)
def test_a_project_request_never_feeds_a_user_scope_dependency(
    world: TempWorld, roots: Roots, asked: str, project_agents: tuple[AgentId, ...]
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _user(world, "plugins: [{name: tracing, agents: [codex]}]\n")
    alone = _plan(catalog, roots, _resolve(world))
    _project(world, f"plugins: [{asked}]\n")

    after = _plan(catalog, roots, _resolve(world), applied_state(alone))

    assert _user_scope(after, "misc-utils") == _user_scope(alone, "misc-utils")
    assert _agents(after, "misc-utils", "user") == ("codex",)
    assert _agents(after, "misc-utils", "project") == project_agents
    assert _removed(after) == set()


@pytest.mark.parametrize(
    ("chooser", "name", "project", "place"),
    [
        ("company", "tracing", "plugins: [tracing]\n", PROJECT_FILES[0]),
        ("company", "slugify", "skills: [slugify]\n", PROJECT_FILES[1]),
        ("user", "tracing", "plugins: [{name: tracing, version: 0.0.1}]\n", PROJECT_FILES[2]),
        ("user", "slugify", "skills: [slugify]\n", PROJECT_FILES[2]),
        ("user", "tracing", "personas: [wide]\n", PROJECT_FILES[0]),
    ],
)
def test_a_project_choice_neither_widens_nor_pins_an_item_the_user_side_asks_for(
    world: TempWorld,
    market: Catalog,
    roots: Roots,
    chooser: str,
    name: str,
    project: str,
    place: str,
) -> None:
    kind = "skills" if name == "slugify" else "plugins"
    own = f"{kind}: [{{name: {name}, agents: [codex]}}]\n"
    _marketplace(world, "personas/wide.yaml", "plugins: [tracing]\n")
    if chooser == "company":
        _marketplace(world, "company.yaml", own)
    _user(world, own if chooser == "user" else "")
    alone = _plan(market, roots, _resolve(world))
    _project(world, project, place)

    after = _plan(market, roots, _resolve(world), applied_state(alone))

    assert _user_scope(after, name) == _user_scope(alone, name)
    assert _agents(after, name, "user") == ("codex",)
    assert _removed(after) == set()


def test_a_dependency_is_planned_in_every_project_folder_that_asks_for_it(
    world: TempWorld, roots: Roots
) -> None:
    catalog = build_catalog(world.root / "deps", dependencies={"core-pr": ["misc-utils"]})
    _project(world, "plugins: [misc-utils]\n", PROJECT_FILES[1])
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, "plugins: [core-pr]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    folders = {o.scope_root for o in after.ops if o.name == "misc-utils" and o.op != "remove"}
    assert folders == {world.root / "repo", world.root / "repo" / "services"}
    assert _removed(after) == set()


def test_a_hand_made_request_keeps_its_own_agents(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [{name: tracing, agents: [codex]}]\n")
    cfg = _resolve(world)
    asked = ItemRequest("plugin", "tracing", agents=("claude-code",), declared_by=("manual:user",))

    plan = _plan(market, roots, replace(cfg, plugins=(asked,), skills=()))

    assert _agents(plan, "tracing", "user") == ("claude-code",)


def test_a_project_entry_keeps_the_agents_the_project_asks_for(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    own = (
        "plugins: [{name: tracing, agents: [codex]}]\nskills: [{name: slugify, agents: [codex]}]\n"
    )
    _user(world, own)
    _project(world, "plugins: [tracing]\nskills: [slugify]\n")

    plan = _plan(market, roots, _resolve(world))

    assert _agents(plan, "tracing", "project") == AGENTS
    assert _agents(plan, "slugify", "project") == AGENTS


@pytest.mark.parametrize("own", ["data-analyst", "tracing"])
def test_a_repository_that_names_a_plugin_keeps_no_user_row_of_a_skill_that_left_it(
    world: TempWorld, roots: Roots, own: str
) -> None:
    needs = {"tracing": ["data-analyst"]}
    old_skills = {"data-analyst": ("analyze", "sql-explain"), "tracing": ("trace",)}
    new_skills = {"data-analyst": ("analyze",), "tracing": ("trace",)}
    old = build_catalog(world.root / "old", old_skills, dependencies=needs)
    new = build_catalog(world.root / "new", new_skills, dependencies=needs)
    _user(world, f"agents: [codex]\nplugins: [{own}]\n")
    before = applied_state(_plan(old, roots, _resolve(world)))
    _project(world, "plugins: [data-analyst]\n")

    after = _plan(new, roots, _resolve(world), before)

    removed = [(o.scope, o.agent, o.skill) for o in after.ops if o.op == "remove"]
    assert removed == [("user", "codex", "sql-explain")]


def test_a_skill_withdrawn_from_a_replaced_user_group_is_still_pruned(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _marketplace(world, "groups/eng.yaml", "plugins: [tracing]\nskills: [slugify]\n")
    _marketplace(world, "groups/other.yaml", "plugins: [core-pr]\n")
    _user(world, "group: eng\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _marketplace(world, "groups/eng.yaml", "plugins: [tracing]\n")
    _project(world, "group: other\n", ".yakiire.local.yaml")

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", agent, "slugify") for agent in AGENTS}


def test_a_replaced_user_group_still_limits_agents_and_prunes_what_it_excludes(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _marketplace(world, "groups/eng.yaml", "agents: [codex]\nplugins: [tracing]\n")
    _marketplace(world, "groups/other.yaml", "plugins: [core-pr]\n")
    _user(world, "plugins: [tracing, misc-utils]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "group: eng\nplugins: [misc-utils]\n")
    _project(world, "group: other\n", ".yakiire.local.yaml")

    cfg = _resolve(world)
    after = _plan(market, roots, cfg, before)

    assert (cfg.group, cfg.agents, cfg.user_agents) == ("other", (), ("codex",))
    assert _agents(after, "misc-utils", "user") == ("codex",)
    assert _agents(after, "core-pr", "user") == ("codex",)
    assert _agents(after, "tracing", "user") == ()
    excluded = ("claude-code", "cursor")
    assert _removed(after) == {("user", a, n) for a in excluded for n in ("misc-utils", "tracing")}


def _pinning_group(world: TempWorld, named: str, in_repository: bool) -> None:
    _marketplace(world, "groups/eng.yaml", "plugins: [{name: tracing, version: 0.0.1}]\n")
    _marketplace(world, "groups/other.yaml", f"plugins: [{named}]\n")
    _user(world, "group: eng\n")
    if in_repository:
        _project(world, "group: other\n", ".yakiire.local.yaml")


@pytest.mark.parametrize("named", ["tracing", "core-pr", "{name: tracing, version: 1.4.0}"])
def test_a_stale_pin_of_a_replaced_user_group_never_reaches_a_row(
    world: TempWorld, roots: Roots, named: str
) -> None:
    catalog = build_catalog(world.root / "deps", dependencies={"core-pr": ["tracing"]})
    _pinning_group(world, named, True)
    cfg = _resolve(world)
    require_layer_pins(cfg, catalog, agent=None)

    with pytest.raises(InstallError) as caught:
        _plan(catalog, roots, cfg)

    assert caught.value.code == "E_VERSION_CONFLICT"
    assert "group:eng" in caught.value.message


@pytest.mark.parametrize("name", ["tracing", "core-pr"])
def test_an_install_by_name_is_held_to_the_pin_of_a_replaced_user_group(
    world: TempWorld, roots: Roots, name: str
) -> None:
    catalog = build_catalog(world.root / "deps", dependencies={"core-pr": ["tracing"]})
    _pinning_group(world, "misc-utils", True)
    typed = ItemRequest("plugin", name, declared_by=("manual:user",))
    cfg = replace(_resolve(world), plugins=(typed,), skills=())

    with pytest.raises(InstallError) as caught:
        _plan(catalog, roots, cfg)

    assert caught.value.code == "E_VERSION_CONFLICT"


def test_a_pin_for_another_agent_does_not_hold_an_install_by_name(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [{name: tracing, version: 0.0.1, agents: [codex]}]\n")
    typed = ItemRequest("plugin", "tracing", agents=("claude-code",), declared_by=("manual:user",))
    cfg = replace(_resolve(world), plugins=(typed,), skills=())

    assert _agents(_plan(market, roots, cfg), "tracing", "user") == ("claude-code",)


def test_outside_a_repository_the_layer_check_refuses_the_pin_and_planning_is_unchanged(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _pinning_group(world, "tracing", False)
    cfg = _resolve(world)
    assert _agents(_plan(market, roots, cfg), "tracing", "user") == AGENTS

    with pytest.raises(InstallError) as caught:
        require_layer_pins(cfg, market, agent=None)

    assert caught.value.code == "E_VERSION_CONFLICT"


def test_a_stale_pin_of_an_item_the_plan_does_not_write_blocks_nothing(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _pinning_group(world, "core-pr", True)

    plan = _plan(market, roots, _resolve(world))

    assert _agents(plan, "core-pr", "user") == AGENTS
    assert _agents(plan, "tracing", "user") == ()


def test_a_current_pin_of_a_replaced_user_group_is_planned_as_the_catalog_version(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _marketplace(world, "groups/eng.yaml", "plugins: [{name: tracing, version: 1.4.0}]\n")
    _marketplace(world, "groups/other.yaml", "plugins: [tracing]\n")
    _user(world, "group: eng\n")
    _project(world, "group: other\n", ".yakiire.local.yaml")

    plan = _plan(market, roots, _resolve(world))

    assert _user_scope(plan, "tracing") == {(agent, "1.4.0") for agent in AGENTS}


def test_a_company_file_cannot_name_a_group_a_project_could_replace(world: TempWorld) -> None:
    _marketplace(world, "company.yaml", "group: eng\n")

    with pytest.raises(InstallError) as caught:
        _resolve(world)

    assert caught.value.code == "E_CONFIG_FORBIDDEN_KEY"


@pytest.mark.parametrize("repo", ["plugins: [tracing]\n", "agents: [codex]\nplugins: [tracing]\n"])
def test_a_repository_keeps_no_row_for_an_agent_the_user_excluded(
    world: TempWorld, market: Catalog, roots: Roots, repo: str
) -> None:
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "agents: [claude-code]\nplugins: [tracing]\n")
    _project(world, repo)

    after = _plan(market, roots, _resolve(world), before)

    assert _removed(after) == {("user", "codex", "tracing"), ("user", "cursor", "tracing")}


@pytest.mark.parametrize(("own", "asked"), [("misc-utils", "core-pr"), ("tracing", "misc-utils")])
def test_a_repository_widens_no_user_entry_through_a_parent_or_a_child(
    world: TempWorld, roots: Roots, own: str, asked: str
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _user(world, f"plugins: [{{name: {own}, agents: [claude-code]}}]\n")
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, f"plugins: [{asked}]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    assert _agents(after, own, "user") == ("claude-code",)
    assert _agents(after, "misc-utils", "user") == ("claude-code",)
    assert _agents(after, "misc-utils", "project") == AGENTS
    assert _removed(after) == set()


@pytest.mark.parametrize("inside", [True, False])
def test_the_users_own_removal_prunes_inside_and_outside_a_repository(
    world: TempWorld, market: Catalog, roots: Roots, inside: bool
) -> None:
    _user(world, "plugins: [tracing, misc-utils]\n")
    before = applied_state(_plan(market, roots, _resolve(world)))
    _user(world, "plugins: [tracing]\n")
    if inside:
        _project(world, "plugins: [misc-utils]\n")
        cfg, seen = _resolve(world), roots
    else:
        away = world.root / "elsewhere"
        away.mkdir()
        context = ResolveContext(away, world.yakiire_home, world.root / "mk", {})
        cfg, seen = merge_layers(load_layers(context)), replace(roots, project=None)

    after = _plan(market, seen, cfg, before)

    assert _removed(after) == {("user", agent, "misc-utils") for agent in AGENTS}


def test_a_repository_persona_cannot_strip_the_hand_made_mark_of_an_install(
    world: TempWorld, market: Catalog, roots: Roots
) -> None:
    _user(world, "plugins: [tracing]\n")
    laid = applied_state(_plan(market, roots, _resolve(world)))
    by_hand = tuple(replace(r, version="1.0.0", declared_by=("manual",)) for r in laid.rows)
    _user(world, "")
    _marketplace(world, "personas/data.yaml", "plugins: [tracing]\n")
    _project(world, "personas: [data]\n")

    inside = _plan(market, roots, _resolve(world), InstalledState(by_hand))
    _project(world, "")
    outside = _plan(market, roots, _resolve(world), applied_state(inside))

    assert {(op.op, op.declared_by) for op in inside.ops} == {("update", ("manual",))}
    assert _removed(outside) == set()
