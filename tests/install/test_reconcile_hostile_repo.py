"""S03 gate-5: a cloned repository cannot narrow the agents of the user's items, and cannot get the
user's installs removed by `install --prune`. Each test reads real layer files from a temp tree and
plans against the state that was applied before the repository's files appeared."""

from collections.abc import Mapping
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_layers import make_repo, write_text
from tests.install.support.pure_reconcile import applied_state, build_catalog, hosts_for, run_plan
from yakiire.install.catalog_model import Catalog
from yakiire.install.layers import EffectiveConfig, ResolveContext, load_layers, merge_layers
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledState, PlanOptions, Scope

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


@pytest.mark.parametrize("named", ["tracing", "core-pr"])
def test_prune_keeps_the_user_copy_of_a_dependency_a_repository_moved(
    world: TempWorld, roots: Roots, named: str
) -> None:
    needs = {"tracing": ["misc-utils"], "core-pr": ["misc-utils"]}
    catalog = build_catalog(world.root / "deps", dependencies=needs)
    _user(world, "plugins: [tracing]\n")
    before = applied_state(_plan(catalog, roots, _resolve(world)))
    _project(world, f"plugins: [{named}]\n")

    after = _plan(catalog, roots, _resolve(world), before)

    assert _agents(after, "misc-utils", "project") == AGENTS
    assert _removed(after) == set()


@pytest.mark.parametrize(
    ("own", "repo"),
    [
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
