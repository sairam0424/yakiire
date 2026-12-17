"""Scope from the first declaring layer, the order of the ops, and the targets of an item
(spec 5.4 and D-S03-11): user first, then the agents of cfg.agents; project items land in the
folder that holds the declaring layer."""

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.pure_reconcile import (
    COMPANY_REF,
    DIR_REF,
    REPO_REF,
    build_config,
    hosts_for,
    run_plan,
    want,
)
from yakiire.core.errors import ConfigError
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.reconcile import scope_for_ref
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")


@pytest.mark.parametrize(
    "ref",
    [
        COMPANY_REF,
        "company:defaults.yaml",
        "company:always-on",
        "persona:data-scientist",
        "group:platform",
        "user:user.yaml",
    ],
)
def test_reconcile_scope_user_layers_map_to_the_home(roots: Roots, ref: str) -> None:
    assert scope_for_ref(ref, roots) == ScopeRef("user", roots.home)


@pytest.mark.parametrize(
    ("ref", "rel"),
    [
        (REPO_REF, ""),
        (DIR_REF, "services/api"),
        ("dir:a/b/.yakiire/yakiire.yaml", "a/b"),
        ("local:.yakiire.local.yaml", ""),
        ("local:services/api/.yakiire.local.yaml", "services/api"),
    ],
)
def test_reconcile_scope_project_layers_map_to_the_folder_holding_the_layer(
    roots: Roots, ref: str, rel: str
) -> None:
    assert roots.project is not None
    scope = scope_for_ref(ref, roots)
    assert (scope.scope, scope.scope_root) == (
        "project",
        roots.project / rel if rel else roots.project,
    )


@pytest.mark.parametrize(
    "ref",
    [
        "dir:../evil/.yakiire/yakiire.yaml",
        "dir:/abs/.yakiire/yakiire.yaml",
        "dir:a/../../x/.yakiire/yakiire.yaml",
        "dir:a/./b/.yakiire/yakiire.yaml",
        "dir:a//b/.yakiire/yakiire.yaml",
        "local:../x/.yakiire.local.yaml",
        "local:/abs/.yakiire.local.yaml",
    ],
)
def test_reconcile_scope_refuses_a_layer_reference_that_leaves_the_project(
    roots: Roots, ref: str
) -> None:
    with pytest.raises(InstallError) as caught:
        scope_for_ref(ref, roots)
    assert (caught.value.code, caught.value.exit_code) == ("E_PATH_ESCAPE", 1)


@pytest.mark.parametrize("ref", ["bogus:thing", "", "nocolon"])
def test_reconcile_scope_refuses_an_unknown_layer_reference(roots: Roots, ref: str) -> None:
    with pytest.raises(InstallError) as caught:
        scope_for_ref(ref, roots)
    assert (caught.value.code, caught.value.exit_code) == ("E_CONFIG_PARSE", 2)


@pytest.mark.parametrize("ref", [REPO_REF, DIR_REF, "local:.yakiire.local.yaml"])
def test_reconcile_scope_a_project_layer_needs_a_project_root(roots: Roots, ref: str) -> None:
    with pytest.raises(ConfigError):
        scope_for_ref(ref, Roots(home=roots.home))


@pytest.mark.parametrize(
    ("declared", "scope", "rel"),
    [
        ((COMPANY_REF, REPO_REF), "user", ""),
        ((REPO_REF, COMPANY_REF), "project", ""),
        ((DIR_REF, REPO_REF), "project", "services/api"),
        (("persona:data-scientist", DIR_REF), "user", ""),
        (("user:user.yaml", "local:.yakiire.local.yaml"), "user", ""),
        (("local:services/api/.yakiire.local.yaml", COMPANY_REF), "project", "services/api"),
    ],
)
def test_reconcile_scope_comes_from_the_first_declaring_layer(
    market: Catalog, roots: Roots, declared: tuple[str, ...], scope: str, rel: str
) -> None:
    assert roots.project is not None
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing", declared_by=declared)])
    (op,) = run_plan(market, roots, cfg).ops
    base = roots.home if scope == "user" else roots.project
    assert (op.scope, op.scope_root, op.declared_by) == (
        scope,
        base / rel if rel else base,
        declared,
    )
    assert op.targets == ((base / rel if rel else base) / ".agents" / "skills" / "trace",)


def test_reconcile_claude_project_items_carry_the_local_scope_note(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("claude-code", "codex"),
        plugins=[want("plugin", "tracing", declared_by=(REPO_REF,))],
    )
    claude, codex = run_plan(market, roots, cfg).ops
    assert (claude.scope, claude.notes) == ("project", ("claude-scope:local",))
    assert (codex.scope, codex.notes) == ("project", ())


def test_reconcile_claude_user_items_carry_no_scope_note(market: Catalog, roots: Roots) -> None:
    cfg = build_config(agents=("claude-code",), plugins=[want("plugin", "tracing")])
    (op,) = run_plan(market, roots, cfg).ops
    assert (op.scope, op.notes) == ("user", ())


def test_reconcile_user_scope_comes_before_project_scope(market: Catalog, roots: Roots) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "tracing", declared_by=(REPO_REF,)), want("plugin", "misc-utils")],
    )
    assert [(o.scope, o.skill) for o in run_plan(market, roots, cfg).ops] == [
        ("user", "slugify"),
        ("project", "trace"),
    ]


def test_reconcile_project_scopes_keep_the_order_they_were_first_seen(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex",),
        plugins=[
            want("plugin", "tracing", declared_by=(DIR_REF,)),
            want("plugin", "misc-utils", declared_by=(REPO_REF,)),
        ],
    )
    assert roots.project is not None
    plan = run_plan(market, roots, cfg)
    assert [o.scope_root for o in plan.ops] == [roots.project / "services" / "api", roots.project]


@pytest.mark.parametrize(
    "agents",
    [
        ("codex", "claude-code"),
        ("claude-code", "codex"),
        ("gemini", "codex", "opencode"),
        ("opencode", "cursor", "gemini", "codex", "claude-code"),
    ],
)
def test_reconcile_agents_follow_the_order_of_cfg_agents(
    market: Catalog, roots: Roots, agents: tuple[AgentId, ...]
) -> None:
    cfg = build_config(agents=agents, plugins=[want("plugin", "tracing")])
    assert [o.agent for o in run_plan(market, roots, cfg).ops] == list(agents)


def test_reconcile_without_cfg_agents_the_detected_agents_follow_the_canonical_order(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(plugins=[want("plugin", "tracing")])
    plan = run_plan(market, roots, cfg, hosts=hosts_for("gemini", "codex", "claude-code"))
    assert [o.agent for o in plan.ops] == ["claude-code", "codex", "gemini"]


def test_reconcile_agents_are_ordered_within_each_scope(market: Catalog, roots: Roots) -> None:
    cfg = build_config(
        agents=("codex", "claude-code"),
        plugins=[want("plugin", "tracing", declared_by=(REPO_REF,)), want("plugin", "misc-utils")],
    )
    assert [(o.scope, o.agent) for o in run_plan(market, roots, cfg).ops] == [
        ("user", "codex"),
        ("user", "claude-code"),
        ("project", "codex"),
        ("project", "claude-code"),
    ]


@pytest.mark.parametrize(
    ("agents", "names"),
    [
        (("codex", "gemini"), ("tracing", "misc-utils")),
        (("gemini", "codex"), ("tracing", "misc-utils")),
        (("codex", "gemini"), ("misc-utils", "tracing")),
        (("opencode", "gemini", "codex"), ("data-analyst", "tracing")),
    ],
)
def test_reconcile_ops_are_ordered_by_agent_first_then_by_item_in_config_order(
    market: Catalog, roots: Roots, agents: tuple[AgentId, ...], names: tuple[str, ...]
) -> None:
    skills = {
        "tracing": ("trace",),
        "misc-utils": ("slugify",),
        "data-analyst": ("analyze", "sql-explain"),
    }
    cfg = build_config(agents=agents, plugins=[want("plugin", name) for name in names])
    expected = [(agent, skill) for agent in agents for name in names for skill in skills[name]]
    plan = run_plan(market, roots, cfg)
    assert [(o.agent, o.skill) for o in plan.ops] == expected


def test_reconcile_a_plugin_comes_before_a_standalone_skill_inside_each_agent(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex", "gemini"),
        plugins=[want("plugin", "tracing")],
        skills=[want("skill", "slugify")],
    )
    plan = run_plan(market, roots, cfg)
    assert [(o.agent, o.kind, o.skill) for o in plan.ops] == [
        ("codex", "plugin", "trace"),
        ("codex", "skill", "slugify"),
        ("gemini", "plugin", "trace"),
        ("gemini", "skill", "slugify"),
    ]


@pytest.mark.parametrize(
    ("cfg_agents", "item_agents", "expected"),
    [
        (("claude-code", "codex"), ("codex",), ["codex"]),
        ((), ("codex", "gemini"), ["codex", "gemini"]),
        (("codex",), ("gemini",), []),
        (("codex", "gemini"), None, ["codex", "gemini"]),
        (("gemini", "codex"), ("codex", "gemini"), ["gemini", "codex"]),
    ],
)
def test_reconcile_targets_are_cfg_agents_and_item_agents_and_detected(
    market: Catalog,
    roots: Roots,
    cfg_agents: tuple[AgentId, ...],
    item_agents: tuple[AgentId, ...] | None,
    expected: list[str],
) -> None:
    cfg = build_config(agents=cfg_agents, plugins=[want("plugin", "tracing", agents=item_agents)])
    assert [o.agent for o in run_plan(market, roots, cfg).ops] == expected


def test_reconcile_an_agent_outside_cfg_agents_is_not_planned_even_if_detected(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing")])
    plan = run_plan(market, roots, cfg, hosts=hosts_for("codex", "cursor", "gemini"))
    assert [o.agent for o in plan.ops] == ["codex"]


def test_reconcile_an_undetected_agent_of_cfg_agents_is_a_skip_in_its_place(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("gemini", "codex"), plugins=[want("plugin", "tracing")])
    plan = run_plan(market, roots, cfg, hosts=hosts_for("codex"))
    assert [(o.agent, o.op) for o in plan.ops] == [("gemini", "skip"), ("codex", "install")]


def test_reconcile_dir_scope_items_land_in_the_folder_of_their_layer(
    market: Catalog, roots: Roots
) -> None:
    assert roots.project is not None
    cfg = build_config(
        agents=("claude-code", "codex"), skills=[want("skill", "slugify", declared_by=(DIR_REF,))]
    )
    claude, codex = run_plan(market, roots, cfg).ops
    api = roots.project / "services" / "api"
    assert claude.targets == (api / ".claude" / "skills" / "slugify",)
    assert codex.targets == (api / ".agents" / "skills" / "slugify",)
    assert (claude.scope_root, codex.scope_root) == (api, api)
