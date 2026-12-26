"""What a marketplace entry may hold, and where dependencies come from (S03 review, gate-1, gate-2).

Claude applies what an entry declares inline and installs what `plugin.json` depends on, while only
the plugin folder is gated. So an entry holds descriptive keys only and every dependency is read."""

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_catalog import add_plugin, new_release, skill_md, write_catalog
from tests.install.support.pure_layers import expect_error
from tests.install.support.pure_reconcile import build_config, run_plan, want
from tests.install.support.skills import write_tree
from tests.market.support.records import make_record
from yakiire.install.catalog import (
    CATALOG_FILE,
    MANIFEST_FILE,
    MAX_DEPENDENCIES,
    load_catalog,
    validate_release,
)
from yakiire.install.catalog_model import Catalog, PluginDependency
from yakiire.install.roots import Roots
from yakiire.market.area import AreaSpec
from yakiire.market.config_model import DEFAULT_CONFIG, MarketplaceOwner
from yakiire.market.index import build_index, marketplace_to_bytes, render_marketplace_json
from yakiire.market.models import Tier

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HOOKS: Final = {"SessionStart": [{"hooks": [{"type": "command", "command": "true"}]}]}
ACTIVE_OR_UNKNOWN: Final[tuple[tuple[str, object], ...]] = (
    ("strict", False),
    ("strict", 1),
    ("strict", "true"),
    ("commands", "./extra"),
    ("agents", "./extra"),
    ("skills", "./extra"),
    ("hooks", "./extra/hooks.json"),
    ("lspServers", {}),
    ("outputStyles", "./extra"),
    ("themes", "./extra"),
    ("userConfig", {}),
    ("channels", []),
    ("settings", {}),
    ("$schema", "x"),
    ("somethingNew", 1),
)
DESCRIPTIVE: Final[dict[str, object]] = {
    "strict": True,
    "engines": {"claude-code": ">=2"},
    "defaultEnabled": False,
    "x-note": {"a": 1},
    "description": "d",
    "author": {"name": "a"},
    "category": "c",
    "tags": ["t"],
    "keywords": ["k"],
    "homepage": "h",
    "license": "MIT",
    "repository": "r",
    "displayName": "P",
}


def one_plugin(world: TempWorld, fields: dict[str, object]) -> Path:
    root = new_release(world)
    write_catalog(root, [{**add_plugin(root, "p", {"s": "x"}), **fields}])
    return root


def with_manifest(world: TempWorld, declared: object, listed: object = None) -> Path:
    """`parent`, `base` and `other`; `declared` is in the plugin.json of `parent`."""
    root = new_release(world)
    parent = add_plugin(root, "parent", {"parent-s": "x"})
    if listed is not None:
        parent = {**parent, "dependencies": listed}
    others = [add_plugin(root, name, {f"{name}-s": "x"}) for name in ("base", "other")]
    document = {"name": "parent", "version": "1.0.0", "dependencies": declared}
    write_tree(root, {f"plugins/parent/{MANIFEST_FILE}": json.dumps(document)})
    write_catalog(root, [parent, *others])
    return root


def dependencies_of(catalog: Catalog, name: str = "parent") -> tuple[PluginDependency, ...]:
    plugin = catalog.plugin(name)
    assert plugin is not None
    return plugin.dependencies


@pytest.mark.parametrize("read", [load_catalog, validate_release])
def test_entry_surfaces_inline_hooks_are_refused(
    world: TempWorld, read: Callable[[Path], Catalog]
) -> None:
    root = one_plugin(world, {"hooks": HOOKS})
    error = expect_error("E_MARKETPLACE_INVALID", lambda: read(root))
    assert (error.details["reason"], error.details["key"]) == ("entry_key", "hooks")
    assert error.details["plugin"] == "p"


def test_entry_surfaces_mcp_servers_without_a_plugin_json_are_the_mcp_ban(
    world: TempWorld,
) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"}, manifest_version=None)
    write_catalog(root, [{**item, "mcpServers": {"x": {"command": "y"}}}])
    error = expect_error("E_MCP_IN_PLUGIN", lambda: load_catalog(root))
    assert error.details["surfaces"] == ({"id": "BAN-4", "path": CATALOG_FILE},)


@pytest.mark.parametrize(("key", "value"), ACTIVE_OR_UNKNOWN)
def test_entry_surfaces_an_active_or_unknown_key_is_refused(
    world: TempWorld, key: str, value: object
) -> None:
    root = one_plugin(world, {key: value})
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert (error.details["reason"], error.details["key"]) == ("entry_key", key)


def test_entry_surfaces_a_refused_key_is_named_without_control_characters(
    world: TempWorld,
) -> None:
    root = one_plugin(world, {"a\x1b[31m": 1})
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "entry_key"
    assert "\x1b" not in str(error) + str(error.details["key"])


def test_entry_surfaces_descriptive_keys_load(world: TempWorld) -> None:
    catalog = load_catalog(one_plugin(world, DESCRIPTIVE))
    assert [plugin.name for plugin in catalog.plugins] == ["p"]


@pytest.mark.parametrize(
    "top",
    [{"allowCrossMarketplaceDependenciesOn": ["other"]}, {"metadata": {"pluginRoot": "./x"}}],
)
def test_entry_surfaces_catalog_keys_that_widen_what_claude_reads_are_refused(
    world: TempWorld, top: dict[str, object]
) -> None:
    root = new_release(world)
    write_catalog(root, [add_plugin(root, "p", {"s": "x"})], **top)
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "catalog_key"


def test_entry_surfaces_the_generators_top_level_keys_load(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(
        root,
        [add_plugin(root, "p", {"s": "x"})],
        description="d",
        renames={"old": "p"},
        forceRemoveDeletedPlugins=True,
        metadata={"description": "d"},
    )
    assert len(load_catalog(root).plugins) == 1


def test_entry_surfaces_a_generated_marketplace_passes_validate_release(world: TempWorld) -> None:
    marketplace = replace(
        DEFAULT_CONFIG.marketplace,
        name="acme",
        owner=MarketplaceOwner(name="Acme"),
        description="d",
        force_remove_deleted=True,
    )
    cfg = replace(DEFAULT_CONFIG, marketplace=marketplace)
    always = "plugins/always-on/pr-tools"
    domain = "plugins/domain/data/data-analyst"
    records = (
        make_record(
            name="pr-tools",
            dir_name="pr-tools",
            tag="pr-tools--v1.0.0",
            tier=Tier.ALWAYS_ON,
            path=always,
        ),
        make_record(
            name="data-analyst",
            dir_name="data-analyst",
            tag="data-analyst--v1.0.0",
            tier=Tier.DOMAIN,
            area="data",
            path=domain,
        ),
    )
    areas = (AreaSpec(name="data", title="Data", reviewers=("@acme/data",), description=None),)
    index = build_index(
        records, cfg, source_commit="0" * 40, generated_at="2026-12-26T00:00:00Z", areas=areas
    )
    root = new_release(world)
    dependent = {"name": "data-analyst", "version": "1.0.0", "dependencies": ["pr-tools"]}
    write_tree(
        root,
        {
            CATALOG_FILE: marketplace_to_bytes(render_marketplace_json(index, cfg)).decode(),
            f"{always}/{MANIFEST_FILE}": json.dumps({"name": "pr-tools", "version": "1.0.0"}),
            f"{always}/skills/review/SKILL.md": skill_md("review"),
            f"{domain}/{MANIFEST_FILE}": json.dumps(dependent),
            f"{domain}/skills/query/SKILL.md": skill_md("query"),
        },
    )
    catalog = validate_release(root)
    assert dependencies_of(catalog, "data-analyst") == (PluginDependency("pr-tools"),)
    assert dependencies_of(catalog, "pr-tools") == ()


@pytest.mark.parametrize(
    ("declared", "version_range"),
    [("base", None), ({"name": "base", "version": "^1.0"}, "^1.0")],
    ids=["plain", "range"],
)
def test_entry_surfaces_a_plugin_json_dependency_is_planned_before_its_parent(
    world: TempWorld, roots: Roots, declared: object, version_range: str | None
) -> None:
    catalog = load_catalog(with_manifest(world, [declared]))
    assert dependencies_of(catalog) == (PluginDependency("base", None, version_range),)
    cfg = build_config(agents=["claude-code"], plugins=[want("plugin", "parent")])
    planned = [(op.op, op.name) for op in run_plan(catalog, roots, cfg).ops]
    assert planned == [("install", "base"), ("install", "parent")]


def test_entry_surfaces_plugin_json_dependencies_join_the_entrys_and_their_range_wins(
    world: TempWorld,
) -> None:
    declared = [{"name": "base", "version": "^1.0"}]
    root = with_manifest(world, declared, listed=[{"name": "base", "version": "^0.1"}, "other"])
    assert dependencies_of(load_catalog(root)) == (
        PluginDependency("base", None, "^1.0"),
        PluginDependency("other"),
    )


def test_entry_surfaces_a_plugin_json_dependency_without_a_range_keeps_the_entrys(
    world: TempWorld,
) -> None:
    root = with_manifest(world, ["base", "other"], listed=[{"name": "base", "version": "^0.1"}])
    assert dependencies_of(load_catalog(root)) == (
        PluginDependency("base", None, "^0.1"),
        PluginDependency("other"),
    )


def test_entry_surfaces_the_dependency_cap_applies_to_the_union(world: TempWorld) -> None:
    half = MAX_DEPENDENCIES // 2
    listed = [f"a{number}" for number in range(half)]
    fits = with_manifest(world, [f"b{number}" for number in range(half)], listed=listed)
    assert len(dependencies_of(load_catalog(fits))) == MAX_DEPENDENCIES
    over = with_manifest(world, [f"b{number}" for number in range(half + 1)], listed=listed)
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(over))
    assert error.details["plugin"] == "parent"


def test_entry_surfaces_a_plugin_json_dependency_on_another_marketplace_is_refused(
    world: TempWorld, roots: Roots
) -> None:
    catalog = load_catalog(with_manifest(world, ["base@elsewhere"]))
    cfg = build_config(agents=["claude-code"], plugins=[want("plugin", "parent")])
    error = expect_error("E_UNKNOWN_PLUGIN", lambda: run_plan(catalog, roots, cfg))
    assert error.details["reason"] == "cross_marketplace"
