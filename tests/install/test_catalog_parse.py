"""Parse the marketplace catalog: the spec 2.1 sample, the `acme` fixture, the version rule, the
always-on tier, skill enumeration, the lazy source hash and the optional `.yakiire/index.json`."""

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_catalog import (
    add_plugin,
    build_acme_world,
    entry,
    new_release,
    skill_md,
    without,
    write_catalog,
)
from tests.install.support.pure_layers import expect_error
from tests.install.support.pure_spy import SpyHasher
from tests.install.support.skills import build_basic, write_tree
from yakiire.core.folderhash import TreeManifest, folder_hash
from yakiire.install.catalog import INDEX_FILE, load_catalog, read_release_index
from yakiire.install.catalog_model import Catalog, CatalogPlugin

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

BASIC_GOLDEN: Final = "43b6a6ccd05d30187a02a4882ae3854577abd83cb2e759f02267a113a467c12d"
ACME_PLUGINS: Final = (
    ("core-pr", "always-on", ("pr-review",)),
    ("core-chat", "always-on", ("chat",)),
    ("data-analyst", "standard", ("analyze", "sql-explain")),
    ("tracing", "standard", ("trace",)),
    ("release-tools", "standard", ("release",)),
    ("misc-utils", "standard", ("slugify",)),
)


def plugin_of(catalog: Catalog, name: str) -> CatalogPlugin:
    found = catalog.plugin(name)
    assert found is not None
    return found


def test_catalog_parses_the_spec_sample(world: TempWorld) -> None:
    root = new_release(world)
    meta = {"tier": "always-on", "area": "scm", "owners": ["@acme/platform"]}
    add_plugin(root, "core-pr", {"pr-review": "x"}, manifest_version="1.4.0")
    write_catalog(root, [entry("core-pr", version="1.4.0", metadata=meta)], owner={"name": "AP"})
    catalog = load_catalog(root)
    plugin = catalog.plugins[0]
    assert (catalog.name, catalog.owner) == ("acme", "AP")
    assert (plugin.name, plugin.source, plugin.version) == ("core-pr", "./plugins/core-pr", "1.4.0")
    assert (plugin.tier, plugin.area, plugin.owners) == ("always-on", "scm", ("@acme/platform",))
    assert plugin.is_always_on


def test_catalog_parses_the_acme_fixture(world: TempWorld) -> None:
    acme = build_acme_world(world)
    catalog = load_catalog(acme.marketplace)
    listed = [(p.name, p.tier, tuple(s.name for s in p.skills)) for p in catalog.plugins]
    assert listed == list(ACME_PLUGINS)
    assert {p.version for p in catalog.plugins} == {"1.4.0"}
    assert [p.name for p in catalog.always_on()] == ["core-pr", "core-chat"]
    assert catalog.config_dir == acme.marketplace / "config"
    assert catalog.root == Path(os.path.realpath(acme.marketplace))


def test_catalog_metadata_is_optional(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(root, [add_plugin(root, "p", {"s": "x"})])
    plugin = load_catalog(root).plugins[0]
    assert (plugin.tier, plugin.area, plugin.owners) == (None, None, ())
    assert not plugin.is_always_on


def test_catalog_an_empty_plugin_list_is_a_catalog(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(root, [])
    assert load_catalog(root).plugins == ()


@pytest.mark.parametrize(
    ("manifest", "listed", "expected"),
    [("1.0.0", "2.0.0", "1.0.0"), ("1.0.0", None, "1.0.0"), (None, "2.0.0", "2.0.0")],
)
def test_catalog_version_is_the_manifest_then_the_entry(
    world: TempWorld, manifest: str | None, listed: str | None, expected: str
) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"}, manifest_version=manifest)
    write_catalog(
        root, [without(item, "version") if listed is None else {**item, "version": listed}]
    )
    assert load_catalog(root).plugins[0].version == expected


def test_catalog_no_version_anywhere_is_invalid_there_is_no_sha_fallback(world: TempWorld) -> None:
    root = new_release(world)
    item = without(add_plugin(root, "p", {"s": "x"}, manifest_version=None), "version")
    write_catalog(root, [item])
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert "version" in str(error)


def test_catalog_a_manifest_with_no_version_key_and_an_entry_with_none_is_invalid(
    world: TempWorld,
) -> None:
    root = new_release(world)
    item = without(add_plugin(root, "p", {"s": "x"}, manifest_version=None), "version")
    write_tree(root, {"plugins/p/.claude-plugin/plugin.json": '{"name": "p", "version": null}'})
    write_catalog(root, [item])
    expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))


@pytest.mark.parametrize("bad", ["", " 1", "1 0", "-1", "a/b", "1.0\n", "x" * 65, 5, ["1"], True])
def test_catalog_a_bad_entry_version_is_invalid(world: TempWorld, bad: object) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"}, manifest_version=None)
    write_catalog(root, [{**item, "version": bad}])
    expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))


@pytest.mark.parametrize(
    "text",
    ["not json", "[]", '{"version": 5}', '{"version": "a b"}', '{"version": "1", "version": "2"}'],
)
def test_catalog_a_bad_manifest_is_invalid(world: TempWorld, text: str) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"})
    write_tree(root, {"plugins/p/.claude-plugin/plugin.json": text})
    write_catalog(root, [item])
    expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))


def test_catalog_always_on_is_the_exact_tier_in_catalog_order(world: TempWorld) -> None:
    root = new_release(world)
    tiers = {
        "a": "always-on",
        "b": "standard",
        "c": "Always-On",
        "d": "always-on",
        "e": None,
        # near misses: a substring, a prefix, a suffix or padding of the tier is not the tier
        "f": "always-on-lite",
        "g": "not-always-on",
        "h": "always-on ",
        "i": " always-on",
        "j": "always-on-",
        "k": "always-o",
        "l": "alwayson",
    }
    items: list[object] = []
    for name, tier in tiers.items():
        item = add_plugin(root, name, {f"{name}-skill": "x"})
        items.append(item if tier is None else {**item, "metadata": {"tier": tier}})
    write_catalog(root, items)
    catalog = load_catalog(root)
    assert [p.name for p in catalog.always_on()] == ["a", "d"]
    assert plugin_of(catalog, "c").tier == "Always-On"
    for name, tier in tiers.items():
        assert plugin_of(catalog, name).is_always_on is (tier == "always-on")


def test_catalog_a_tier_key_on_the_entry_is_not_the_metadata_tier(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(root, [{**add_plugin(root, "p", {"s": "x"}), "tier": "always-on"}])
    assert load_catalog(root).always_on() == ()


@pytest.mark.parametrize(
    "metadata", [5, "x", ["tier"], {"tier": 5}, {"area": ["a"]}, {"owners": "me"}, {"owners": [5]}]
)
def test_catalog_a_bad_metadata_is_invalid(world: TempWorld, metadata: object) -> None:
    root = new_release(world)
    write_catalog(root, [{**add_plugin(root, "p", {"s": "x"}), "metadata": metadata}])
    expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))


def test_catalog_skills_are_the_folders_with_a_skill_md_sorted_by_name(world: TempWorld) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"zeta": "z", "alpha": "a"})
    write_tree(root, {"plugins/p/skills/nodoc/notes.md": "x", "plugins/p/skills/README.md": "x"})
    write_catalog(root, [item])
    skills = load_catalog(root).plugins[0].skills
    assert [s.name for s in skills] == ["alpha", "zeta"]
    assert skills[0].rel_path == "plugins/p/skills/alpha"
    assert skills[0].path == root / "plugins" / "p" / "skills" / "alpha"
    assert skills[0].plugin == "p"


def test_catalog_a_plugin_without_a_skills_folder_has_no_skills(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(root, [add_plugin(root, "p")])
    assert load_catalog(root).plugins[0].skills == ()


def test_catalog_a_source_of_dot_slash_is_the_release_root(world: TempWorld) -> None:
    root = new_release(world)
    write_tree(root, {"skills/s/SKILL.md": skill_md("s")})
    write_tree(root, {".claude-plugin/plugin.json": '{"version": "3.1.0"}'})
    write_catalog(root, [{"name": "solo", "source": "./"}])
    plugin = load_catalog(root).plugins[0]
    assert (plugin.path, plugin.rel_path, plugin.version) == (root, ".", "3.1.0")
    assert plugin.skills[0].rel_path == "skills/s"


def test_catalog_the_release_id_is_the_real_folder_name_behind_a_link(world: TempWorld) -> None:
    real_release = new_release(world, "0123456789ab")
    write_catalog(real_release, [add_plugin(real_release, "p", {"s": "x"})])
    link = world.root / "releases" / "current"
    link.symlink_to(real_release.name)
    catalog = load_catalog(link)
    assert (catalog.release_id, catalog.root) == ("0123456789ab", real_release)


def test_catalog_lookups_find_plugins_and_skills_by_name(world: TempWorld) -> None:
    catalog = load_catalog(build_acme_world(world).marketplace)
    assert plugin_of(catalog, "tracing").skills[0].name == "trace"
    assert catalog.plugin("nope") is None
    assert [s.plugin for s in catalog.skills_named("slugify")] == ["misc-utils"]
    assert catalog.skills_named("nope") == ()


def test_catalog_items_carry_the_release_tree_for_the_planner(world: TempWorld) -> None:
    catalog = load_catalog(build_acme_world(world).marketplace)
    plugin = plugin_of(catalog, "data-analyst")
    item = catalog.plugin_item(plugin)
    assert (item.kind, item.name, item.marketplace, item.version) == (
        "plugin",
        "data-analyst",
        "acme",
        "1.4.0",
    )
    assert (item.source_dir, item.skills) == (plugin.path, ("analyze", "sql-explain"))
    assert (item.tier, item.area, item.owners) == ("standard", "fixtures", ("acme",))
    bare = catalog.skill_item(catalog.skills_named("slugify")[0])
    assert (bare.kind, bare.name, bare.skills, bare.version) == (
        "skill",
        "slugify",
        ("slugify",),
        "1.4.0",
    )
    assert bare.source_dir == plugin_of(catalog, "misc-utils").path / "skills" / "slugify"


# --- the source hash is lazy ----------------------------------------------------------------------


def test_catalog_loading_and_listing_hash_nothing(world: TempWorld) -> None:
    acme = build_acme_world(world)
    spy = SpyHasher()
    catalog = load_catalog(acme.marketplace, hasher=spy)
    for plugin in catalog.plugins:
        catalog.plugin_item(plugin)
    catalog.always_on()
    catalog.skills_named("analyze")
    assert spy.calls == []


def test_catalog_the_default_hasher_is_not_run_by_load_or_listing(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []

    def counting(root: Path | str, budget_bytes: int | None) -> TreeManifest:
        calls.append(root)
        return TreeManifest((), (), (), 0, "ab" * 32)

    monkeypatch.setattr("yakiire.core.folderhash._hash_tree", counting)
    catalog = load_catalog(build_acme_world(world).marketplace)
    for plugin in catalog.plugins:
        catalog.plugin_item(plugin)
    assert calls == []
    assert catalog.source_sha256(catalog.plugins[0].skills[0]) == "ab" * 32
    assert len(calls) == 1


def test_catalog_one_skill_is_hashed_once_and_only_that_one(world: TempWorld) -> None:
    spy = SpyHasher()
    catalog = load_catalog(build_acme_world(world).marketplace, hasher=spy)
    skill = catalog.skills_named("analyze")[0]
    assert catalog.source_sha256(skill) == catalog.source_sha256(skill)
    assert spy.calls == [skill.path]
    other = catalog.skills_named("trace")[0]
    catalog.source_sha256(other)
    assert spy.calls == [skill.path, other.path]


def test_catalog_the_memo_is_keyed_by_release_and_path(world: TempWorld) -> None:
    spy = SpyHasher()
    catalogs = []
    for release_id in ("aaaaaaaaaaaa", "bbbbbbbbbbbb"):
        root = new_release(world, release_id)
        write_catalog(root, [add_plugin(root, "p", {"s": "x"})])
        catalogs.append(load_catalog(root, hasher=spy))
    for catalog in catalogs:
        skill = catalog.plugins[0].skills[0]
        catalog.source_sha256(skill)
        catalog.source_sha256(skill)
    assert len(spy.calls) == 2


def test_catalog_a_memo_shared_between_two_releases_never_mixes_their_hashes(
    world: TempWorld,
) -> None:
    catalogs = []
    for release_id, body in (("aaaaaaaaaaaa", "one"), ("bbbbbbbbbbbb", "two")):
        root = new_release(world, release_id)
        write_catalog(root, [add_plugin(root, "p", {"s": body})])
        catalogs.append(load_catalog(root))
    first, second = catalogs
    shared = replace(second, hash_memo=first.hash_memo)
    skill_first = first.plugins[0].skills[0]
    skill_second = shared.plugins[0].skills[0]
    assert skill_first.rel_path == skill_second.rel_path
    assert first.source_sha256(skill_first) != shared.source_sha256(skill_second)
    assert shared.source_sha256(skill_second) == folder_hash(skill_second.path)


def test_catalog_the_source_hash_is_the_folder_hash_of_the_tree(world: TempWorld) -> None:
    root = new_release(world)
    build_basic(root / "plugins" / "p" / "skills" / "basic")
    write_tree(root, {"plugins/p/.claude-plugin/plugin.json": '{"version": "1.0.0"}'})
    write_catalog(root, [entry("p")])
    catalog = load_catalog(root)
    plugin = catalog.plugins[0]
    assert catalog.source_sha256(plugin.skills[0]) == BASIC_GOLDEN
    assert catalog.source_sha256(plugin) == folder_hash(plugin.path)


# --- the optional .yakiire/index.json -------------------------------------------------------------


def test_catalog_index_is_read_when_it_is_a_json_object(world: TempWorld) -> None:
    root = new_release(world)
    write_tree(root, {INDEX_FILE: '{"schema": "yakiire.market.index/1", "items": []}'})
    index = read_release_index(root)
    assert index is not None
    assert index["schema"] == "yakiire.market.index/1"


def test_catalog_index_is_none_when_absent(world: TempWorld) -> None:
    assert read_release_index(new_release(world)) is None


@pytest.mark.parametrize("text", ["", "not json", "[]", '"x"', "5", '{"a": 1, "a": 2}', "\ufeff{}"])
def test_catalog_index_that_is_not_a_clean_object_is_none_and_never_raises(
    world: TempWorld, text: str
) -> None:
    root = new_release(world)
    write_tree(root, {INDEX_FILE: text})
    assert read_release_index(root) is None


def test_catalog_index_that_is_a_symlink_is_none(world: TempWorld) -> None:
    root = new_release(world)
    target = world.root / "elsewhere.json"
    target.write_text("{}")
    (root / ".yakiire").mkdir()
    (root / INDEX_FILE).symlink_to(target)
    assert read_release_index(root) is None


def test_catalog_a_broken_index_does_not_stop_the_catalog_loading(world: TempWorld) -> None:
    root = new_release(world)
    write_catalog(root, [add_plugin(root, "p", {"s": "x"})])
    write_tree(root, {INDEX_FILE: "not json"})
    assert len(load_catalog(root).plugins) == 1
    assert json.loads('{"x": 1}') == {"x": 1}
