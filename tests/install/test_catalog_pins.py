"""Pins on the catalog reader that a mutation sweep found unguarded: every echo of hostile text is
cut at `MAX_SHOWN_CHARS`, the caps accept exactly their limit, NaN and Infinity are not JSON, the
release index is a read-only mapping that never leaves the release."""

import json
from collections.abc import MutableMapping
from typing import Final, cast

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_catalog import (
    CATALOG_REL,
    add_plugin,
    entry,
    new_release,
    release_with,
    skill_md,
    write_catalog,
    write_raw_catalog,
)
from tests.install.support.pure_layers import expect_error
from tests.install.support.skills import write_tree
from yakiire.install.catalog import (
    INDEX_FILE,
    MAX_ENTRY_BYTES,
    MAX_NAME_CHARS,
    MAX_PLUGINS,
    load_catalog,
    read_release_index,
)
from yakiire.install.errors import InstallError
from yakiire.install.layer_schema import MAX_SHOWN_CHARS

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HEAD: Final = '"name": "acme", "owner": {"name": "A"}'
LONG: Final = 500
NON_FINITE: Final = ["NaN", "Infinity", "-Infinity"]


def assert_bounded(error: InstallError, hostile: str) -> None:
    """`hostile` is echoed as its first MAX_SHOWN_CHARS characters and '...', never whole."""
    over = hostile[: MAX_SHOWN_CHARS + 1]
    assert repr(hostile[:MAX_SHOWN_CHARS] + "...") in error.message
    assert over not in error.message
    assert len(error.message) < 4 * MAX_SHOWN_CHARS
    assert all(over not in str(value) for value in error.details.values())


# --- the echo of hostile text is bounded at every site ------------------------------------------


@pytest.mark.parametrize("bad", ["n" * LONG, "N" * LONG, ["x" * LONG], {"k": "x" * LONG}])
def test_catalog_echo_a_long_plugin_name_is_cut_in_the_message(
    world: TempWorld, bad: object
) -> None:
    error = expect_error(
        "E_MARKETPLACE_INVALID",
        lambda: load_catalog(release_with(world, {**entry("p"), "name": bad})),
    )
    assert_bounded(error, str(bad))


def test_catalog_echo_a_long_marketplace_name_is_cut_in_the_message(world: TempWorld) -> None:
    root = new_release(world)
    hostile = "m" * LONG
    write_catalog(root, [], name=hostile)
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert_bounded(error, hostile)
    assert error.message.endswith("is not a plain lowercase name")


@pytest.mark.parametrize(
    "source",
    ["p/" + "s" * LONG, "./" + "a" * LONG + "\\b", "https://" + "h" * LONG, "." + "d" * LONG],
)
def test_catalog_echo_a_long_source_that_is_not_dot_slash_is_cut_in_the_message(
    world: TempWorld, source: str
) -> None:
    error = expect_error(
        "E_MARKETPLACE_INVALID",
        lambda: load_catalog(release_with(world, {**entry("p"), "source": source})),
    )
    assert_bounded(error, source)


def test_catalog_echo_a_long_object_source_is_cut_in_the_message(world: TempWorld) -> None:
    source = {"source": "github", "repo": "a" * LONG}
    error = expect_error(
        "E_MARKETPLACE_INVALID",
        lambda: load_catalog(release_with(world, {**entry("p"), "source": source})),
    )
    assert_bounded(error, str(source))


def test_catalog_echo_a_long_dot_dot_source_is_cut_in_the_message(world: TempWorld) -> None:
    source = "./" + "d" * LONG + "/../../x"
    error = expect_error(
        "E_PATH_ESCAPE",
        lambda: load_catalog(release_with(world, {**entry("p"), "source": source})),
    )
    assert_bounded(error, source)


def test_catalog_echo_a_long_source_that_is_a_link_out_is_cut_in_the_message(
    world: TempWorld,
) -> None:
    outside = world.root / "outside"
    write_tree(outside / "evil", {"skills/s/SKILL.md": skill_md("s")})
    root = new_release(world)
    (root / "plugins").mkdir()
    (root / "plugins" / ("l" * 200)).symlink_to(outside / "evil")
    source = "./plugins/" + "l" * 200
    write_catalog(root, [{**entry("p"), "source": source}])
    error = expect_error("E_PATH_ESCAPE", lambda: load_catalog(root))
    assert_bounded(error, source)


def test_catalog_echo_a_long_source_that_is_no_folder_is_cut_in_the_message(
    world: TempWorld,
) -> None:
    source = "./plugins/" + "z" * 200
    error = expect_error(
        "E_MARKETPLACE_INVALID",
        lambda: load_catalog(release_with(world, {**entry("p"), "source": source})),
    )
    assert_bounded(error, source)


def test_catalog_echo_a_long_skill_folder_name_is_cut_in_message_and_details(
    world: TempWorld,
) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {})
    hostile = "S" * 100
    write_tree(root, {f"plugins/p/skills/{hostile}/SKILL.md": skill_md("x")})
    write_catalog(root, [item])
    error = expect_error("E_SKILL_INVALID", lambda: load_catalog(root))
    assert_bounded(error, hostile)
    assert error.details["skill"] == hostile[:MAX_SHOWN_CHARS] + "..."


def test_catalog_echo_a_long_linked_skill_folder_name_is_cut_in_message_and_details(
    world: TempWorld,
) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {})
    hostile = "k" * 100
    (root / "plugins" / "p" / "skills").mkdir()
    (root / "plugins" / "p" / "skills" / hostile).symlink_to(world.root)
    write_catalog(root, [item])
    error = expect_error("E_SYMLINK_IN_SKILL", lambda: load_catalog(root))
    assert_bounded(error, hostile)
    assert error.details["skill"] == hostile[:MAX_SHOWN_CHARS] + "..."


# --- the caps accept exactly their limit and refuse one more ------------------------------------


def test_catalog_exactly_the_plugin_cap_is_accepted(world: TempWorld) -> None:
    root = new_release(world)
    plugins = [{"name": f"p{i}", "source": "./", "version": "1.0.0"} for i in range(MAX_PLUGINS)]
    write_catalog(root, plugins)
    assert len(load_catalog(root).plugins) == MAX_PLUGINS


def test_catalog_names_of_exactly_the_name_cap_are_accepted(world: TempWorld) -> None:
    longest = "n" * MAX_NAME_CHARS
    root = new_release(world)
    write_catalog(root, [add_plugin(root, longest, {longest: "x"})], name=longest)
    catalog = load_catalog(root)
    assert catalog.name == longest
    assert [plugin.name for plugin in catalog.plugins] == [longest]
    assert [skill.name for skill in catalog.plugins[0].skills] == [longest]


def test_catalog_a_skill_folder_name_one_over_the_name_cap_is_refused(world: TempWorld) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"n" * (MAX_NAME_CHARS + 1): "x"})
    write_catalog(root, [item])
    expect_error("E_SKILL_INVALID", lambda: load_catalog(root))


def test_catalog_an_entry_of_exactly_the_entry_cap_is_accepted_and_one_more_is_refused(
    world: TempWorld,
) -> None:
    root = new_release(world)
    base = {**add_plugin(root, "p", {"s": "x"}), "x-note": ""}
    padding = MAX_ENTRY_BYTES - len(json.dumps(base))
    at_cap = {**base, "x-note": "a" * padding}
    assert len(json.dumps(at_cap).encode("utf-8")) == MAX_ENTRY_BYTES
    write_catalog(root, [at_cap])
    assert [plugin.name for plugin in load_catalog(root).plugins] == ["p"]
    write_catalog(root, [{**base, "x-note": "a" * (padding + 1)}])
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "entry_too_large"


# --- NaN and Infinity are not JSON anywhere -----------------------------------------------------


@pytest.mark.parametrize("constant", NON_FINITE)
def test_catalog_a_non_finite_number_in_an_ignored_catalog_field_is_not_json(
    world: TempWorld, constant: str
) -> None:
    root = new_release(world)
    write_raw_catalog(root, f'{{{HEAD}, "plugins": [], "x-note": {constant}}}')
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "not_json"
    assert error.details["file"] == CATALOG_REL


@pytest.mark.parametrize("constant", NON_FINITE)
def test_catalog_a_non_finite_number_in_an_ignored_plugin_entry_field_is_not_json(
    world: TempWorld, constant: str
) -> None:
    root = new_release(world)
    add_plugin(root, "p", {"s": "x"})
    write_raw_catalog(
        root,
        f'{{{HEAD}, "plugins": [{{"name": "p", "source": "./plugins/p", "version": "1.0.0",'
        f' "x-note": {constant}}}]}}',
    )
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "not_json"


@pytest.mark.parametrize("constant", NON_FINITE)
def test_catalog_a_non_finite_number_in_a_plugin_manifest_is_not_json(
    world: TempWorld, constant: str
) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"})
    manifest = f'{{"version": "1.0.0", "x-note": {constant}}}'
    write_tree(root, {"plugins/p/.claude-plugin/plugin.json": manifest})
    write_catalog(root, [item])
    error = expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    assert error.details["reason"] == "not_json"


@pytest.mark.parametrize("constant", NON_FINITE)
def test_catalog_a_non_finite_number_in_the_index_makes_it_none(
    world: TempWorld, constant: str
) -> None:
    root = new_release(world)
    write_tree(root, {INDEX_FILE: f'{{"schema": "s", "x-note": {constant}}}'})
    assert read_release_index(root) is None


# --- the release index: read-only, and never read from outside the release ----------------------


def test_catalog_index_is_a_read_only_mapping(world: TempWorld) -> None:
    root = new_release(world)
    write_tree(root, {INDEX_FILE: '{"schema": "yakiire.market.index/1", "items": []}'})
    index = read_release_index(root)
    assert index is not None
    writable = cast(MutableMapping[str, object], index)
    with pytest.raises(TypeError):
        writable["schema"] = "changed"
    with pytest.raises(TypeError):
        writable["extra"] = 1
    with pytest.raises(TypeError):
        del writable["schema"]
    assert dict(index) == {"schema": "yakiire.market.index/1", "items": []}


def test_catalog_index_behind_a_dot_yakiire_link_out_of_the_release_is_none(
    world: TempWorld,
) -> None:
    other = world.root / "other-marketplace"
    write_tree(other, {"index.json": '{"provenance": "outside-the-release"}'})
    root = new_release(world)
    (root / ".yakiire").symlink_to(other)
    reachable = json.loads((root / INDEX_FILE).read_text(encoding="utf-8"))
    assert reachable == {"provenance": "outside-the-release"}
    assert read_release_index(root) is None


def test_catalog_index_behind_a_dot_yakiire_link_to_a_sibling_release_is_none(
    world: TempWorld,
) -> None:
    sibling = new_release(world, "sibling")
    write_tree(sibling, {INDEX_FILE: '{"provenance": "the-sibling-release"}'})
    root = new_release(world)
    (root / ".yakiire").symlink_to(sibling / ".yakiire")
    reachable = json.loads((root / INDEX_FILE).read_text(encoding="utf-8"))
    assert reachable == {"provenance": "the-sibling-release"}
    assert read_release_index(root) is None


def test_catalog_index_behind_a_dot_yakiire_link_to_the_parent_folder_is_none(
    world: TempWorld,
) -> None:
    root = new_release(world)
    write_tree(root.parent, {"index.json": '{"provenance": "the-parent-folder"}'})
    (root / ".yakiire").symlink_to(root.parent)
    reachable = json.loads((root / INDEX_FILE).read_text(encoding="utf-8"))
    assert reachable == {"provenance": "the-parent-folder"}
    assert read_release_index(root) is None


def test_catalog_index_is_read_through_a_current_link_to_the_release(world: TempWorld) -> None:
    root = new_release(world)
    write_tree(root, {INDEX_FILE: '{"schema": "s"}'})
    current = world.root / "current"
    current.symlink_to(root)
    index = read_release_index(current)
    assert index is not None
    assert index["schema"] == "s"
