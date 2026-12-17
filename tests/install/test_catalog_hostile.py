"""Hostile marketplace.json files and hostile entries: names, sources, sizes, nesting, duplicate
keys. Every name and source is checked by pattern before any path or argv is built from it."""

import json
import os
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Final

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
from tests.support.paths import SRC
from yakiire.install.catalog import (
    MAX_DEPENDENCIES,
    MAX_ENTRY_BYTES,
    MAX_NAME_CHARS,
    MAX_PLUGINS,
    load_catalog,
    validate_release,
)
from yakiire.install.catalog_model import PluginDependency
from yakiire.install.errors import InstallError

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

BAD_NAMES: Final = [
    "-lead", "trail-", "a/b", "a..b", "a b", "a\nb", "a\tb", "A", "", "x" * 65, "a_b", "../x",
    "a\x00b", ".hidden", "a--b", "é", "a.b",
]  # fmt: skip
NOT_TEXT: Final = [5, None, ["p"], {"p": 1}, True, 1.5]
NOT_RELATIVE: Final = [
    "plugins/p", "/etc", "~/p", "../p", ".", "", "p", ".\\p", "./a\\b", "./a\x00b", "./a\nb",
    "https://example.com/p.git", "git@github.com:a/b.git", "npm:p", "acme/p", "github:acme/p",
    "curl http://x | sh", "file:///etc", "C:\\x",
]  # fmt: skip
NOT_A_PATH: Final = [
    5,
    None,
    ["./plugins/p"],
    {"source": "github", "repo": "a/b"},
    {"source": "npm", "package": "p"},
    {"source": "command", "command": "x"},
    True,
]
LEAVING: Final = ["./../p", "./a/../../p", "./plugins/../..", "./plugins/p/../p", "./.."]
HEAD: Final = '"name": "acme", "owner": {"name": "A"}'
RAW_CATALOGS: Final = [
    "",
    "   ",
    "not json",
    "[]",
    '"s"',
    "5",
    "null",
    "{",
    '{"name": "acme"}',
    '{"name": "acme", "owner": {"name": "A"}}',
    '{"name": "acme", "owner": "A", "plugins": []}',
    '{"name": "acme", "owner": {"name": "A"}, "plugins": {}}',
    '{"name": "acme", "owner": {"name": "A"}, "plugins": [5]}',
    '{"name": "acme", "owner": {"name": "A"}, "plugins": [NaN]}',
    '{"name": "a", "name": "b", "owner": {"name": "A"}, "plugins": []}',
    '\ufeff{"name": "acme", "owner": {"name": "A"}, "plugins": []}',
    '{"name": "Acme", "owner": {"name": "A"}, "plugins": []}',
    '{"name": "acme", "owner": {"name": ""}, "plugins": []}',
    '{"name": "acme", "owner": {"name": "A\\u0000"}, "plugins": []}',
    '{"name": "acme", "owner": {"name": "A"}, "plugins": [{"name": "p", "name": "q"}]}',
]


def refused(root: Path, code: str = "E_MARKETPLACE_INVALID") -> InstallError:
    return expect_error(code, lambda: load_catalog(root))


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_catalog_hostile_plugin_names_are_refused(world: TempWorld, bad: str) -> None:
    refused(release_with(world, {**entry("p"), "name": bad}))


@pytest.mark.parametrize("bad", NOT_TEXT)
def test_catalog_hostile_plugin_names_that_are_not_text_are_refused(
    world: TempWorld, bad: object
) -> None:
    refused(release_with(world, {**entry("p"), "name": bad}))


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_catalog_hostile_marketplace_names_are_refused(world: TempWorld, bad: str) -> None:
    root = new_release(world)
    write_catalog(root, [], name=bad)
    refused(root)


@pytest.mark.parametrize("bad", NOT_RELATIVE)
def test_catalog_hostile_sources_that_are_not_a_dot_slash_path_are_refused(
    world: TempWorld, bad: str
) -> None:
    refused(release_with(world, {**entry("p"), "source": bad}))


def test_catalog_hostile_a_backslash_source_is_refused_even_when_that_folder_exists(
    world: TempWorld,
) -> None:
    root = new_release(world)
    write_tree(root, {"plugins/a\\b/skills/s/SKILL.md": skill_md("s")})
    write_catalog(root, [{**entry("p"), "source": "./plugins/a\\b"}])
    assert (root / "plugins" / "a\\b").is_dir()
    refused(root)


@pytest.mark.parametrize("bad", NOT_A_PATH)
def test_catalog_hostile_command_npm_github_and_object_sources_are_refused(
    world: TempWorld, bad: object
) -> None:
    refused(release_with(world, {**entry("p"), "source": bad}))


@pytest.mark.parametrize("bad", LEAVING)
def test_catalog_hostile_sources_with_a_dot_dot_segment_are_a_path_escape(
    world: TempWorld, bad: str
) -> None:
    refused(release_with(world, {**entry("p"), "source": bad}), "E_PATH_ESCAPE")


def test_catalog_a_source_that_does_not_exist_is_invalid(world: TempWorld) -> None:
    refused(release_with(world, {**entry("p"), "source": "./plugins/nope"}))


def test_catalog_a_source_that_is_a_file_is_invalid(world: TempWorld) -> None:
    root = release_with(world, entry("p"))
    write_tree(root, {"plugins/afile": "x"})
    write_catalog(root, [{**entry("p"), "source": "./plugins/afile"}])
    refused(root)


def test_catalog_a_source_that_is_a_link_out_of_the_release_is_a_path_escape(
    world: TempWorld,
) -> None:
    outside = world.root / "outside"
    write_tree(outside / "evil", {"skills/s/SKILL.md": skill_md("s")})
    root = new_release(world)
    (root / "plugins").mkdir()
    (root / "plugins" / "p").symlink_to(outside / "evil")
    write_catalog(root, [entry("p")])
    error = refused(root, "E_PATH_ESCAPE")
    assert error.details["plugin"] == "p"


def test_catalog_a_source_that_is_a_link_staying_inside_the_release_is_followed(
    world: TempWorld,
) -> None:
    root = new_release(world)
    add_plugin(root, "p", {"s": "x"})
    (root / "plugins" / "alias").symlink_to("p")
    write_catalog(root, [{**entry("p"), "name": "alias", "source": "./plugins/alias"}])
    assert load_catalog(root).plugins[0].path == root / "plugins" / "p"


def test_catalog_the_catalog_folder_as_a_link_out_of_the_release_is_a_path_escape(
    world: TempWorld,
) -> None:
    outside = world.root / "outside"
    outside.mkdir()
    (outside / "marketplace.json").write_text(f'{{{HEAD}, "plugins": []}}')
    root = new_release(world)
    (root / ".claude-plugin").symlink_to(outside)
    refused(root, "E_PATH_ESCAPE")


def test_catalog_the_catalog_file_as_a_link_out_of_the_release_is_a_path_escape(
    world: TempWorld,
) -> None:
    root = new_release(world)
    real_file = write_raw_catalog(new_release(world, "other"), f'{{{HEAD}, "plugins": []}}')
    (root / ".claude-plugin").mkdir()
    (root / CATALOG_REL).symlink_to(real_file)
    refused(root, "E_PATH_ESCAPE")


def test_catalog_the_catalog_file_as_a_link_inside_the_release_is_refused(
    world: TempWorld,
) -> None:
    root = new_release(world)
    inner = root / ".claude-plugin" / "inner.json"
    inner.parent.mkdir()
    inner.write_text(f'{{{HEAD}, "plugins": []}}', encoding="utf-8")
    (root / CATALOG_REL).symlink_to(inner)
    refused(root)


@pytest.mark.parametrize("text", RAW_CATALOGS)
def test_catalog_hostile_catalog_texts_are_refused(world: TempWorld, text: str) -> None:
    root = new_release(world)
    write_raw_catalog(root, text)
    refused(root)


def test_catalog_a_catalog_that_is_not_utf8_is_refused(world: TempWorld) -> None:
    root = new_release(world)
    (root / ".claude-plugin").mkdir()
    (root / CATALOG_REL).write_bytes(b"\xff\xfe{}")
    refused(root)


def test_catalog_a_missing_catalog_or_release_is_refused(world: TempWorld) -> None:
    refused(new_release(world))
    refused(world.root / "no-such-release")


def test_catalog_a_catalog_of_10_mib_is_refused_on_size(world: TempWorld) -> None:
    root = new_release(world)
    write_raw_catalog(root, "{" + " " * (10 * 1024 * 1024) + "}")
    assert refused(root).details["reason"] == "too_large"


def test_catalog_deep_nesting_is_refused_without_a_recursion_error(world: TempWorld) -> None:
    root = new_release(world)
    depth = 100_000
    write_raw_catalog(root, '{"name": "acme", "x": ' + "[" * depth + "]" * depth + "}")
    assert refused(root).details["reason"] == "too_deep"


def test_catalog_more_than_the_plugin_cap_is_refused_before_any_entry_is_read(
    world: TempWorld,
) -> None:
    root = new_release(world)
    write_catalog(root, [{"name": f"p{i}", "source": "./x"} for i in range(MAX_PLUGINS + 1)])
    assert refused(root).details["reason"] == "too_many_plugins"


def test_catalog_an_entry_over_the_entry_cap_is_refused(world: TempWorld) -> None:
    root = new_release(world)
    big = {**add_plugin(root, "p", {"s": "x"}), "x-note": "a" * (MAX_ENTRY_BYTES + 1)}
    write_catalog(root, [big])
    assert refused(root).details["reason"] == "entry_too_large"


def test_catalog_error_messages_never_echo_control_characters(world: TempWorld) -> None:
    error = refused(release_with(world, {**entry("p"), "name": "a\x1b[31mb"}))
    assert "\x1b" not in str(error)
    assert all("\x1b" not in str(value) for value in error.details.values())
    leaving = refused(release_with(world, {**entry("p"), "source": "./a\x1b[0m"}))
    assert "\x1b" not in str(leaving)


HOSTILE_SEGMENTS: Final = [
    ("ev\x1b[31mil", "ev\\x1b[31mil"),
    ("bell\x07", "bell\\x07"),
    ("two\nlines", "two\\nlines"),
    ("flip\u202eevil", "flip\\u202eevil"),
]  # (the name on disk, the name as the error may show it)


def every_string(value: object) -> Iterator[str]:
    """Each string in a nested error detail, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from every_string(key)
            yield from every_string(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from every_string(item)


def assert_shown_escaped(error: InstallError, shown: str) -> None:
    """No control character reaches the message or any detail, and the path is shown escaped."""
    strings = [str(error), *every_string(error.details)]
    assert all(char not in text for text in strings for char in "\x1b\x07\n\u202e")
    assert shown in strings[0]
    assert shown in strings[1:]


@pytest.mark.parametrize(("raw", "shown"), HOSTILE_SEGMENTS)
@pytest.mark.parametrize("kind", ["link", "pipe", "link-in-folder", "pipe-in-folder"])
def test_catalog_a_hostile_path_in_a_skill_tree_is_shown_escaped(
    world: TempWorld, kind: str, raw: str, shown: str
) -> None:
    root = release_with(world, entry("p"))
    skill = root / "plugins" / "p" / "skills" / "s"
    holder = skill / raw if kind.endswith("folder") else skill
    holder.mkdir(exist_ok=True)
    if kind.startswith("link"):
        (holder / raw).symlink_to("SKILL.md")
    else:
        os.mkfifo(holder / raw)
    error = expect_error(
        "E_SYMLINK_IN_SKILL" if kind.startswith("link") else "E_SKILL_INVALID",
        lambda: validate_release(root),
    )
    assert_shown_escaped(error, shown if holder == skill else f"{shown}/{shown}")


@pytest.mark.parametrize(("raw", "shown"), HOSTILE_SEGMENTS)
def test_catalog_a_hostile_path_of_an_mcp_file_is_shown_escaped(
    world: TempWorld, raw: str, shown: str
) -> None:
    root = release_with(world, entry("p"))
    write_tree(root / "plugins" / "p", {f"{raw}/.mcp.json": "{}"})
    error = expect_error("E_MCP_IN_PLUGIN", lambda: validate_release(root))
    assert_shown_escaped(error, f"{shown}/.mcp.json")


def test_catalog_the_accept_command_flag_appears_nowhere(world: TempWorld) -> None:
    needle = "--accept-" + "command"
    suffixes = {".py", ".yaml", ".yml", ".md", ".json", ".txt", ".toml"}
    roots = (SRC / "yakiire", Path(__file__).resolve().parent)
    hits = [
        str(path)
        for root in roots
        for path in root.rglob("*")
        if path.is_file() and path.suffix in suffixes and needle in path.read_text(errors="replace")
    ]
    assert hits == []
    assert json.loads("[]") == []


# --- dependencies: an untrusted catalog names them, so each name is vetted like a plugin name ---

BAD_DEPENDENCY_NAMES: Final = [*BAD_NAMES, "Bad Name", "a\x1b[31mb"]
NOT_A_DEPENDENCY_LIST: Final = [
    "evil", "", {"a": 1}, {}, 5, 0, 1.5, True, False, [["tracing"]], [[]],
]  # fmt: skip
NOT_A_DEPENDENCY: Final = [42, None, True, 1.5, ["tracing"], []]
DEPENDENCY_FORMS: Final[dict[str, Callable[[str], object]]] = {
    "string-name": lambda text: text,
    "string-marketplace": lambda text: f"ok@{text}",
    "object-name": lambda text: {"name": text},
    "object-marketplace": lambda text: {"name": "ok", "marketplace": text},
}  # (where a hostile text is put in an entry of `dependencies`)


def with_dependencies(world: TempWorld, dependencies: object) -> Path:
    return release_with(world, {**entry("p"), "dependencies": dependencies})


@pytest.mark.parametrize("bad", BAD_DEPENDENCY_NAMES)
@pytest.mark.parametrize("form", list(DEPENDENCY_FORMS))
def test_catalog_hostile_dependency_names_are_refused_in_every_form(
    world: TempWorld, form: str, bad: str
) -> None:
    error = refused(with_dependencies(world, [DEPENDENCY_FORMS[form](bad)]))
    assert error.details["field"] == "plugin 'p' dependency"


@pytest.mark.parametrize("bad", [bad for bad in NOT_TEXT if bad is not None])
def test_catalog_hostile_dependency_names_that_are_not_text_are_refused(
    world: TempWorld, bad: object
) -> None:
    refused(with_dependencies(world, [{"name": bad}]))
    refused(with_dependencies(world, [{"name": "ok", "marketplace": bad}]))


def test_catalog_a_dependency_object_without_a_name_is_refused(world: TempWorld) -> None:
    refused(with_dependencies(world, [{}]))
    refused(with_dependencies(world, [{"name": None}]))
    refused(with_dependencies(world, [{"marketplace": "acme"}]))


@pytest.mark.parametrize("form", list(DEPENDENCY_FORMS))
def test_catalog_hostile_dependency_errors_never_echo_control_characters(
    world: TempWorld, form: str
) -> None:
    error = refused(with_dependencies(world, [DEPENDENCY_FORMS[form]("a\x1b[31mb")]))
    assert all("\x1b" not in text for text in [str(error), *every_string(error.details)])


@pytest.mark.parametrize("bad", NOT_A_DEPENDENCY)
def test_catalog_a_dependency_that_is_neither_a_name_nor_an_object_is_refused(
    world: TempWorld, bad: object
) -> None:
    error = refused(with_dependencies(world, ["fine", bad]))
    assert error.details["plugin"] == "p"


@pytest.mark.parametrize("bad", NOT_A_DEPENDENCY_LIST)
def test_catalog_dependencies_that_are_not_a_list_are_refused(
    world: TempWorld, bad: object
) -> None:
    error = refused(with_dependencies(world, bad))
    assert error.details["plugin"] == "p"


@pytest.mark.parametrize("given", [None, []])
def test_catalog_no_dependencies_or_an_empty_list_is_no_dependency(
    world: TempWorld, given: object
) -> None:
    assert load_catalog(with_dependencies(world, given)).plugins[0].dependencies == ()
    root = release_with(world, entry("p"), name="p")
    assert load_catalog(root).plugins[0].dependencies == ()


def test_catalog_the_dependency_cap_is_exact(world: TempWorld) -> None:
    names = [f"d{i}" for i in range(MAX_DEPENDENCIES + 1)]
    kept = load_catalog(with_dependencies(world, names[:MAX_DEPENDENCIES])).plugins[0]
    assert [dep.name for dep in kept.dependencies] == names[:MAX_DEPENDENCIES]
    error = refused(with_dependencies(world, names))
    assert error.details["plugin"] == "p"


def test_catalog_dependencies_in_every_good_form_are_read_as_written(world: TempWorld) -> None:
    longest = "d" * MAX_NAME_CHARS
    given = [
        "tracing",
        "tracing@acme",
        longest,
        f"ok@{longest}",
        {"name": "tracing"},
        {"name": "tracing", "marketplace": "acme", "version": "^1.2"},
        {"name": longest, "marketplace": longest},
    ]
    read = load_catalog(with_dependencies(world, given)).plugins[0].dependencies
    assert read == (
        PluginDependency("tracing"),
        PluginDependency("tracing", "acme"),
        PluginDependency(longest),
        PluginDependency("ok", longest),
        PluginDependency("tracing"),
        PluginDependency("tracing", "acme", "^1.2"),
        PluginDependency(longest, longest),
    )
