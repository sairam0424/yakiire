"""What a plugin is called, and where its manifest is looked for (S12 4.2: `target.name`).

A plugin is called by the `name` of its manifest. Claude Code reads `.claude-plugin/plugin.json`;
the scanner also takes a `plugin.json` at the root, as the MCP detector and the code-component rule
do, and prefers the first one that gives a name. No manifest, an unreadable or oversized one, JSON
that is not an object, a name that is not a string or is blank (one space, one tab, one newline):
the plugin is called by the name of its folder, as a skill with no name is. A name is shown cut at
`NAME_MAX` characters, with a mark, and a lone surrogate in it as an escape, so a report can be
hashed.
"""

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.security.plugin_fixtures import MANIFEST, named_skill
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import ScanResult
from yakiire.security.names import ELLIPSIS, NAME_MAX
from yakiire.security.plugin import manifest_members, name_in
from yakiire.security.report import plugin_json
from yakiire.security.scanner import scan_plugin
from yakiire.security.tree import Listing, Member

ROOT_MANIFEST = "plugin.json"
BLANKS = [" ", "\t", "\n", "\r\n", " \t\n ", "\u00a0", "\u2003"]


def listing_of(*members: str) -> Listing:
    files = tuple(Member(rel, f"/nowhere/{rel}", 1, 1, False) for rel in members)
    return Listing(files, (), (), (), ())


def doc(**fields: object) -> bytes:
    return json.dumps(fields).encode("utf-8")


# --- the name in a manifest -----------------------------------------------------------------------


def test_the_name_of_a_manifest_is_its_name_key() -> None:
    assert name_in(doc(name="clean", version="0.1.0")) == "clean"


def test_spaces_around_the_name_are_not_part_of_it() -> None:
    assert name_in(doc(name="  clean \t")) == "clean"
    assert name_in(doc(name="two words")) == "two words"


@pytest.mark.parametrize("blank", BLANKS)
def test_a_name_of_white_space_only_is_no_name(blank: str) -> None:
    assert name_in(doc(name=blank)) is None


def test_an_empty_name_is_no_name() -> None:
    assert name_in(doc(name="")) is None


@pytest.mark.parametrize("value", [1, 1.5, None, True, False, [], ["a"], {}, {"a": "b"}])
def test_a_name_that_is_not_a_string_is_no_name(value: object) -> None:
    assert name_in(doc(name=value)) is None


def test_a_manifest_with_no_name_gives_none() -> None:
    assert name_in(doc(version="1")) is None
    assert name_in(b"{}") is None


@pytest.mark.parametrize("raw", [b"[]", b'"clean"', b"1", b"null", b"true", b'[{"name":"x"}]'])
def test_a_manifest_that_is_not_an_object_gives_none(raw: bytes) -> None:
    assert name_in(raw) is None


@pytest.mark.parametrize(
    "raw", [b"", b"{", b"{'name':'x'}", b"\xff\xfe", b'{"name":"x"} extra', b'{"name":"a\x00b"}']
)
def test_a_manifest_that_is_not_json_gives_none(raw: bytes) -> None:
    assert name_in(raw) is None


def test_a_manifest_with_a_byte_order_mark_is_read() -> None:
    assert name_in(b"\xef\xbb\xbf" + b'{"name":"bom"}') == "bom"


def test_a_manifest_nested_too_deeply_to_parse_gives_none() -> None:
    assert name_in(b"[" * 200_000) is None
    assert name_in(b'{"a":' * 100_000) is None


def test_a_name_is_cut_at_the_limit_with_a_mark() -> None:
    shown = name_in(doc(name="a" * 5000))
    assert shown is not None
    assert len(shown) == NAME_MAX
    assert shown.endswith(ELLIPSIS)
    assert shown == "a" * (NAME_MAX - 1) + ELLIPSIS


def test_a_name_of_exactly_the_limit_is_not_cut() -> None:
    name = "b" * NAME_MAX
    assert name_in(doc(name=name)) == name


def test_a_name_of_one_over_the_limit_is_cut() -> None:
    shown = name_in(doc(name="b" * (NAME_MAX + 1)))
    assert shown == "b" * (NAME_MAX - 1) + ELLIPSIS


def test_a_lone_surrogate_in_a_name_is_shown_as_its_escape() -> None:
    assert name_in(b'{"name":"a\\ud800b"}') == "a\\ud800b"


def test_white_space_is_cut_off_before_the_name_is_cut_to_length() -> None:
    shown = name_in(doc(name=" " * 300 + "x" * 10 + " " * 300))
    assert shown == "x" * 10


# --- where the manifest is looked for -------------------------------------------------------------


def names_of(listing: Listing) -> list[str]:
    return [member.rel for member in manifest_members(listing)]


def test_the_manifest_of_the_plugin_folder_comes_before_the_one_at_the_root() -> None:
    listing = listing_of("plugin.json", ".claude-plugin/plugin.json", "a.md")
    assert names_of(listing) == [".claude-plugin/plugin.json", "plugin.json"]


def test_either_manifest_alone_is_found() -> None:
    assert names_of(listing_of("plugin.json")) == ["plugin.json"]
    assert names_of(listing_of(".claude-plugin/plugin.json")) == [".claude-plugin/plugin.json"]


@pytest.mark.parametrize(
    "rel",
    [
        ".CLAUDE-PLUGIN/Plugin.JSON",
        ".claude-plugin/PLUGIN.json",
        "Plugin.Json",
        "PLUGIN.JSON",
    ],
)
def test_a_manifest_is_matched_in_any_letter_case(rel: str) -> None:
    assert names_of(listing_of(rel)) == [rel]


@pytest.mark.parametrize(
    "rel",
    [
        "sub/plugin.json",
        ".claude-plugin/sub/plugin.json",
        "claude-plugin/plugin.json",
        ".claude-plugin/plugin.json.bak",
        ".claude-plugin/plugins.json",
        ".claude-plugin/package.json",
        "plugin.jsonc",
        "skills/one/plugin.json",
        ".claude-plugin/marketplace.json",
    ],
)
def test_a_file_in_another_place_or_with_another_name_is_no_manifest(rel: str) -> None:
    assert names_of(listing_of(rel)) == []


def test_a_listing_with_no_files_has_no_manifest() -> None:
    assert names_of(listing_of()) == []


@pytest.mark.parametrize(
    "rel",
    [
        ".claude-plugin/plugin.json",
        "plugin.json",
        ".CLAUDE-PLUGIN/PLUGIN.JSON",
        "sub/plugin.json",
        ".claude-plugin/sub/plugin.json",
        "skills/one/plugin.json",
    ],
)
def test_the_manifests_found_are_those_the_component_rule_reads(tmp_path: Path, rel: str) -> None:
    """A manifest with a `hooks` key is a SCAN-AST-005 finding exactly where this module would
    look for a name, so the two cannot drift apart."""
    root = write_tree(tmp_path / "plugin", {rel: b'{"name":"x","hooks":{}}'})
    result = scan_plugin(root)
    declared = [each.file for each in result.plugin.findings if each.note == "plugin.json:hooks"]
    expected = [member.rel for member in manifest_members(listing_of(rel))]
    assert declared == expected


# --- the name of a plugin on disk -----------------------------------------------------------------


def plugin(tmp_path: Path, files: Mapping[str, FileSpec]) -> Path:
    return write_tree(tmp_path / "myplugin", files)


def name_of(root: Path) -> str:
    return scan_plugin(root).plugin.target.name


def test_the_name_of_the_manifest_is_the_name_of_the_plugin(tmp_path: Path) -> None:
    assert name_of(plugin(tmp_path, {MANIFEST: doc(name="clean")})) == "clean"


def test_a_manifest_at_the_root_names_the_plugin_when_it_has_no_other(tmp_path: Path) -> None:
    assert name_of(plugin(tmp_path, {ROOT_MANIFEST: doc(name="atroot")})) == "atroot"


def test_the_manifest_of_the_plugin_folder_wins_over_the_one_at_the_root(tmp_path: Path) -> None:
    files = {MANIFEST: doc(name="inner"), ROOT_MANIFEST: doc(name="outer")}
    assert name_of(plugin(tmp_path, files)) == "inner"


@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_a_manifest_with_a_blank_name_gives_way_to_the_other_manifest(
    tmp_path: Path, blank: str
) -> None:
    files = {MANIFEST: doc(name=blank), ROOT_MANIFEST: doc(name="outer")}
    assert name_of(plugin(tmp_path, files)) == "outer"


@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_a_plugin_whose_only_name_is_blank_is_called_by_its_folder(
    tmp_path: Path, blank: str
) -> None:
    assert name_of(plugin(tmp_path, {MANIFEST: doc(name=blank)})) == "myplugin"


def test_a_plugin_with_no_manifest_is_called_by_its_folder(tmp_path: Path) -> None:
    assert name_of(plugin(tmp_path, {"skills/one/SKILL.md": named_skill("one")})) == "myplugin"


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b'{"name":7}', b'{"name":null}'])
def test_a_manifest_that_gives_no_name_leaves_the_folder_name(tmp_path: Path, raw: bytes) -> None:
    assert name_of(plugin(tmp_path, {MANIFEST: raw})) == "myplugin"


def test_a_manifest_over_a_megabyte_is_not_read_for_its_name(tmp_path: Path) -> None:
    big = b'{"name":"huge","pad":[' + b"1," * 600_000 + b"1]}"
    result = scan_plugin(plugin(tmp_path, {MANIFEST: big}))
    assert result.plugin.target.name == "myplugin"
    notes = sorted(each.note for each in result.plugin.findings)
    assert notes == ["manifest_too_large", "mcp_scan_limit"]


def test_a_manifest_that_cannot_be_read_gives_way_to_the_next_one(tmp_path: Path) -> None:
    big = b'{"name":"huge","pad":[' + b"1," * 600_000 + b"1]}"
    files = {MANIFEST: big, ROOT_MANIFEST: doc(name="outer")}
    assert name_of(plugin(tmp_path, files)) == "outer"


def test_a_manifest_that_is_a_link_is_not_followed_for_its_name(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.json"
    real.write_bytes(doc(name="stolen"))
    root = plugin(tmp_path, {"README.md": b"hi\n"})
    (root / ".claude-plugin").mkdir()
    os.symlink(real, root / MANIFEST)
    assert name_of(root) == "myplugin"


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "getuid") and os.getuid() == 0),
    reason="a mode 000 file can still be read by the superuser, and Windows has no such mode",
)
def test_a_manifest_that_cannot_be_read_leaves_the_folder_name(tmp_path: Path) -> None:
    root = plugin(tmp_path, {MANIFEST: doc(name="clean")})
    (root / MANIFEST).chmod(0)
    try:
        assert name_of(root) == "myplugin"
    finally:
        (root / MANIFEST).chmod(0o644)


def test_a_long_name_is_cut_in_the_result_and_in_the_line(tmp_path: Path) -> None:
    result = scan_plugin(plugin(tmp_path, {MANIFEST: doc(name="n" * 4000)}))
    name = result.plugin.target.name
    assert len(name) == NAME_MAX
    assert name.endswith(ELLIPSIS)
    assert json.loads(plugin_json(result))["plugin"]["target"]["name"] == name


def test_a_name_with_an_escape_sequence_reaches_the_line_only_as_an_escape(
    tmp_path: Path,
) -> None:
    result = scan_plugin(plugin(tmp_path, {MANIFEST: doc(name="a\x1b[2Jb\u202ec")}))
    line = plugin_json(result)
    assert line.isascii()
    assert "\\u001b" in line
    assert "\\u202e" in line
    assert "\x1b" not in line


def test_the_name_of_the_plugin_is_not_that_of_a_skill_or_of_the_folder_of_a_skill(
    tmp_path: Path,
) -> None:
    files = {MANIFEST: doc(name="plug"), "skills/one/SKILL.md": named_skill("one")}
    result: ScanResult = scan_plugin(plugin(tmp_path, files)).plugin
    assert result.target.name == "plug"


def test_the_name_of_a_skill_is_still_its_own(tmp_path: Path) -> None:
    files = {MANIFEST: doc(name="plug"), "skills/one/SKILL.md": named_skill("renamed")}
    (skill,) = scan_plugin(plugin(tmp_path, files)).skills
    assert skill.target.name == "renamed"
