"""SCAN-AST-005 of S12 5.3: the code a plugin runs on its own.

A plugin names code that runs without being called: hook, language-server, workflow and monitor
files, the `bin/` and `monitors/` folders, and the manifest keys that declare them. A skill has none
of these, so the same paths in a skill are not findings. The other tree-level rules are in
`test_rules_layout.py`.
"""

from pathlib import Path

import pytest

from tests.security.layout_helpers import (
    ZIP_HEAD,
    classes_of,
    finding_keys,
    make_tree,
    only_rule,
    scan_tree,
    sha_of,
)
from yakiire.security.rules.view import line_digest
from yakiire.security.tree import list_tree


@pytest.mark.parametrize(
    ("path", "excerpt"),
    [
        ("hooks/hooks.json", "hooks/hooks.json"),
        ("HOOKS/Hooks.JSON", "hooks/hooks.json"),
        (".lsp.json", ".lsp.json"),
        (".LSP.json", ".lsp.json"),
        ("workflows/build.js", "workflows/*.js"),
        ("Workflows/BUILD.JS", "workflows/*.js"),
    ],
)
def test_a_component_file_of_a_plugin_is_a_finding_on_the_file(
    tmp_path: Path, path: str, excerpt: str
) -> None:
    data = b"{}"
    root = make_tree(tmp_path, {path: data})
    (found,) = scan_tree(root, "plugin")
    assert (found.rule_id, found.file, found.note) == ("SCAN-AST-005", path, "")
    assert (found.surface, found.executable, found.excerpt) == ("config", False, excerpt)
    assert found.line_digest == sha_of(data)


@pytest.mark.parametrize(("folder", "shown"), [("bin", "bin/"), ("monitors", "monitors/")])
def test_a_component_folder_of_a_plugin_is_one_finding_however_many_files_it_holds(
    tmp_path: Path, folder: str, shown: str
) -> None:
    root = make_tree(
        tmp_path, {f"{folder}/a": b"1", f"{folder}/sub/b": b"2", f"{folder}/c.md": b"3"}
    )
    (found,) = scan_tree(root, "plugin")
    assert (found.rule_id, found.file, found.excerpt) == ("SCAN-AST-005", shown, shown)
    assert found.line_digest == line_digest(shown)


def test_the_folder_is_reported_with_the_letters_it_has_on_disk(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"Bin/tool": b"1", "MONITORS/monitors.json": b"{}"})
    found = scan_tree(root, "plugin")
    assert finding_keys(found) == [
        ("SCAN-AST-005", "Bin/", ""),
        ("SCAN-AST-005", "MONITORS/", ""),
    ]
    assert [each.excerpt for each in found] == ["bin/", "monitors/"]


@pytest.mark.parametrize(
    "path",
    [
        "src/bin/tool",
        "docs/hooks/hooks.json",
        "hooks/other.json",
        "hooks.json",
        "bin",
        "monitoring/a",
        "workflows/sub/b.js",
        "workflows/a.js/b",
        "workflows/a.txt",
        "workflows",
        "x/.lsp.json",
        "lsp.json",
    ],
)
def test_a_path_that_is_not_a_component_of_the_plugin_root_is_not_a_finding(
    tmp_path: Path, path: str
) -> None:
    root = make_tree(tmp_path, {path: b"x"})
    assert only_rule(scan_tree(root, "plugin"), "SCAN-AST-005") == []


def test_a_skill_is_not_a_plugin_and_has_no_code_components(tmp_path: Path) -> None:
    root = make_tree(
        tmp_path,
        {
            "hooks/hooks.json": b"{}",
            "bin/x": b"1",
            ".lsp.json": b"{}",
            "plugin.json": b'{"hooks":1}',
        },
    )
    assert scan_tree(root, "skill") == ()


@pytest.mark.parametrize(
    "manifest", ["plugin.json", ".claude-plugin/plugin.json", ".CLAUDE-PLUGIN/Plugin.JSON"]
)
def test_each_component_key_of_a_manifest_is_a_finding_with_its_own_note(
    tmp_path: Path, manifest: str
) -> None:
    data = b'{"name": "p", "hooks": {}, "lspServers": [], "experimental": {"monitors": []}}'
    root = make_tree(tmp_path, {manifest: data})
    found = scan_tree(root, "plugin")
    assert finding_keys(found) == [
        ("SCAN-AST-005", manifest, "plugin.json:experimental.monitors"),
        ("SCAN-AST-005", manifest, "plugin.json:hooks"),
        ("SCAN-AST-005", manifest, "plugin.json:lspServers"),
    ]
    assert {each.line_digest for each in found} == {sha_of(data)}
    assert [each.excerpt for each in found] == [
        "plugin.json: experimental.monitors",
        "plugin.json: hooks",
        "plugin.json: lspServers",
    ]


@pytest.mark.parametrize(
    "data",
    [
        b'{"name": "p", "version": "1"}',
        b'{"experimental": {"other": 1}}',
        b'{"experimental": "monitors"}',
        b'{"experimental": null}',
        b'{"Hooks": {}}',
        b'{"nested": {"hooks": {}}}',
        b"[]",
        b'"hooks"',
        b"not json {hooks}",
        b"",
        b'{"hooks": ',
    ],
)
def test_a_manifest_without_a_component_key_gives_no_finding(tmp_path: Path, data: bytes) -> None:
    root = make_tree(tmp_path, {"plugin.json": data})
    assert scan_tree(root, "plugin") == ()


def test_a_manifest_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'\xef\xbb\xbf{"hooks": {}}'})
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-005", "plugin.json", "plugin.json:hooks")
    ]


def test_a_key_with_any_value_counts(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"hooks": null, "lspServers": 0}'})
    assert [each.note for each in scan_tree(root, "plugin")] == [
        "plugin.json:hooks",
        "plugin.json:lspServers",
    ]


def test_both_manifests_of_a_plugin_are_read(tmp_path: Path) -> None:
    root = make_tree(
        tmp_path,
        {"plugin.json": b'{"hooks": {}}', ".claude-plugin/plugin.json": b'{"lspServers": {}}'},
    )
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-005", ".claude-plugin/plugin.json", "plugin.json:lspServers"),
        ("SCAN-AST-005", "plugin.json", "plugin.json:hooks"),
    ]


def test_a_manifest_deeper_in_the_tree_is_not_read(tmp_path: Path) -> None:
    root = make_tree(
        tmp_path, {"sub/plugin.json": b'{"hooks": {}}', "x/.claude-plugin/plugin.json": b"{}"}
    )
    assert scan_tree(root, "plugin") == ()


def test_a_manifest_that_is_a_known_bad_file_is_not_read(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": ZIP_HEAD})
    assert finding_keys(scan_tree(root, "plugin")) == [("SCAN-AST-002", "plugin.json", "zip")]


def test_a_manifest_that_cannot_be_scanned_is_reported_once(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"hooks": {}}\x00'})
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-004", "plugin.json", "contains_nul")
    ]


def test_a_manifest_the_classifier_would_not_scan_is_not_read(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"hooks": {}}'})
    found = scan_tree(root, "plugin", max_file_bytes=10)
    assert finding_keys(found) == [("SCAN-AST-004", "plugin.json", "file_too_large")]


def test_a_manifest_with_bytes_that_are_not_utf8_after_the_head_gives_none(tmp_path: Path) -> None:
    data = b'{"hooks": {}, "pad": "' + b"x" * 600 + b'\xff"}'
    root = make_tree(tmp_path, {"plugin.json": data})
    listing = list_tree(root)
    assert classes_of(listing)["plugin.json"].kind == "text"
    assert scan_tree(root, "plugin", listing=listing) == ()


def test_a_manifest_nested_too_deeply_to_parse_gives_none(tmp_path: Path) -> None:
    data = b"[" * 100_000 + b"]" * 100_000
    root = make_tree(tmp_path, {"plugin.json": data})
    listing = list_tree(root)
    assert classes_of(listing)["plugin.json"].kind == "text"
    assert scan_tree(root, "plugin", listing=listing) == ()
