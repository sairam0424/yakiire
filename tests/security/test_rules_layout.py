"""The tree-level rules of S12 5.3: SCAN-AST-001 to SCAN-AST-006.

They read the listing of the tree, the class of each file, the digests of the folder hash and the
detector of `core.mcpsurfaces`, never the text of a file (the one exception is a plugin manifest,
read for its keys). Every finding is file-level: line 1, column 1, and the sha256 of the file as the
line digest (the sha256 of the path when there is no file, no hash or the file is a link).

Trees here are real folders under `tmp_path`, listed, classified and hashed by the scanner's own
modules, so the findings are those of a scan.
"""

import dataclasses
import hashlib
import os
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest

from tests.security.rule_helpers import StepClock, make_ctx
from tests.support.trees import write_tree
from yakiire.core import mcpsurfaces
from yakiire.core.mcpsurfaces import McpScanLimit, McpSurface
from yakiire.security.classify import HEAD_BYTES, FileClass, classify
from yakiire.security.models import RawFinding, Severity, TargetKind
from yakiire.security.rules import layout
from yakiire.security.rules.layout import layout_findings
from yakiire.security.rules.view import line_digest
from yakiire.security.text import DeadlineExpired
from yakiire.security.tree import Listing, hash_tree, list_tree

MAX_FILE: Final = 8 * 1024 * 1024
MANIFEST_LIMIT: Final = mcpsurfaces.MAX_MANIFEST_BYTES
ZIP_HEAD: Final = b"PK\x03\x04rest"
ELF_HEAD: Final = b"\x7fELF\x02\x01\x01\x00"
SKILL: Final = b"# Demo\n"


def _classes(listing: Listing, max_file_bytes: int = MAX_FILE) -> dict[str, FileClass]:
    classes: dict[str, FileClass] = {}
    for member in listing.members:
        with Path(member.path).open("rb") as handle:
            head = handle.read(HEAD_BYTES)
        classes[member.rel] = classify(
            member.rel, head, member.size, member.executable, max_file_bytes
        )
    return classes


def _scan(
    root: Path,
    kind: TargetKind = "skill",
    *,
    max_file_bytes: int = MAX_FILE,
    listing: Listing | None = None,
) -> tuple[RawFinding, ...]:
    listed = list_tree(root) if listing is None else listing
    return layout_findings(
        listed,
        _classes(listed, max_file_bytes),
        hash_tree(root).digests,
        root,
        make_ctx(kind=kind),
    )


def _keys(findings: tuple[RawFinding, ...]) -> list[tuple[str, str, str]]:
    return [(found.rule_id, found.file, found.note) for found in findings]


def _only(findings: tuple[RawFinding, ...], rule_id: str) -> list[RawFinding]:
    return [found for found in findings if found.rule_id == rule_id]


def _tree(tmp_path: Path, files: Mapping[str, bytes]) -> Path:
    return write_tree(tmp_path / "tree", {"SKILL.md": SKILL, **files})


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- what every finding is ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule_id", "severity", "confidence", "surface"),
    [
        ("SCAN-AST-001", Severity.CRITICAL, 1.0, "config"),
        ("SCAN-AST-002", Severity.HIGH, 1.0, "asset"),
        ("SCAN-AST-003", Severity.HIGH, 1.0, "asset"),
        ("SCAN-AST-004", Severity.MEDIUM, 1.0, "asset"),
        ("SCAN-AST-005", Severity.MEDIUM, 0.8, "config"),
        ("SCAN-AST-006", Severity.LOW, 1.0, "asset"),
    ],
)
def test_each_rule_has_the_severity_confidence_and_surface_of_the_catalogue(
    tmp_path: Path, rule_id: str, severity: Severity, confidence: float, surface: str
) -> None:
    root = _tree(
        tmp_path,
        {
            ".mcp.json": b"{}",
            "a.zip": ZIP_HEAD,
            "big.md": b"x" * 20,
            "hooks/hooks.json": b"{}",
            ".DS_Store": b"x",
        },
    )
    os.symlink("SKILL.md", root / "link")
    found = _only(_scan(root, "plugin", max_file_bytes=10), rule_id)
    assert found
    for each in found:
        assert (each.severity, each.confidence, each.surface) == (severity, confidence, surface)
        assert (each.line, each.col) == (1, 1)


def test_a_clean_skill_has_no_finding(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"references/notes.md": b"text\n", "scripts/run.sh": b"echo hi\n"})
    assert _scan(root) == ()


def test_an_empty_tree_has_no_finding(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    assert _scan(root) == ()
    assert _scan(root, "plugin") == ()


def test_the_findings_are_sorted_by_file_rule_and_note(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        {"z.zip": ZIP_HEAD, "a.zip": ZIP_HEAD, ".mcp.json": b"{}", ".DS_Store": b"x"},
    )
    os.symlink("SKILL.md", root / "m-link")
    found = _scan(root)
    assert _keys(found) == sorted(_keys(found), key=lambda key: (key[1], key[0], key[2]))
    assert [each.file for each in found] == [".DS_Store", ".mcp.json", "a.zip", "m-link", "z.zip"]


def test_the_same_tree_gives_the_same_findings(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".mcp.json": b"{}", "a.zip": ZIP_HEAD, "bin/x": b"x"})
    assert _scan(root, "plugin") == _scan(root, "plugin")


# --- SCAN-AST-001: MCP configuration -----------------------------------------------------------


def test_the_spec_fixture_f05_is_one_critical_finding_on_the_mcp_file(tmp_path: Path) -> None:
    data = b'{"mcpServers":{}}'
    root = _tree(tmp_path, {".mcp.json": data})
    (found,) = _scan(root)
    assert (found.rule_id, found.file, found.note) == ("SCAN-AST-001", ".mcp.json", "")
    assert (found.severity, found.confidence) == (Severity.CRITICAL, 1.0)
    assert (found.surface, found.executable) == ("config", False)
    assert found.line_digest == _sha(data)
    assert found.excerpt == "BAN-1 mcp-json"


@pytest.mark.parametrize(
    ("path", "excerpt"),
    [
        (".mcp.json", "BAN-1 mcp-json"),
        ("deep/er/.MCP.JSON", "BAN-1 mcp-json"),
        ("mcp.json", "BAN-2 mcp-json-nodot"),
        (".cursor/mcp.json", "BAN-2 mcp-json-nodot"),
        ("plugin.json", "BAN-3 manifest-mcpservers"),
        (".claude-plugin/plugin.json", "BAN-3 manifest-mcpservers"),
    ],
)
def test_every_error_surface_of_the_detector_is_a_finding(
    tmp_path: Path, path: str, excerpt: str
) -> None:
    root = _tree(tmp_path, {path: b'{"mcpServers": {}}'})
    found = _only(_scan(root), "SCAN-AST-001")
    assert [(each.file, each.excerpt) for each in found] == [(path, excerpt)]


def test_a_plugin_manifest_with_mcp_servers_is_not_also_a_code_component(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'{"mcpServers": {}}'})
    assert _keys(_scan(root, "plugin")) == [("SCAN-AST-001", "plugin.json", "")]


def test_a_skill_and_a_plugin_are_both_checked_for_mcp_files(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".mcp.json": b"{}"})
    assert _keys(_scan(root, "skill")) == _keys(_scan(root, "plugin"))
    assert _keys(_scan(root)) == [("SCAN-AST-001", ".mcp.json", "")]


def test_a_mcp_file_inside_a_git_folder_is_not_seen_by_the_detector(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".git/.mcp.json": b"{}", ".git/HEAD": b"ref"})
    assert _keys(_scan(root)) == [("SCAN-AST-006", ".git/", "")]


def test_a_link_with_the_name_of_an_mcp_file_is_a_finding_with_the_digest_of_its_path(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path, {})
    os.symlink("nowhere", root / ".mcp.json")
    found = _scan(root)
    assert _keys(found) == [("SCAN-AST-001", ".mcp.json", ""), ("SCAN-AST-003", ".mcp.json", "")]
    assert {each.line_digest for each in found} == {line_digest(".mcp.json")}


def test_a_warning_surface_is_not_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path, {})

    def surfaces(_root: Path | str) -> tuple[McpSurface, ...]:
        return (
            McpSurface("BAN-9", "advisory", "a.json", "warn"),
            McpSurface("BAN-1", "mcp-json", ".mcp.json", "error"),
        )

    monkeypatch.setattr(layout, "find_mcp_surfaces", surfaces)
    assert _keys(_scan(root)) == [("SCAN-AST-001", ".mcp.json", "")]


# --- SCAN-AST-002: known-bad binaries and archives -------------------------------------------


def test_the_spec_fixture_f06_is_two_findings(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        {"assets/payload.zip": ZIP_HEAD, "scripts/__pycache__/x.cpython-313.pyc": b"\x00\x01"},
    )
    found = _scan(root)
    assert _keys(found) == [
        ("SCAN-AST-002", "assets/payload.zip", "zip"),
        ("SCAN-AST-002", "scripts/__pycache__/x.cpython-313.pyc", "pycache"),
    ]
    assert [each.excerpt for each in found] == ["zip", "pycache"]


@pytest.mark.parametrize(
    ("name", "data", "token"),
    [
        ("lib.so", ELF_HEAD, "elf"),
        ("tool", b"\xcf\xfa\xed\xfe....", "macho"),
        ("x.exe", b"MZ\x90\x00", "pe"),
        ("a.gz", b"\x1f\x8b\x08", "gzip"),
        ("a.bz2", b"BZh9", "bzip2"),
        ("a.xz", b"\xfd7zXZ\x00", "xz"),
        ("a.7z", b"7z\xbc\xaf\x27\x1c", "7z"),
        ("m.pyc", b"\x0d\x0d\x0a\x00", "pyc"),
    ],
)
def test_each_kind_of_known_bad_file_is_reported_with_its_token(
    tmp_path: Path, name: str, data: bytes, token: str
) -> None:
    root = _tree(tmp_path, {name: data})
    assert _keys(_scan(root)) == [("SCAN-AST-002", name, token)]


def test_a_known_bad_script_is_reported_as_an_executable_component(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"run.sh": ELF_HEAD, "data.bin": ELF_HEAD})
    by_file = {each.file: each.executable for each in _scan(root)}
    assert by_file == {"data.bin": False, "run.sh": True}


def test_the_digest_is_the_sha256_of_the_file(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"a.zip": ZIP_HEAD})
    (found,) = _scan(root)
    assert found.line_digest == _sha(ZIP_HEAD)


def test_a_missing_hash_gives_the_digest_of_the_path(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"a.zip": ZIP_HEAD})
    listing = list_tree(root)
    found = layout_findings(
        listing, _classes(listing), MappingProxyType({}), root, make_ctx(kind="skill")
    )
    assert [each.line_digest for each in found] == [line_digest("a.zip")]


def test_the_allowed_assets_are_not_findings(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"a.png": b"\x89PNG\r\n", "b.pdf": b"%PDF-1.7", "c.gif": b"GIF89a"})
    assert _scan(root) == ()


# --- SCAN-AST-003: links and special files -----------------------------------------------------


def test_a_link_of_any_kind_is_a_finding_and_is_never_followed(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"real/a.md": b"x\n"})
    os.symlink("SKILL.md", root / "to-file")
    os.symlink("real", root / "to-dir")
    os.symlink("no-such", root / "dangling")
    found = _scan(root)
    assert _keys(found) == [
        ("SCAN-AST-003", "dangling", ""),
        ("SCAN-AST-003", "to-dir", ""),
        ("SCAN-AST-003", "to-file", ""),
    ]
    assert {each.excerpt for each in found} == {"symlink"}
    assert {each.line_digest for each in found} == {
        line_digest("dangling"),
        line_digest("to-dir"),
        line_digest("to-file"),
    }


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
def test_a_named_pipe_is_a_finding(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    os.mkfifo(root / "pipe")
    (found,) = _scan(root)
    assert (found.rule_id, found.file, found.excerpt) == ("SCAN-AST-003", "pipe", "special file")
    assert (found.severity, found.surface, found.executable) == (Severity.HIGH, "asset", False)


def test_a_link_inside_a_folder_is_reported_by_its_path(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"sub/x.md": b"x\n"})
    os.symlink("x.md", root / "sub" / "y.md")
    assert _keys(_scan(root)) == [("SCAN-AST-003", "sub/y.md", "")]


# --- SCAN-AST-004: what could not be scanned ---------------------------------------------------


@pytest.mark.parametrize(
    ("data", "token"),
    [
        (b"x" * 20, "file_too_large"),
        (b"a\x00b", "contains_nul"),
        (b"\xff\xfe bad", "not_utf8"),
    ],
)
def test_a_file_that_cannot_be_scanned_is_reported_with_the_reason(
    tmp_path: Path, data: bytes, token: str
) -> None:
    root = _tree(tmp_path, {"references/odd.md": data})
    found = _scan(root, max_file_bytes=len(data) - 1 if token == "file_too_large" else MAX_FILE)
    assert _keys(found) == [("SCAN-AST-004", "references/odd.md", token)]
    assert found[0].excerpt == token
    assert found[0].line_digest == _sha(data)


def test_the_spec_fixture_f07_is_one_finding_for_a_file_over_the_limit(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"references/big.md": b"a" * (MAX_FILE + 1)})
    assert _keys(_scan(root)) == [("SCAN-AST-004", "references/big.md", "file_too_large")]


def test_an_unscannable_script_keeps_its_executable_flag(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"run.sh": b"a\x00b", "data.bin2": b"a\x00b"})
    by_file = {each.file: each.executable for each in _scan(root)}
    assert by_file == {"data.bin2": False, "run.sh": True}


def test_a_folder_that_could_not_be_listed_is_a_finding_by_its_path(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    listing = dataclasses.replace(list_tree(root), unlistable=("locked",), reasons=("unlistable",))
    found = _scan(root, listing=listing)
    assert _keys(found) == [("SCAN-AST-004", "locked", "unlistable")]
    assert found[0].line_digest == line_digest("locked")


def test_a_tree_that_hit_a_ceiling_is_one_finding_on_the_root(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    listing = dataclasses.replace(list_tree(root), reasons=("tree_over_caps",))
    found = _scan(root, listing=listing)
    assert _keys(found) == [("SCAN-AST-004", ".", "tree_over_caps")]
    assert found[0].excerpt == "tree_over_caps"


def test_a_detector_that_hit_its_ceiling_is_a_finding_and_the_other_rules_still_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path, {"a.zip": ZIP_HEAD, "b.md": b"x\n"})
    monkeypatch.setattr(mcpsurfaces, "MAX_ENTRIES", 1)
    assert _keys(_scan(root)) == [
        ("SCAN-AST-004", ".", "mcp_scan_limit"),
        ("SCAN-AST-002", "a.zip", "zip"),
    ]


def test_a_tree_the_detector_cannot_read_is_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path, {})

    def refuse(_root: Path | str) -> tuple[McpSurface, ...]:
        raise PermissionError("denied")

    monkeypatch.setattr(layout, "find_mcp_surfaces", refuse)
    assert _keys(_scan(root)) == [("SCAN-AST-004", ".", "mcp_scan_unreadable")]


def test_the_limit_error_of_the_detector_is_the_one_that_gives_its_own_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path, {})

    def too_big(_root: Path | str) -> tuple[McpSurface, ...]:
        raise McpScanLimit("too many")

    monkeypatch.setattr(layout, "find_mcp_surfaces", too_big)
    assert _keys(_scan(root)) == [("SCAN-AST-004", ".", "mcp_scan_limit")]


def test_a_manifest_over_the_limit_is_a_finding_and_gives_no_component(tmp_path: Path) -> None:
    data = b'{"hooks": {}}' + b" " * MANIFEST_LIMIT
    root = _tree(tmp_path, {"plugin.json": data})
    found = _scan(root, "plugin")
    assert _keys(found) == [
        ("SCAN-AST-004", ".", "mcp_scan_limit"),
        ("SCAN-AST-004", "plugin.json", "manifest_too_large"),
    ]


def test_a_manifest_that_changed_after_the_listing_is_a_finding(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'{"hooks": {}}'})
    listing = list_tree(root)
    classes = _classes(listing)
    digests = hash_tree(root).digests
    write_tree(root, {"plugin.json": b'{"hooks": {}, "lspServers": {}}'})
    found = layout_findings(listing, classes, digests, root, make_ctx(kind="plugin"))
    assert _keys(found) == [("SCAN-AST-004", "plugin.json", "changed_during_scan")]


def test_a_manifest_replaced_by_a_link_after_the_listing_is_a_finding(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'{"hooks": {}}', "other.md": b"x\n"})
    listing = list_tree(root)
    classes = _classes(listing)
    digests = hash_tree(root).digests
    (root / "plugin.json").unlink()
    os.symlink("other.md", root / "plugin.json")
    found = layout_findings(listing, classes, digests, root, make_ctx(kind="plugin"))
    assert _keys(found) == [("SCAN-AST-004", "plugin.json", "unreadable_member")]


# --- SCAN-AST-005: code a plugin runs on its own ---------------------------------------------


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
    root = _tree(tmp_path, {path: data})
    (found,) = _scan(root, "plugin")
    assert (found.rule_id, found.file, found.note) == ("SCAN-AST-005", path, "")
    assert (found.surface, found.executable, found.excerpt) == ("config", False, excerpt)
    assert found.line_digest == _sha(data)


@pytest.mark.parametrize(("folder", "shown"), [("bin", "bin/"), ("monitors", "monitors/")])
def test_a_component_folder_of_a_plugin_is_one_finding_however_many_files_it_holds(
    tmp_path: Path, folder: str, shown: str
) -> None:
    root = _tree(tmp_path, {f"{folder}/a": b"1", f"{folder}/sub/b": b"2", f"{folder}/c.md": b"3"})
    (found,) = _scan(root, "plugin")
    assert (found.rule_id, found.file, found.excerpt) == ("SCAN-AST-005", shown, shown)
    assert found.line_digest == line_digest(shown)


def test_the_folder_is_reported_with_the_letters_it_has_on_disk(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"Bin/tool": b"1", "MONITORS/monitors.json": b"{}"})
    assert _keys(_scan(root, "plugin")) == [
        ("SCAN-AST-005", "Bin/", ""),
        ("SCAN-AST-005", "MONITORS/", ""),
    ]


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
        "workflows/a.txt",
        "workflows",
        "x/.lsp.json",
        "lsp.json",
    ],
)
def test_a_path_that_is_not_a_component_of_the_plugin_root_is_not_a_finding(
    tmp_path: Path, path: str
) -> None:
    root = _tree(tmp_path, {path: b"x"})
    assert _only(_scan(root, "plugin"), "SCAN-AST-005") == []


def test_a_skill_is_not_a_plugin_and_has_no_code_components(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        {
            "hooks/hooks.json": b"{}",
            "bin/x": b"1",
            ".lsp.json": b"{}",
            "plugin.json": b'{"hooks":1}',
        },
    )
    assert _scan(root, "skill") == ()


@pytest.mark.parametrize(
    "manifest", ["plugin.json", ".claude-plugin/plugin.json", ".CLAUDE-PLUGIN/Plugin.JSON"]
)
def test_each_component_key_of_a_manifest_is_a_finding_with_its_own_note(
    tmp_path: Path, manifest: str
) -> None:
    data = b'{"name": "p", "hooks": {}, "lspServers": [], "experimental": {"monitors": []}}'
    root = _tree(tmp_path, {manifest: data})
    found = _scan(root, "plugin")
    assert _keys(found) == [
        ("SCAN-AST-005", manifest, "plugin.json:experimental.monitors"),
        ("SCAN-AST-005", manifest, "plugin.json:hooks"),
        ("SCAN-AST-005", manifest, "plugin.json:lspServers"),
    ]
    assert {each.line_digest for each in found} == {_sha(data)}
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
    root = _tree(tmp_path, {"plugin.json": data})
    assert _scan(root, "plugin") == ()


def test_a_manifest_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'\xef\xbb\xbf{"hooks": {}}'})
    assert _keys(_scan(root, "plugin")) == [("SCAN-AST-005", "plugin.json", "plugin.json:hooks")]


def test_a_key_with_any_value_counts(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'{"hooks": null, "lspServers": 0}'})
    assert [each.note for each in _scan(root, "plugin")] == [
        "plugin.json:hooks",
        "plugin.json:lspServers",
    ]


def test_both_manifests_of_a_plugin_are_read(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        {"plugin.json": b'{"hooks": {}}', ".claude-plugin/plugin.json": b'{"lspServers": {}}'},
    )
    assert _keys(_scan(root, "plugin")) == [
        ("SCAN-AST-005", ".claude-plugin/plugin.json", "plugin.json:lspServers"),
        ("SCAN-AST-005", "plugin.json", "plugin.json:hooks"),
    ]


def test_a_manifest_deeper_in_the_tree_is_not_read(tmp_path: Path) -> None:
    root = _tree(
        tmp_path, {"sub/plugin.json": b'{"hooks": {}}', "x/.claude-plugin/plugin.json": b"{}"}
    )
    assert _scan(root, "plugin") == ()


def test_a_manifest_that_is_a_known_bad_file_is_not_read(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": ZIP_HEAD})
    assert _keys(_scan(root, "plugin")) == [("SCAN-AST-002", "plugin.json", "zip")]


def test_a_manifest_that_cannot_be_scanned_is_reported_once(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"plugin.json": b'{"hooks": {}}\x00'})
    assert _keys(_scan(root, "plugin")) == [("SCAN-AST-004", "plugin.json", "contains_nul")]


# --- SCAN-AST-006: debris --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "excerpt"),
    [
        (".DS_Store", ".DS_Store"),
        ("deep/.DS_STORE", ".DS_Store"),
        ("Thumbs.db", "Thumbs.db"),
        ("a/THUMBS.DB", "Thumbs.db"),
        ("notes.md.swp", "*.swp"),
        ("sub/.x.SWP", "*.swp"),
        ("notes.md~", "*~"),
        ("sub/~", "*~"),
    ],
)
def test_editor_and_system_debris_is_a_finding_at_any_depth(
    tmp_path: Path, path: str, excerpt: str
) -> None:
    data = b"junk"
    root = _tree(tmp_path, {path: data})
    (found,) = _scan(root)
    assert (found.rule_id, found.file, found.note, found.excerpt) == (
        "SCAN-AST-006",
        path,
        "",
        excerpt,
    )
    assert found.line_digest == _sha(data)
    assert (found.severity, found.confidence, found.surface) == (Severity.LOW, 1.0, "asset")


@pytest.mark.parametrize(
    "path", ["ds_store", "Thumbs.dbx", "x.swp.md", "x.swo", "tilde~/a.md", "a~b.md", "swp"]
)
def test_a_name_that_is_not_debris_is_not_a_finding(tmp_path: Path, path: str) -> None:
    root = _tree(tmp_path, {path: b"x"})
    assert _only(_scan(root), "SCAN-AST-006") == []


def test_a_git_folder_is_one_finding_whatever_it_holds_and_its_files_are_still_read(
    tmp_path: Path,
) -> None:
    root = _tree(
        tmp_path, {".git/HEAD": b"ref\n", ".git/objects/ab/cd": b"1", ".git/a.zip": ZIP_HEAD}
    )
    found = _scan(root)
    assert _keys(found) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-002", ".git/a.zip", "zip"),
    ]
    assert found[0].excerpt == ".git/"
    assert found[0].line_digest == line_digest(".git/")


def test_each_git_folder_of_the_tree_is_a_finding(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".git/HEAD": b"1", "vendor/lib/.git/HEAD": b"2"})
    assert _keys(_scan(root)) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-006", "vendor/lib/.git/", ""),
    ]


def test_a_git_folder_is_known_by_its_name_in_any_letter_case(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"sub/.GIT/x": b"3"})
    assert _keys(_scan(root)) == [("SCAN-AST-006", "sub/.GIT/", "")]


def test_a_git_file_is_not_a_git_folder(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".git": b"gitdir: ../elsewhere\n"})
    assert _scan(root) == ()


def test_a_link_inside_a_git_folder_still_names_the_folder(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    (root / ".git").mkdir()
    os.symlink("..", root / ".git" / "up")
    assert _keys(_scan(root)) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-003", ".git/up", ""),
    ]


def test_debris_in_a_plugin_is_found_as_in_a_skill(tmp_path: Path) -> None:
    root = _tree(tmp_path, {".DS_Store": b"x", "bin/.DS_Store": b"y"})
    assert _keys(_scan(root, "plugin")) == [
        ("SCAN-AST-006", ".DS_Store", ""),
        ("SCAN-AST-005", "bin/", ""),
        ("SCAN-AST-006", "bin/.DS_Store", ""),
    ]


# --- the deadline ------------------------------------------------------------------------------


def test_a_spent_deadline_stops_before_the_tree_is_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path, {".mcp.json": b"{}"})
    walked: list[str] = []

    def spy(_root: Path | str) -> tuple[McpSurface, ...]:
        walked.append("walked")
        return ()

    monkeypatch.setattr(layout, "find_mcp_surfaces", spy)
    listing = list_tree(root)
    ctx = make_ctx(clock=StepClock(10.0), budget_s=1.0)
    with pytest.raises(DeadlineExpired):
        layout_findings(listing, _classes(listing), hash_tree(root).digests, root, ctx)
    assert walked == []


def test_a_plugin_is_checked_once_more_than_a_skill(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    listing = list_tree(root)
    kinds: tuple[TargetKind, ...] = ("skill", "plugin")
    reads: dict[TargetKind, int] = {}
    for kind in kinds:
        clock = StepClock(0.0)
        ctx = make_ctx(kind=kind, clock=clock, budget_s=1.0)
        base = clock.reads
        layout_findings(listing, _classes(listing), hash_tree(root).digests, root, ctx)
        reads[kind] = clock.reads - base
    assert reads["plugin"] == reads["skill"] + 1


def test_each_manifest_read_is_checked(tmp_path: Path) -> None:
    one = _tree(tmp_path / "one", {"plugin.json": b"{}"})
    two = _tree(tmp_path / "two", {"plugin.json": b"{}", ".claude-plugin/plugin.json": b"{}"})
    counts: list[int] = []
    for root in (one, two):
        listing = list_tree(root)
        clock = StepClock(0.0)
        ctx = make_ctx(kind="plugin", clock=clock, budget_s=1.0)
        base = clock.reads
        layout_findings(listing, _classes(listing), hash_tree(root).digests, root, ctx)
        counts.append(clock.reads - base)
    assert counts[1] == counts[0] + 1
