"""The tree-level rules of S12 5.3: SCAN-AST-001 to SCAN-AST-006.

They read the listing of the tree, the class of each file, the digests of the folder hash and the
detector of `core.mcpsurfaces`, never the text of a file (the one exception is a plugin manifest,
read for its keys). Every finding is file-level: line 1, column 1, and the sha256 of the file as the
line digest (the sha256 of the path when there is no file, no hash or the file is a link).

Trees here are real folders under `tmp_path`, listed, classified and hashed by the scanner's own
modules, so the findings are those of a scan.
"""

import dataclasses
import os
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

import pytest

from tests.security.layout_helpers import (
    ELF_HEAD,
    MANIFEST_LIMIT,
    MAX_FILE,
    ZIP_HEAD,
    classes_of,
    finding_keys,
    make_tree,
    only_rule,
    scan_tree,
    sha_of,
)
from tests.security.rule_helpers import StepClock, make_ctx
from tests.support.trees import write_tree
from yakiire.core import mcpsurfaces
from yakiire.core.mcpsurfaces import McpScanLimit, McpSurface
from yakiire.security.classify import FileClass
from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity, TargetKind
from yakiire.security.rules import layout
from yakiire.security.rules.layout import layout_findings
from yakiire.security.rules.view import line_digest
from yakiire.security.text import DeadlineExpired
from yakiire.security.tree import Listing, Member, hash_tree, list_tree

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
    root = make_tree(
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
    found = only_rule(scan_tree(root, "plugin", max_file_bytes=10), rule_id)
    assert found
    for each in found:
        assert (each.severity, each.confidence, each.surface) == (severity, confidence, surface)
        assert (each.line, each.col) == (1, 1)


def test_a_clean_skill_has_no_finding(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"references/notes.md": b"text\n", "scripts/run.sh": b"echo hi\n"})
    assert scan_tree(root) == ()


def test_an_empty_tree_has_no_finding(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    assert scan_tree(root) == ()
    assert scan_tree(root, "plugin") == ()


def test_the_findings_are_sorted_by_file_rule_and_note(tmp_path: Path) -> None:
    root = make_tree(
        tmp_path,
        {"z.zip": ZIP_HEAD, "a.zip": ZIP_HEAD, ".mcp.json": b"{}", ".DS_Store": b"x"},
    )
    os.symlink("SKILL.md", root / "m-link")
    found = scan_tree(root)
    assert finding_keys(found) == sorted(
        finding_keys(found), key=lambda key: (key[1], key[0], key[2])
    )
    assert [each.file for each in found] == [".DS_Store", ".mcp.json", "a.zip", "m-link", "z.zip"]


def test_the_same_tree_gives_the_same_findings(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".mcp.json": b"{}", "a.zip": ZIP_HEAD, "bin/x": b"x"})
    assert scan_tree(root, "plugin") == scan_tree(root, "plugin")


# --- SCAN-AST-001: MCP configuration -----------------------------------------------------------


def test_the_spec_fixture_f05_is_one_critical_finding_on_the_mcp_file(tmp_path: Path) -> None:
    data = b'{"mcpServers":{}}'
    root = make_tree(tmp_path, {".mcp.json": data})
    (found,) = scan_tree(root)
    assert (found.rule_id, found.file, found.note) == ("SCAN-AST-001", ".mcp.json", "")
    assert (found.severity, found.confidence) == (Severity.CRITICAL, 1.0)
    assert (found.surface, found.executable) == ("config", False)
    assert found.line_digest == sha_of(data)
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
    root = make_tree(tmp_path, {path: b'{"mcpServers": {}}'})
    found = only_rule(scan_tree(root), "SCAN-AST-001")
    assert [(each.file, each.excerpt) for each in found] == [(path, excerpt)]


def test_a_plugin_manifest_with_mcp_servers_is_not_also_a_code_component(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"mcpServers": {}}'})
    assert finding_keys(scan_tree(root, "plugin")) == [("SCAN-AST-001", "plugin.json", "")]


def test_a_skill_and_a_plugin_are_both_checked_for_mcp_files(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".mcp.json": b"{}"})
    assert finding_keys(scan_tree(root, "skill")) == finding_keys(scan_tree(root, "plugin"))
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-001", ".mcp.json", "")]


def test_a_mcp_file_inside_a_git_folder_is_not_seen_by_the_detector(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".git/.mcp.json": b"{}", ".git/HEAD": b"ref"})
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-006", ".git/", "")]


def test_a_link_with_the_name_of_an_mcp_file_is_a_finding_with_the_digest_of_its_path(
    tmp_path: Path,
) -> None:
    root = make_tree(tmp_path, {})
    os.symlink("nowhere", root / ".mcp.json")
    found = scan_tree(root)
    assert finding_keys(found) == [
        ("SCAN-AST-001", ".mcp.json", ""),
        ("SCAN-AST-003", ".mcp.json", ""),
    ]
    assert {each.line_digest for each in found} == {line_digest(".mcp.json")}


def test_a_warning_surface_is_not_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_tree(tmp_path, {})

    def surfaces(_root: Path | str) -> tuple[McpSurface, ...]:
        return (
            McpSurface("BAN-9", "advisory", "a.json", "warn"),
            McpSurface("BAN-1", "mcp-json", ".mcp.json", "error"),
        )

    monkeypatch.setattr(layout, "find_mcp_surfaces", surfaces)
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-001", ".mcp.json", "")]


# --- SCAN-AST-002: known-bad binaries and archives -------------------------------------------


def test_the_spec_fixture_f06_is_two_findings(tmp_path: Path) -> None:
    root = make_tree(
        tmp_path,
        {"assets/payload.zip": ZIP_HEAD, "scripts/__pycache__/x.cpython-313.pyc": b"\x00\x01"},
    )
    found = scan_tree(root)
    assert finding_keys(found) == [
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
    root = make_tree(tmp_path, {name: data})
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-002", name, token)]


def test_a_known_bad_script_is_reported_as_an_executable_component(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"run.sh": ELF_HEAD, "data.bin": ELF_HEAD})
    by_file = {each.file: each.executable for each in scan_tree(root)}
    assert by_file == {"data.bin": False, "run.sh": True}


def test_the_digest_is_the_sha256_of_the_file(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"a.zip": ZIP_HEAD})
    (found,) = scan_tree(root)
    assert found.line_digest == sha_of(ZIP_HEAD)


def test_a_missing_hash_gives_the_digest_of_the_path(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"a.zip": ZIP_HEAD})
    listing = list_tree(root)
    found = layout_findings(
        listing, classes_of(listing), MappingProxyType({}), root, make_ctx(kind="skill")
    )
    assert [each.line_digest for each in found] == [line_digest("a.zip")]


def test_the_allowed_assets_are_not_findings(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"a.png": b"\x89PNG\r\n", "b.pdf": b"%PDF-1.7", "c.gif": b"GIF89a"})
    assert scan_tree(root) == ()


# --- SCAN-AST-003: links and special files -----------------------------------------------------


def test_a_link_of_any_kind_is_a_finding_and_is_never_followed(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"real/a.md": b"x\n"})
    os.symlink("SKILL.md", root / "to-file")
    os.symlink("real", root / "to-dir")
    os.symlink("no-such", root / "dangling")
    found = scan_tree(root)
    assert finding_keys(found) == [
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
    root = make_tree(tmp_path, {})
    os.mkfifo(root / "pipe")
    (found,) = scan_tree(root)
    assert (found.rule_id, found.file, found.excerpt) == ("SCAN-AST-003", "pipe", "special file")
    assert (found.severity, found.surface, found.executable) == (Severity.HIGH, "asset", False)


def test_a_link_inside_a_folder_is_reported_by_its_path(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"sub/x.md": b"x\n"})
    os.symlink("x.md", root / "sub" / "y.md")
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-003", "sub/y.md", "")]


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
    root = make_tree(tmp_path, {"references/odd.md": data})
    found = scan_tree(root, max_file_bytes=len(data) - 1 if token == "file_too_large" else MAX_FILE)
    assert finding_keys(found) == [("SCAN-AST-004", "references/odd.md", token)]
    assert found[0].excerpt == token
    assert found[0].line_digest == sha_of(data)


def test_the_spec_fixture_f07_is_one_finding_for_a_file_over_the_limit(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"references/big.md": b"a" * (MAX_FILE + 1)})
    assert finding_keys(scan_tree(root)) == [
        ("SCAN-AST-004", "references/big.md", "file_too_large")
    ]


def test_an_unscannable_script_keeps_its_executable_flag(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"run.sh": b"a\x00b", "data.bin2": b"a\x00b"})
    by_file = {each.file: each.executable for each in scan_tree(root)}
    assert by_file == {"data.bin2": False, "run.sh": True}


def test_a_folder_that_could_not_be_listed_is_a_finding_by_its_path(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {})
    listing = dataclasses.replace(list_tree(root), unlistable=("locked",), reasons=("unlistable",))
    found = scan_tree(root, listing=listing)
    assert finding_keys(found) == [("SCAN-AST-004", "locked", "unlistable")]
    assert found[0].line_digest == line_digest("locked")


def test_a_tree_that_hit_a_ceiling_is_one_finding_on_the_root(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {})
    listing = dataclasses.replace(list_tree(root), reasons=("tree_over_caps",))
    found = scan_tree(root, listing=listing)
    assert finding_keys(found) == [("SCAN-AST-004", ".", "tree_over_caps")]
    assert found[0].excerpt == "tree_over_caps"


def test_a_detector_that_hit_its_ceiling_is_a_finding_and_the_other_rules_still_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_tree(tmp_path, {"a.zip": ZIP_HEAD, "b.md": b"x\n"})
    monkeypatch.setattr(mcpsurfaces, "MAX_ENTRIES", 1)
    assert finding_keys(scan_tree(root)) == [
        ("SCAN-AST-004", ".", "mcp_scan_limit"),
        ("SCAN-AST-002", "a.zip", "zip"),
    ]


def test_a_tree_the_detector_cannot_read_is_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_tree(tmp_path, {})

    def refuse(_root: Path | str) -> tuple[McpSurface, ...]:
        raise PermissionError("denied")

    monkeypatch.setattr(layout, "find_mcp_surfaces", refuse)
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-004", ".", "mcp_scan_unreadable")]


def test_the_limit_error_of_the_detector_is_the_one_that_gives_its_own_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_tree(tmp_path, {})

    def too_big(_root: Path | str) -> tuple[McpSurface, ...]:
        raise McpScanLimit("too many")

    monkeypatch.setattr(layout, "find_mcp_surfaces", too_big)
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-004", ".", "mcp_scan_limit")]


def test_a_manifest_over_the_limit_is_a_finding_and_gives_no_component(tmp_path: Path) -> None:
    data = b'{"hooks": {}}' + b" " * MANIFEST_LIMIT
    root = make_tree(tmp_path, {"plugin.json": data})
    found = scan_tree(root, "plugin")
    assert finding_keys(found) == [
        ("SCAN-AST-004", ".", "mcp_scan_limit"),
        ("SCAN-AST-004", "plugin.json", "manifest_too_large"),
    ]


def test_a_manifest_that_changed_after_the_listing_is_a_finding(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"hooks": {}}'})
    listing = list_tree(root)
    classes = classes_of(listing)
    digests = hash_tree(root).digests
    write_tree(root, {"plugin.json": b'{"hooks": {}, "lspServers": {}}'})
    found = layout_findings(listing, classes, digests, root, make_ctx(kind="plugin"))
    assert finding_keys(found) == [("SCAN-AST-004", "plugin.json", "changed_during_scan")]


def test_a_manifest_replaced_by_a_link_after_the_listing_is_a_finding(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"plugin.json": b'{"hooks": {}}', "other.md": b"x\n"})
    listing = list_tree(root)
    classes = classes_of(listing)
    digests = hash_tree(root).digests
    (root / "plugin.json").unlink()
    os.symlink("other.md", root / "plugin.json")
    found = layout_findings(listing, classes, digests, root, make_ctx(kind="plugin"))
    assert finding_keys(found) == [("SCAN-AST-004", "plugin.json", "unreadable_member")]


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
    root = make_tree(tmp_path, {path: data})
    (found,) = scan_tree(root)
    assert (found.rule_id, found.file, found.note, found.excerpt) == (
        "SCAN-AST-006",
        path,
        "",
        excerpt,
    )
    assert found.line_digest == sha_of(data)
    assert (found.severity, found.confidence, found.surface) == (Severity.LOW, 1.0, "asset")


@pytest.mark.parametrize(
    "path", ["ds_store", "Thumbs.dbx", "x.swp.md", "x.swo", "tilde~/a.md", "a~b.md", "swp"]
)
def test_a_name_that_is_not_debris_is_not_a_finding(tmp_path: Path, path: str) -> None:
    root = make_tree(tmp_path, {path: b"x"})
    assert only_rule(scan_tree(root), "SCAN-AST-006") == []


def test_a_git_folder_is_one_finding_whatever_it_holds_and_its_files_are_still_read(
    tmp_path: Path,
) -> None:
    root = make_tree(
        tmp_path, {".git/HEAD": b"ref\n", ".git/objects/ab/cd": b"1", ".git/a.zip": ZIP_HEAD}
    )
    found = scan_tree(root)
    assert finding_keys(found) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-002", ".git/a.zip", "zip"),
    ]
    assert found[0].excerpt == ".git/"
    assert found[0].line_digest == line_digest(".git/")


def test_each_git_folder_of_the_tree_is_a_finding(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".git/HEAD": b"1", "vendor/lib/.git/HEAD": b"2"})
    assert finding_keys(scan_tree(root)) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-006", "vendor/lib/.git/", ""),
    ]


def test_a_git_folder_is_known_by_its_name_in_any_letter_case(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {"sub/.GIT/x": b"3"})
    assert finding_keys(scan_tree(root)) == [("SCAN-AST-006", "sub/.GIT/", "")]


def test_a_git_file_is_not_a_git_folder(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".git": b"gitdir: ../elsewhere\n"})
    assert scan_tree(root) == ()


def test_a_link_inside_a_git_folder_still_names_the_folder(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {})
    (root / ".git").mkdir()
    os.symlink("..", root / ".git" / "up")
    assert finding_keys(scan_tree(root)) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-003", ".git/up", ""),
    ]


def test_debris_in_a_plugin_is_found_as_in_a_skill(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {".DS_Store": b"x", "bin/.DS_Store": b"y"})
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-006", ".DS_Store", ""),
        ("SCAN-AST-005", "bin/", ""),
        ("SCAN-AST-006", "bin/.DS_Store", ""),
    ]


# --- the deadline ------------------------------------------------------------------------------


def test_a_spent_deadline_stops_before_the_tree_is_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_tree(tmp_path, {".mcp.json": b"{}"})
    walked: list[str] = []

    def spy(_root: Path | str) -> tuple[McpSurface, ...]:
        walked.append("walked")
        return ()

    monkeypatch.setattr(layout, "find_mcp_surfaces", spy)
    listing = list_tree(root)
    ctx = make_ctx(clock=StepClock(10.0), budget_s=1.0)
    with pytest.raises(DeadlineExpired):
        layout_findings(listing, classes_of(listing), hash_tree(root).digests, root, ctx)
    assert walked == []


def test_a_plugin_is_checked_once_more_than_a_skill(tmp_path: Path) -> None:
    root = make_tree(tmp_path, {})
    listing = list_tree(root)
    kinds: tuple[TargetKind, ...] = ("skill", "plugin")
    reads: dict[TargetKind, int] = {}
    for kind in kinds:
        clock = StepClock(0.0)
        ctx = make_ctx(kind=kind, clock=clock, budget_s=1.0)
        base = clock.reads
        layout_findings(listing, classes_of(listing), hash_tree(root).digests, root, ctx)
        reads[kind] = clock.reads - base
    assert reads["plugin"] == reads["skill"] + 1


def test_each_manifest_read_is_checked(tmp_path: Path) -> None:
    one = make_tree(tmp_path / "one", {"plugin.json": b"{}"})
    two = make_tree(tmp_path / "two", {"plugin.json": b"{}", ".claude-plugin/plugin.json": b"{}"})
    counts: list[int] = []
    for root in (one, two):
        listing = list_tree(root)
        clock = StepClock(0.0)
        ctx = make_ctx(kind="plugin", clock=clock, budget_s=1.0)
        base = clock.reads
        layout_findings(listing, classes_of(listing), hash_tree(root).digests, root, ctx)
        counts.append(clock.reads - base)
    assert counts[1] == counts[0] + 1


# --- listings and classes that no real tree gives cheaply ---------------------------------------


def _listing(
    members: tuple[Member, ...] = (),
    *,
    symlinks: tuple[str, ...] = (),
    special: tuple[str, ...] = (),
    unlistable: tuple[str, ...] = (),
) -> Listing:
    return Listing(members, symlinks, special, unlistable, ())


def _synthetic(
    tmp_path: Path,
    listing: Listing,
    kind: TargetKind = "plugin",
    classes: Mapping[str, FileClass] | None = None,
) -> tuple[RawFinding, ...]:
    root = tmp_path / "empty"
    root.mkdir(exist_ok=True)
    return layout_findings(listing, classes or {}, {}, root, make_ctx(kind=kind))


def test_a_pass_returns_at_most_the_findings_cap(tmp_path: Path) -> None:
    members = tuple(
        Member(f"d/{index}/.DS_Store", "/nowhere", 0, 0, False) for index in range(MAX_FINDINGS + 5)
    )
    assert len(_synthetic(tmp_path, _listing(members))) == MAX_FINDINGS


def test_a_class_without_a_token_is_reported_by_its_kind(tmp_path: Path) -> None:
    classes = {
        "a.bin": FileClass("unscannable", "asset", False, None),
        "b.bin": FileClass("asset_bad", "asset", True, None),
    }
    found = _synthetic(tmp_path, _listing(), classes=classes)
    assert [(each.rule_id, each.file, each.note, each.executable) for each in found] == [
        ("SCAN-AST-004", "a.bin", "unscannable", False),
        ("SCAN-AST-002", "b.bin", "asset_bad", True),
    ]


def test_an_unlistable_root_is_reported_as_the_root(tmp_path: Path) -> None:
    found = _synthetic(tmp_path, _listing(unlistable=("", "sub")))
    assert finding_keys(found) == [
        ("SCAN-AST-004", ".", "unlistable"),
        ("SCAN-AST-004", "sub", "unlistable"),
    ]


def test_a_link_or_a_pipe_in_a_component_folder_makes_the_folder_a_finding(
    tmp_path: Path,
) -> None:
    listing = _listing(symlinks=("bin/link",), special=("monitors/pipe",))
    assert finding_keys(_synthetic(tmp_path, listing)) == [
        ("SCAN-AST-005", "bin/", ""),
        ("SCAN-AST-003", "bin/link", ""),
        ("SCAN-AST-005", "monitors/", ""),
        ("SCAN-AST-003", "monitors/pipe", ""),
    ]


def test_a_link_or_a_pipe_in_a_git_folder_names_the_folder(tmp_path: Path) -> None:
    listing = _listing(symlinks=(".git/up",), special=("sub/.git/pipe",))
    assert finding_keys(_synthetic(tmp_path, listing, "skill")) == [
        ("SCAN-AST-006", ".git/", ""),
        ("SCAN-AST-003", ".git/up", ""),
        ("SCAN-AST-006", "sub/.git/", ""),
        ("SCAN-AST-003", "sub/.git/pipe", ""),
    ]
