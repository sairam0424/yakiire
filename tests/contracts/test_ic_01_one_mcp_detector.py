"""IC-01, one MCP detector (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-01 One MCP detector: both CLIs call core.mcpsurfaces.find_mcp_surfaces (spy); no string
    literal '.mcp.json' or 'mcp.json' under src outside mcpsurfaces.py; on trees BAN-1,
    references/mcp.json BAN-2, plugin.json and .claude-plugin/plugin.json with mcpServers BAN-3,
    clean tree, notes.mcp.json.txt, .MCP.JSON (casefold), .git/.mcp.json (skipped), symlink named
    .mcp.json (counts), warnings-only tree: lint says error iff scan says AST-001 critical (High).

Reading decided by the lead (the owner delegated spec decisions to the lead): the literal scan is
exact. It looks at string CONSTANTS of the syntax tree and finds a constant that is equal to
`.mcp.json` or to `mcp.json`. Prose that merely contains the name inside a longer string (the
catalog texts of SK-SEC-001, a docstring, a message) is allowed.

What is pinned here:

- the exact-literal scan finds none outside `core/mcpsurfaces.py` (and finds both in it, so it is
  not blind);
- both CLIs call `find_mcp_surfaces` on the BAN trees (a spy replaces the function in every
  module that holds it);
- on each tree the contract names, `lint check` reports an SK-SEC-001 error on exactly the files
  the contract says are surfaces (with the ban the contract says) if and only if `scan` reports a
  SCAN-AST-001 critical finding on the same files;
- the detector is the only place that decides: a row appended to its table (the way S10 will add
  BAN-4 and later) reaches both CLIs with no edit in either, and a row of severity `warn`
  (BAN-9, BAN-10) fails neither.
"""

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

import pytest

from tests.contracts.helpers_a import (
    Located,
    add_symlink,
    as_dict,
    as_list,
    as_str,
    exact_string_lines,
    install_detector_spy,
    invoke,
    isolate,
    lint_findings,
    lint_report,
    parse_file,
    relative_to_root,
    scan_issues,
    scan_report,
    source_modules,
    write_plugin,
    write_skill,
)
from tests.support.paths import SRC
from yakiire.core import mcpsurfaces
from yakiire.core.mcpsurfaces import _Detector, _Entry

FORBIDDEN: Final = frozenset({".mcp.json", "mcp.json"})
DETECTOR_FILE: Final = SRC / "yakiire" / "core" / "mcpsurfaces.py"
LINT_RULE: Final = "SK-SEC-001"
SCAN_RULE: Final = "SCAN-AST-001"
EMPTY_OBJECT: Final = "{}"

# What the scanner must say about this sample, written by hand: the lines of the constants that
# are equal to a name (1, 3, 6, 7 and 10) and none of the longer strings, the other letter case or
# the f-string whose constant part is `/mcp.json`. The first two sit deeper in the tree than the
# next two, so a result in the order the tree is walked is not in line order.
SAMPLE: Final = '''\
def f(x: str = "mcp.json") -> bool:
    """A .mcp.json file."""
    return x == ".mcp.json"


A = ".mcp.json"
B = "mcp.json"
C = "notes.mcp.json.txt"
D = "no mcp.json file"
E = (".mcp.json", "other")

G = ".MCP.JSON"
H = f"{A}/mcp.json"
'''
SAMPLE_HITS: Final = (1, 3, 6, 7, 10)


@dataclass(frozen=True, slots=True, eq=False)
class TreeCase:
    """A tree and what the contract says about it: `flagged` maps each file that is an MCP
    surface to the ban it belongs to."""

    id: str
    kind: Literal["skill", "plugin"]
    files: Mapping[str, str]
    links: Mapping[str, str]
    flagged: Mapping[str, str]


def _case(
    case_id: str,
    kind: Literal["skill", "plugin"],
    *,
    files: Mapping[str, str] | None = None,
    links: Mapping[str, str] | None = None,
    flagged: Mapping[str, str] | None = None,
) -> TreeCase:
    return TreeCase(case_id, kind, files or {}, links or {}, flagged or {})


BAN_CASES: Final = (
    _case(
        "ban1-dot-mcp-json",
        "skill",
        files={".mcp.json": EMPTY_OBJECT},
        flagged={".mcp.json": "BAN-1"},
    ),
    _case(
        "ban1-deep",
        "skill",
        files={"a/b/.mcp.json": EMPTY_OBJECT},
        flagged={"a/b/.mcp.json": "BAN-1"},
    ),
    _case(
        "ban2-references-mcp-json",
        "skill",
        files={"references/mcp.json": EMPTY_OBJECT},
        flagged={"references/mcp.json": "BAN-2"},
    ),
    _case(
        "ban3-manifest-in-claude-plugin",
        "plugin",
        files={".claude-plugin/plugin.json": '{"name": "plug", "mcpServers": {}}'},
        flagged={".claude-plugin/plugin.json": "BAN-3"},
    ),
    _case(
        "ban3-plugin-json-at-the-root",
        "plugin",
        files={"plugin.json": '{"mcpServers": null}'},
        flagged={"plugin.json": "BAN-3"},
    ),
    _case(
        "manifest-that-does-not-parse-but-names-the-key",
        "plugin",
        files={".claude-plugin/plugin.json": '{"name": "plug", "mcpServers": '},
        flagged={".claude-plugin/plugin.json": "BAN-3"},
    ),
    _case(
        "casefold-upper-case-name",
        "skill",
        files={".MCP.JSON": EMPTY_OBJECT},
        flagged={".MCP.JSON": "BAN-1"},
    ),
    _case(
        "symlink-named-dot-mcp-json",
        "skill",
        links={".mcp.json": "SKILL.md"},
        flagged={".mcp.json": "BAN-1"},
    ),
    _case(
        "dangling-symlink-named-dot-mcp-json",
        "skill",
        links={".mcp.json": "nowhere.json"},
        flagged={".mcp.json": "BAN-1"},
    ),
)
QUIET_CASES: Final = (
    _case("clean-skill", "skill"),
    _case("clean-plugin", "plugin"),
    _case("notes-mcp-json-txt", "skill", files={"notes.mcp.json.txt": '{"mcpServers": {}}'}),
    _case(
        "the-key-named-in-a-markdown-file",
        "plugin",
        files={"references/servers.md": 'Declare "mcpServers" in plugin.json to add one.'},
    ),
    _case(
        "manifest-that-does-not-parse-and-does-not-name-the-key",
        "plugin",
        files={".claude-plugin/plugin.json": '{"name": "plug", "version": '},
    ),
    _case("backup-of-mcp-json", "skill", files={"references/mcp.json.bak": EMPTY_OBJECT}),
    _case(
        "git-folder-is-skipped",
        "skill",
        files={".git/.mcp.json": EMPTY_OBJECT, ".git/HEAD": "ref: refs/heads/main\n"},
    ),
    _case(
        "manifest-without-the-key",
        "plugin",
        files={".claude-plugin/plugin.json": '{"name": "plug", "version": "0.1.0"}'},
    ),
    _case(
        "key-nested-in-the-manifest",
        "plugin",
        files={".claude-plugin/plugin.json": '{"name": "plug", "x": {"mcpServers": {}}}'},
    ),
    _case("plugin-json-in-a-subfolder", "plugin", files={"sub/plugin.json": '{"mcpServers": {}}'}),
)
CASES: Final = (*BAN_CASES, *QUIET_CASES)
CASE_IDS: Final = [case.id for case in CASES]


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


def build(case: TreeCase, work_dir: Path) -> Path:
    """The tree of `case` below `work_dir`: a skill folder `demo` or a plugin root `plug`."""
    files = {rel: text.encode("utf-8") for rel, text in case.files.items()}
    if case.kind == "skill":
        root = write_skill(work_dir, "demo", files=files)
    else:
        root = write_plugin(work_dir, "plug", files=files)
    for rel, target in case.links.items():
        add_symlink(root, rel, target)
    return root


def scan_kind(case: TreeCase) -> str:
    return "skill" if case.kind == "skill" else "plugin"


def lint_flagged(findings: tuple[Located, ...], shown: str) -> dict[str, str]:
    """The files lint flagged, relative to the tree, each with the ban it named."""
    return {
        relative_to_root(each.file, shown): f"{each.data['ban']} {each.data['kind']}"
        for each in findings
    }


def scan_flagged(case: TreeCase, document: Mapping[str, object], shown: str) -> dict[str, str]:
    """The files scan flagged, relative to the tree, each with the ban it named (the excerpt)."""
    if case.kind == "skill":
        return {each.file: each.excerpt for each in scan_issues(document, SCAN_RULE)}
    plugin = as_dict(document["plugin"])
    found = {each.file: each.excerpt for each in scan_issues(plugin, SCAN_RULE)}
    for item in as_list(document["skills"]):
        skill = as_dict(item)
        prefix = relative_to_root(as_str(as_dict(skill["target"])["path"]), shown)
        found.update(
            {f"{prefix}/{each.file}": each.excerpt for each in scan_issues(skill, SCAN_RULE)}
        )
    return found


def bans_of(flagged: Mapping[str, str]) -> dict[str, str]:
    """`flagged` reduced to the ban id of each file ("BAN-1 mcp-json" becomes "BAN-1")."""
    return {path: label.split(" ")[0] for path, label in flagged.items()}


def inside(path: Path, root: Path) -> bool:
    resolved, base = path.resolve(), root.resolve()
    return resolved == base or base in resolved.parents


# --- no second detector in the source -----------------------------------------------------------


def test_the_literal_scan_tells_a_name_from_prose() -> None:
    assert exact_string_lines(ast.parse(SAMPLE), FORBIDDEN) == SAMPLE_HITS


def test_no_module_but_the_detector_holds_a_name_as_a_literal() -> None:
    offenders = {
        name: lines
        for name, path in source_modules().items()
        if path != DETECTOR_FILE and (lines := exact_string_lines(parse_file(path), FORBIDDEN))
    }
    assert offenders == {}


def test_the_literal_scan_is_not_blind() -> None:
    # The detector is where the names live, so the scan must find both there.
    held = {
        node.value
        for node in ast.walk(parse_file(DETECTOR_FILE))
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in FORBIDDEN
    }
    assert held == FORBIDDEN
    names = set(source_modules())
    assert any(name.startswith("yakiire.core.lint.") for name in names)
    assert any(name.startswith("yakiire.security.") for name in names)
    assert any(name.startswith("yakiire.core.skillfmt.") for name in names)


# --- both CLIs call the one function --------------------------------------------------------------


@pytest.mark.parametrize("cli", ["lint", "scan"])
@pytest.mark.parametrize("case", BAN_CASES, ids=[case.id for case in BAN_CASES])
def test_each_cli_asks_the_one_detector(
    case: TreeCase, cli: str, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = build(case, work)
    calls = install_detector_spy(monkeypatch)
    if cli == "lint":
        run = invoke("lint", "check", root.name, "--json")
    else:
        run = invoke("scan", scan_kind(case), root.name, "--json")
    assert run.exception is None or isinstance(run.exception, SystemExit)
    assert calls, f"{cli} never called find_mcp_surfaces on the {case.id} tree"
    assert any(inside(call, root) for call in calls), f"{cli} asked about {calls}, not {root}"


# --- the trees of the contract ------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_lint_and_scan_flag_the_files_the_contract_names(case: TreeCase, work: Path) -> None:
    root = build(case, work)
    shown = root.name
    lint_run, lint_doc = lint_report(shown)
    scan_run, scan_doc = scan_report(scan_kind(case), shown)
    lint_labels = lint_flagged(lint_findings(lint_doc, LINT_RULE), shown)
    scan_labels = scan_flagged(case, scan_doc, shown)
    assert bans_of(lint_labels) == dict(case.flagged)
    assert bans_of(scan_labels) == dict(case.flagged)
    assert lint_labels == scan_labels  # the same ban and kind, spelled the same way
    assert (lint_run.exit_code == 1) == bool(case.flagged)
    assert (scan_run.exit_code == 1) == bool(case.flagged)


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_lint_says_error_if_and_only_if_scan_says_critical(case: TreeCase, work: Path) -> None:
    root = build(case, work)
    _, lint_doc = lint_report(root.name)
    _, scan_doc = scan_report(scan_kind(case), root.name)
    lint_hits = lint_findings(lint_doc, LINT_RULE)
    if case.kind == "skill":
        scan_hits = scan_issues(scan_doc, SCAN_RULE)
    else:
        scan_hits = scan_issues(as_dict(scan_doc["plugin"]), SCAN_RULE)
    assert {each.severity for each in lint_hits} <= {"error"}
    assert {each.severity for each in scan_hits} <= {"critical"}
    assert bool(lint_hits) == bool(scan_hits)
    assert bool(lint_hits) == bool(case.flagged)


# --- a row added to the detector reaches both CLIs ------------------------------------------------


def _marker_row(row_id: str, kind: str, severity: Literal["error", "warn"], name: str) -> _Detector:
    def matches(entry: _Entry) -> bool:
        return entry.folded == name

    return _Detector(row_id, kind, severity, matches)


def test_a_warnings_only_tree_fails_neither_cli(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = _marker_row("BAN-9", "test-warn", "warn", "warn.marker")
    monkeypatch.setattr(mcpsurfaces, "_DETECTORS", (*mcpsurfaces._DETECTORS, row))
    root = write_skill(work, "demo", files={"warn.marker": b"x"})
    seen = mcpsurfaces.find_mcp_surfaces(root)
    assert [(each.id, each.severity, each.path) for each in seen] == [
        ("BAN-9", "warn", "warn.marker")
    ]
    lint_run, lint_doc = lint_report("demo")
    scan_run, scan_doc = scan_report("skill", "demo")
    assert lint_findings(lint_doc, LINT_RULE) == ()
    assert scan_issues(scan_doc, SCAN_RULE) == ()
    assert (lint_run.exit_code, scan_run.exit_code) == (0, 0)


def test_a_new_error_row_reaches_both_cli_without_an_edit(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = _marker_row("BAN-8", "test-error", "error", "evil.marker")
    monkeypatch.setattr(mcpsurfaces, "_DETECTORS", (*mcpsurfaces._DETECTORS, row))
    write_skill(work, "demo", files={"evil.marker": b"x"})
    lint_run, lint_doc = lint_report("demo")
    scan_run, scan_doc = scan_report("skill", "demo")
    lint_hits = lint_findings(lint_doc, LINT_RULE)
    scan_hits = scan_issues(scan_doc, SCAN_RULE)
    assert [(each.file, each.data["ban"], each.data["kind"]) for each in lint_hits] == [
        ("demo/evil.marker", "BAN-8", "test-error")
    ]
    assert [(each.file, each.excerpt) for each in scan_hits] == [
        ("evil.marker", "BAN-8 test-error")
    ]
    assert (lint_run.exit_code, scan_run.exit_code) == (1, 1)
