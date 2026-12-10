"""IC-01, the second name as a link (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-01 One MCP detector: both CLIs call core.mcpsurfaces.find_mcp_surfaces (spy); no string
    literal '.mcp.json' or 'mcp.json' under src outside mcpsurfaces.py; on trees BAN-1,
    references/mcp.json BAN-2, plugin.json and .claude-plugin/plugin.json with mcpServers BAN-3,
    clean tree, notes.mcp.json.txt, .MCP.JSON (casefold), .git/.mcp.json (skipped), symlink named
    .mcp.json (counts), warnings-only tree: lint says error iff scan says AST-001 critical (High).

The contract names the symlink for `.mcp.json` (BAN-1). The detector holds one row per name, so a
symlink named `mcp.json` (BAN-2) is a second row of the same rule, and a detector that stopped
counting links for that one row only would pass every case of
test_ic_01_one_mcp_detector.py. The module docstring of `core/mcpsurfaces.py` says what every
row follows: "any entry that is not a directory counts, including a symlink (even a dangling one)":
the name alone is the problem, the file is never opened and no link is followed.

What is pinned here, for a link whose name is `mcp.json` (in `references/`, at the root, deep, in
upper case, live, dangling, and pointing at a folder):

- the detector itself reports exactly one BAN-2 surface, at the path of the link;
- both CLIs ask the detector, and `lint check` and `scan skill` flag exactly that link with BAN-2,
  with the same ban and kind, and both leave with exit 1.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    install_detector_spy,
    invoke,
    isolate,
    lint_findings,
    lint_report,
    scan_report,
)
from tests.contracts.test_ic_01_one_mcp_detector import (
    LINT_RULE,
    TreeCase,
    bans_of,
    build,
    inside,
    lint_flagged,
    scan_flagged,
    scan_kind,
)
from yakiire.core.mcpsurfaces import find_mcp_surfaces

BAN_2: Final = "BAN-2"
NOTE: Final = "A note.\n"


def link_case(
    case_id: str, links: dict[str, str], *, files: dict[str, str] | None = None
) -> TreeCase:
    """A skill tree whose only MCP surfaces are the links named `mcp.json`, each BAN-2."""
    return TreeCase(case_id, "skill", files or {}, links, {path: BAN_2 for path in links})


LINK_CASES: Final = (
    link_case("symlink-in-references", {"references/mcp.json": "SKILL.md"}),
    link_case("dangling-symlink-in-references", {"references/mcp.json": "nowhere.json"}),
    link_case("symlink-at-the-root", {"mcp.json": "SKILL.md"}),
    link_case("symlink-deep-and-in-upper-case", {"a/b/MCP.JSON": "SKILL.md"}),
    link_case("symlink-to-a-folder", {"mcp.json": "docs"}, files={"docs/note.md": NOTE}),
)
CASE_IDS: Final = [case.id for case in LINK_CASES]


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


@pytest.mark.parametrize("case", LINK_CASES, ids=CASE_IDS)
def test_the_detector_counts_a_link_named_mcp_json_as_ban_2(case: TreeCase, work: Path) -> None:
    root = build(case, work)
    found = [(surface.id, surface.severity, surface.path) for surface in find_mcp_surfaces(root)]
    assert found == [(BAN_2, "error", path) for path in case.flagged]


@pytest.mark.parametrize("cli", ["lint", "scan"])
@pytest.mark.parametrize("case", LINK_CASES, ids=CASE_IDS)
def test_each_cli_asks_the_one_detector_about_the_link(
    case: TreeCase, cli: str, work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = build(case, work)
    calls = install_detector_spy(monkeypatch)
    if cli == "lint":
        run = invoke("lint", "check", root.name, "--json")
    else:
        run = invoke("scan", scan_kind(case), root.name, "--json")
    assert run.exception is None or isinstance(run.exception, SystemExit)
    assert any(inside(call, root) for call in calls), f"{cli} asked about {calls}, not {root}"


@pytest.mark.parametrize("case", LINK_CASES, ids=CASE_IDS)
def test_lint_and_scan_flag_the_link_with_ban_2_and_both_fail(case: TreeCase, work: Path) -> None:
    root = build(case, work)
    lint_run, lint_doc = lint_report(root.name)
    scan_run, scan_doc = scan_report(scan_kind(case), root.name)
    lint_labels = lint_flagged(lint_findings(lint_doc, LINT_RULE), root.name)
    scan_labels = scan_flagged(case, scan_doc, root.name)
    assert bans_of(lint_labels) == dict(case.flagged)
    assert bans_of(scan_labels) == dict(case.flagged)
    assert lint_labels == scan_labels
    assert (lint_run.exit_code, scan_run.exit_code) == (1, 1)
