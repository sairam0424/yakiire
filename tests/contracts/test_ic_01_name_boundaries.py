"""IC-01, the edges of the two names (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-01 One MCP detector: both CLIs call core.mcpsurfaces.find_mcp_surfaces (spy); no string
    literal '.mcp.json' or 'mcp.json' under src outside mcpsurfaces.py; on trees BAN-1,
    references/mcp.json BAN-2, plugin.json and .claude-plugin/plugin.json with mcpServers BAN-3,
    clean tree, notes.mcp.json.txt, .MCP.JSON (casefold), .git/.mcp.json (skipped), symlink named
    .mcp.json (counts), warnings-only tree: lint says error iff scan says AST-001 critical (High).

The contract names one file that merely contains the name (`notes.mcp.json.txt`) and says it is
clean. A name is matched whole: the detector compares the case-folded entry name with `.mcp.json`
and with `mcp.json`, so a name that holds one of them at its start, at its end or in the middle is
a different file. This file pins that edge from both sides, so a detector that matched a prefix,
a suffix or a part of the name would turn a clean tree red:

- a file whose name only begins or ends like a banned name (`foo.mcp.json`, `.mcp.json.bak`,
  `xmcp.json`, `mcp.jsonl`, `mcp-json`, ...), at the root and in `references/`, is no surface for
  the detector, no SK-SEC-001 finding for `lint check` and no SCAN-AST-001 finding for `scan skill`;
- a FOLDER named `.mcp.json` or `mcp.json` is no surface either (the name alone is the problem
  only for something that is not a folder), and what is inside it is read like any other file.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    isolate,
    lint_findings,
    lint_report,
    scan_issues,
    scan_report,
    write_skill,
)
from tests.contracts.test_ic_01_one_mcp_detector import LINT_RULE, SCAN_RULE
from yakiire.core.mcpsurfaces import find_mcp_surfaces

TEXT: Final = b"A note.\n"
NEAR_MISSES: Final = (
    "foo.mcp.json",
    "my-mcp.json",
    "xmcp.json",
    ".mcp.json.bak",
    ".mcp.json.txt",
    ".mcp.jsonl",
    "mcp.jsonl",
    "mcp.json~",
    "mcp-json",
    ".mcp-json",
    ".mcpxjson",
    "mcpxjson",
)
PLACES: Final = ("", "references/")
NEAR_MISS_PATHS: Final = [f"{place}{name}" for place in PLACES for name in NEAR_MISSES]
FOLDER_NAMES: Final = (".mcp.json", "mcp.json", ".MCP.JSON")


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


@pytest.mark.parametrize("rel", NEAR_MISS_PATHS)
def test_a_name_that_only_begins_or_ends_like_a_banned_one_is_no_surface(
    rel: str, work: Path
) -> None:
    root = write_skill(work, "demo", files={rel: TEXT})
    assert find_mcp_surfaces(root) == ()
    lint_run, lint_doc = lint_report(root.name)
    scan_run, scan_doc = scan_report("skill", root.name)
    assert lint_findings(lint_doc, LINT_RULE) == ()
    assert scan_issues(scan_doc, SCAN_RULE) == ()
    assert (lint_run.exit_code, scan_run.exit_code) == (0, 0)


@pytest.mark.parametrize("folder", FOLDER_NAMES)
def test_a_folder_with_a_banned_name_is_no_surface_and_is_not_skipped(
    folder: str, work: Path
) -> None:
    root = write_skill(work, "demo", files={f"{folder}/notes.txt": TEXT})
    assert find_mcp_surfaces(root) == ()
    lint_run, lint_doc = lint_report(root.name)
    scan_run, scan_doc = scan_report("skill", root.name)
    assert lint_findings(lint_doc, LINT_RULE) == ()
    assert scan_issues(scan_doc, SCAN_RULE) == ()
    assert (lint_run.exit_code, scan_run.exit_code) == (0, 0)


@pytest.mark.parametrize("folder", FOLDER_NAMES)
def test_a_banned_name_below_a_folder_of_that_name_is_still_found(folder: str, work: Path) -> None:
    root = write_skill(work, "demo", files={f"{folder}/.mcp.json": TEXT})
    found = [(surface.id, surface.path) for surface in find_mcp_surfaces(root)]
    assert found == [("BAN-1", f"{folder}/.mcp.json")]
