"""IC-26 case folding.

Contract text (plan, section D of the L3 behaviours):

    "IC-26 Case folding of SKILL.md, .mcp.json, .git, __pycache__, .PY."

Reading (a lead decision, 2026-12-08). The plan text lists `.git` among the names that are matched
case-folded, which is an ambiguity of the plan: the defect it records for case-insensitive disks
says "only ever stricter" and then "`.git` is skipped by exact name only (a `.GIT` directory is
walked)". The lead pinned the exact reading, and so does this file:

* `SKILL.md`, `.mcp.json` (and `mcp.json`), `__pycache__` and the code extension `.py` are matched
  case-folded, so `skill.md`, `Skill.md`, `.MCP.JSON`, `__PYCACHE__` and `RUN.PY` are what their
  lower-case spellings are, in both commands.
* `.git` is skipped by its exact name: what is below a folder `.git` is not looked at for an MCP
  configuration and holds no skills, while a folder `.GIT` is walked like any other.

Each spelling is built in a tree of its own (one test, one `tmp_path`), because on a
case-insensitive disk two spellings of a name cannot sit side by side.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    CliRun,
    Sandbox,
    as_int,
    as_object,
    lint_rule_ids,
    lint_skill_paths,
    plugin_files,
    scan_issues,
    scan_rule_ids,
    scan_skill_paths,
    skill_text,
)

SKILL: Final = "demo"
MCP_LINT_RULE: Final = "SK-SEC-001"
MCP_SCAN_RULE: Final = "SCAN-AST-001"
LOAD_TIME_COMMAND: Final = "# Demo\n!`echo hi`\n"
EVAL_SOURCE: Final = "import sys\neval(sys.argv[1])\n"
SKILL_SPELLINGS: Final = ("SKILL.md", "skill.md", "Skill.md", "SKILL.MD")
MCP_SPELLINGS: Final = (
    ".mcp.json",
    ".MCP.JSON",
    ".Mcp.Json",
    "references/mcp.json",
    "references/MCP.JSON",
)
PYCACHE_SPELLINGS: Final = ("__pycache__", "__PYCACHE__", "__Pycache__")
PY_SPELLINGS: Final = ("run.py", "RUN.PY", "Run.Py")


def lint_skill(box: Sandbox, *select: str) -> CliRun:
    rules = [argument for rule in select for argument in ("--select", rule)]
    return box.run("lint", "check", SKILL, "--json", *rules)


def scan_skill(box: Sandbox) -> CliRun:
    return box.run("scan", "skill", SKILL, "--json")


# --- SKILL.md ---------------------------------------------------------------------------------


@pytest.mark.parametrize("spelling", SKILL_SPELLINGS)
def test_the_lint_check_finds_the_skill_whatever_the_case_of_its_file(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{spelling}": skill_text(SKILL)})
    run = lint_skill(box, "SK-LAY-001")
    assert lint_skill_paths(run) == (SKILL,)
    expected = set() if spelling == "SKILL.md" else {"SK-LAY-001"}
    assert lint_rule_ids(run) == expected


@pytest.mark.parametrize("spelling", SKILL_SPELLINGS)
def test_the_scanner_reads_the_file_as_the_skill_file_whatever_its_case(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DYN-001 (a command that runs when the skill loads) is a rule of `SKILL.md` alone."""
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{spelling}": skill_text(SKILL, LOAD_TIME_COMMAND)})
    run = scan_skill(box)
    assert [(issue["rule_id"], issue["file"]) for issue in scan_issues(run)] == [
        ("SCAN-DYN-001", spelling)
    ]
    assert as_int(as_object(run.document["features"])["load_time_commands"]) == 1


@pytest.mark.parametrize("spelling", SKILL_SPELLINGS)
def test_both_commands_count_the_folder_as_a_skill_of_a_plugin(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({**plugin_files(), f"plug/skills/x/{spelling}": skill_text("x")})
    lint = box.run("lint", "check", "plug", "--json", "--select", "SK-LAY-001")
    scan = box.run("scan", "plugin", "plug", "--json")
    assert lint_skill_paths(lint) == ("plug/skills/x",)
    assert scan_skill_paths(scan) == ("plug/skills/x",)


# --- .mcp.json --------------------------------------------------------------------------------


@pytest.mark.parametrize("spelling", MCP_SPELLINGS)
def test_an_mcp_configuration_is_one_in_every_case_for_both_commands(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/{spelling}": "{}"})
    lint = lint_skill(box, MCP_LINT_RULE)
    scan = scan_skill(box)
    assert lint.exit_code == 1
    assert lint_rule_ids(lint) == {MCP_LINT_RULE}
    assert scan.exit_code == 1
    assert [(issue["rule_id"], issue["severity"]) for issue in scan_issues(scan)] == [
        (MCP_SCAN_RULE, "critical")
    ]


# --- .git is exact ----------------------------------------------------------------------------


@pytest.mark.parametrize("below", [".mcp.json", "x/.mcp.json"])
def test_what_is_below_a_folder_named_dot_git_is_not_an_mcp_configuration(
    below: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/.git/{below}": "{}"})
    lint = lint_skill(box, MCP_LINT_RULE)
    scan = scan_skill(box)
    assert (lint.exit_code, lint_rule_ids(lint)) == (0, set())
    assert MCP_SCAN_RULE not in scan_rule_ids(scan)
    assert scan.exit_code == 0


@pytest.mark.parametrize("below", [".mcp.json", "x/.mcp.json"])
def test_a_folder_that_differs_from_dot_git_in_case_is_walked(
    below: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/.GIT/{below}": "{}"})
    lint = lint_skill(box, MCP_LINT_RULE)
    scan = scan_skill(box)
    assert (lint.exit_code, lint_rule_ids(lint)) == (1, {MCP_LINT_RULE})
    assert MCP_SCAN_RULE in scan_rule_ids(scan)
    assert scan.exit_code == 1


@pytest.mark.parametrize(("folder", "found"), [(".git", False), (".GIT", True)])
def test_the_walk_of_the_lint_check_skips_dot_git_by_its_exact_name(
    folder: str, found: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            "repo/skills/real/SKILL.md": skill_text("real"),
            f"repo/{folder}/skills/inner/SKILL.md": skill_text("inner"),
        }
    )
    run = box.run("lint", "check", "repo", "--json", "--select", "SK-LAY-001")
    inner = f"repo/{folder}/skills/inner"
    assert (inner in lint_skill_paths(run)) is found
    assert "repo/skills/real" in lint_skill_paths(run)


# --- __pycache__ ------------------------------------------------------------------------------


@pytest.mark.parametrize("folder", PYCACHE_SPELLINGS)
def test_the_walk_of_the_lint_check_skips_pycache_in_every_case(
    folder: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            "repo/skills/real/SKILL.md": skill_text("real"),
            f"repo/{folder}/skills/inner/SKILL.md": skill_text("inner"),
        }
    )
    run = box.run("lint", "check", "repo", "--json", "--select", "SK-LAY-001")
    assert lint_skill_paths(run) == ("repo/skills/real",)


@pytest.mark.parametrize("folder", PYCACHE_SPELLINGS)
def test_the_scanner_reports_a_file_below_pycache_in_every_case_and_does_not_read_it(
    folder: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/scripts/{folder}/note.txt": "hi\n"}
    )
    run = scan_skill(box)
    assert [(issue["rule_id"], issue["file"]) for issue in scan_issues(run)] == [
        ("SCAN-AST-002", f"scripts/{folder}/note.txt")
    ]


def test_a_folder_that_only_looks_like_pycache_is_not_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/scripts/pycache/note.txt": "hi\n"})
    assert scan_issues(scan_skill(box)) == []


# --- .PY --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", PY_SPELLINGS)
def test_a_code_extension_is_one_in_every_case_for_the_scanner(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/scripts/{name}": EVAL_SOURCE})
    run = scan_skill(box)
    (issue,) = scan_issues(run)
    assert (issue["rule_id"], issue["severity"], issue["file"]) == (
        "SCAN-EXEC-002",
        "high",
        f"scripts/{name}",
    )
    assert issue["executable"] is True
    assert as_object(run.document["features"])["has_scripts"] is True


def test_the_same_text_in_a_file_that_is_no_code_is_not_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL), f"{SKILL}/scripts/run.txt": EVAL_SOURCE})
    run = scan_skill(box)
    assert scan_issues(run) == []
    assert as_object(run.document["features"])["has_scripts"] is False
