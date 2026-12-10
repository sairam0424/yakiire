"""SK-SCRIPT-001: a script of the skill never waits for input (S01 5.4).

A model cannot answer a prompt on a terminal, so a script that calls `input(`, `getpass`, `read -p`
or `inquirer` hangs. The rule reads every text file below `scripts/` (any depth, any extension)
through the shared read budget, line by line, and gives one finding for each match, in that file.
It needs no SKILL.md and gives no verdict when the folder was listed in part or the budget refused a
file. It is a warning that blocks from tier core.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.folders import (
    Files,
    ctx_of,
    facts_without_folder,
    folder_facts,
    lint_body,
    skill_folder,
)
from tests.core.lint.helpers import GOOD_SKILL, check_of, lint_folder, shape
from tests.support.paths import FIXTURES
from yakiire.core.lint.models import RuleSkipped, SkillResult
from yakiire.core.lint.rules.portability import RULES, script_001
from yakiire.core.skillfmt.constants import MAX_FINDINGS_PER_SKILL, TIERS, Tier
from yakiire.core.skillfmt.tree import ReadBudget

HINT = "take the value from an argument or an environment variable"
BLOCKS_AT: tuple[tuple[Tier, bool], ...] = (
    ("domain", False),
    ("core", True),
    ("always-on", True),
)


def _scripts(tmp_path: Path, files: Files, tier: Tier = "domain") -> SkillResult:
    return lint_body(tmp_path, "run it\n", "SK-SCRIPT-001", files=files, tier=tier)


def test_the_rule_is_the_one_of_the_catalog_and_needs_nothing_from_the_skill_file() -> None:
    (rule,) = [item for item in RULES if item.spec.id == "SK-SCRIPT-001"]
    assert (rule.needs, rule.check) == ("none", script_001)


def test_a_call_to_input_in_a_script_is_a_warning_that_blocks_from_core(tmp_path: Path) -> None:
    files: Files = {"scripts/ask.py": "import sys\nname = input('Name: ')\n"}
    for tier, blocks in BLOCKS_AT:
        (item,) = _scripts(tmp_path / tier, files, tier).findings
        assert shape(item) == (
            "SK-SCRIPT-001",
            "warn",
            "input( waits for input from a terminal",
            2,
            8,
            HINT,
            {"reason": "interactive_input", "file": "scripts/ask.py", "text": "input("},
        )
        assert (item.file, item.blocking) == ("skill/scripts/ask.py", blocks)


@pytest.mark.parametrize(
    ("line", "col", "text"),
    [
        ("name = input('x')", 8, "input("),
        ("name = input ('x')", 8, "input ("),
        ("name = input\t\t('x')", 8, "input\t\t("),
        ("pw = getpass()", 6, "getpass"),
        ("read -p 'Name: ' NAME", 1, "read -p"),
        ("read   -p 'Name: ' NAME", 1, "read   -p"),
        ("import inquirer", 8, "inquirer"),
        ("answers = inquirer.prompt(q)", 11, "inquirer"),
        ("sys.stdin.input(prompt)", 11, "input("),
        ("# input(", 3, "input("),
    ],
)
def test_every_form_of_a_prompt_is_found_at_its_column(
    tmp_path: Path, line: str, col: int, text: str
) -> None:
    (item,) = _scripts(tmp_path, {"scripts/run.sh": f"{line}\n"}).findings
    assert (item.line, item.col, dict(item.data)["text"]) == (1, col, text)
    assert item.message == f"{text} waits for input from a terminal"


@pytest.mark.parametrize(
    "line",
    [
        "raw_input('x')",
        "get_input()",
        "inputs(1)",
        "my_getpass()",
        "getpasses",
        "inquirers",
        "read -r line",
        "read -s -p x",
        "input",
        "x.input = 1",
        "",
        "   ",
    ],
)
def test_a_line_that_does_not_prompt_is_not_found(tmp_path: Path, line: str) -> None:
    assert _scripts(tmp_path, {"scripts/run.sh": f"{line}\n"}).findings == ()


def test_every_match_of_a_line_is_a_finding_in_column_order(tmp_path: Path) -> None:
    result = _scripts(tmp_path, {"scripts/run.py": "input('a') input('b')\ngetpass.getpass()\n"})
    assert [(item.line, item.col) for item in result.findings] == [(1, 1), (1, 12), (2, 1), (2, 9)]


def test_every_file_below_scripts_is_read_at_any_depth_with_any_name(tmp_path: Path) -> None:
    files: Files = {
        "scripts/a.py": "input()\n",
        "scripts/sub/deep/b.sh": "read -p x y\n",
        "scripts/noext": "getpass\n",
        "scripts/notes.md": "call input( here\n",
    }
    result = _scripts(tmp_path, files)
    assert [item.file for item in result.findings] == [
        "skill/scripts/a.py",
        "skill/scripts/noext",
        "skill/scripts/notes.md",
        "skill/scripts/sub/deep/b.sh",
    ]
    assert [dict(item.data)["file"] for item in result.findings] == [
        "scripts/a.py",
        "scripts/noext",
        "scripts/notes.md",
        "scripts/sub/deep/b.sh",
    ]


@pytest.mark.parametrize(
    "rel",
    [
        "references/ask.py",
        "assets/ask.py",
        "ask.py",
        "scripts_old/ask.py",
        "Scripts/ask.py",
        "docs/scripts/ask.py",
    ],
)
def test_a_file_that_is_not_below_scripts_is_not_read(tmp_path: Path, rel: str) -> None:
    assert _scripts(tmp_path, {rel: "input()\n"}).findings == ()


def test_a_script_that_is_not_text_a_link_or_empty_is_not_a_finding(tmp_path: Path) -> None:
    root = skill_folder(
        tmp_path,
        "run it\n",
        {
            "scripts/bin.py": b"\xff\xfeinput()",
            "scripts/nul.sh": b"input(\x00)",
            "scripts/e.sh": "",
        },
    )
    (root / "scripts" / "real.py").write_text("input()\n", encoding="utf-8")
    os.symlink("real.py", root / "scripts" / "alias.py")
    result = lint_folder(root, "SK-SCRIPT-001")
    assert [item.file for item in result.findings] == ["skill/scripts/real.py"]
    assert result.internal_errors == ()


def test_a_line_over_the_regex_limit_is_not_read_and_the_numbers_go_on(tmp_path: Path) -> None:
    text = "input()\n" + "input() " * 2_000 + "\ngetpass\n"
    result = _scripts(tmp_path, {"scripts/run.py": text})
    assert [(item.line, item.col) for item in result.findings] == [(1, 1), (3, 1)]


def test_a_script_with_crlf_is_numbered_by_its_lines(tmp_path: Path) -> None:
    result = _scripts(tmp_path, {"scripts/run.bat": b"echo a\r\nread -p x y\r\n"})
    assert [(item.line, item.col) for item in result.findings] == [(2, 1)]


def test_a_script_is_read_though_the_skill_file_is_broken(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"scripts/run.py": "input()\n"})
    (root / "SKILL.md").write_text("not frontmatter\n", encoding="utf-8")
    result = lint_folder(root, "SK-SCRIPT-001")
    assert [item.rule_id for item in result.findings] == ["SK-SCRIPT-001"]


def test_a_prompt_is_suppressed_by_a_comment_anywhere_in_the_body_and_not_at_always_on(
    tmp_path: Path,
) -> None:
    comment = '<!-- yakiire:ignore SK-SCRIPT-001 reason="an interactive tool by design" -->'
    files: Files = {"scripts/a.py": "input()\n", "scripts/b.py": "input()\ninput()\n"}
    result = lint_body(tmp_path, f"text\n\n{comment}\n", "SK-SCRIPT-001", files=files)
    assert [item.suppressed for item in result.findings] == [True, True, True]
    assert check_of(result, "SK-SCRIPT-001").status == "pass"
    always = lint_body(
        tmp_path / "x", f"{comment}\n", "SK-SCRIPT-001", files=files, tier="always-on"
    )
    assert [item.suppressed for item in always.findings] == [False, False, False]


def test_more_findings_than_a_skill_may_have_make_the_result_partial(tmp_path: Path) -> None:
    text = "input()\n" * (MAX_FINDINGS_PER_SKILL + 5)
    result = _scripts(tmp_path, {"scripts/run.py": text})
    assert len(result.findings) == MAX_FINDINGS_PER_SKILL
    assert result.partial is True


def test_a_skill_with_no_folder_has_no_script_and_passes() -> None:
    facts = facts_without_folder(GOOD_SKILL)
    assert tuple(script_001(facts, ctx_of("SK-SCRIPT-001"))) == ()


def test_a_listing_that_was_cut_gives_no_verdict_on_the_scripts(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"scripts/run.py": "input()\n"})
    with pytest.raises(RuleSkipped):
        tuple(script_001(folder_facts(root, cut=True), ctx_of("SK-SCRIPT-001")))


def test_a_budget_that_refuses_a_script_gives_no_verdict_on_the_scripts(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"scripts/a.py": "input()\n", "scripts/b.py": "input()\n"})
    facts = folder_facts(root, budget=ReadBudget(max_bytes=1_000_000, max_files=2))
    with pytest.raises(RuleSkipped):
        tuple(script_001(facts, ctx_of("SK-SCRIPT-001")))
    assert facts.budget.exhausted is True


def test_a_budget_that_is_already_refused_gives_no_verdict_before_a_read(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"scripts/a.py": "input()\n"})
    facts = folder_facts(root)
    facts.budget.refuse()
    before = (facts.budget.files_left, facts.budget.bytes_left)
    with pytest.raises(RuleSkipped):
        tuple(script_001(facts, ctx_of("SK-SCRIPT-001")))
    assert (facts.budget.files_left, facts.budget.bytes_left) == before


@pytest.mark.parametrize("fixture", ["checking-api-health", "plug-skill"])
@pytest.mark.parametrize("tier", TIERS)
def test_the_committed_fixtures_have_no_prompt(fixture: str, tier: Tier) -> None:
    assert lint_folder(FIXTURES / "skills" / fixture, "SK-SCRIPT-001", tier=tier).findings == ()
