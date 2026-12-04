"""What each finding of SK-WF-001 to SK-WF-004 says and where it sits (S01 4.2, 5.5).

A step finding is at column 1 of the first line of its step and covers the lines of the step, so
that a comment inside the step suppresses it; a numbering finding is at the first step of its run
and is suppressed only by a comment on that line; the absence of steps, of an error-recovery section
and of a checklist or a Gotchas heading is at line 1, column 1. Nothing the author wrote is shown in
a message: a step is named by its place.
"""

import dataclasses

import pytest

from tests.core.lint.folders import FM
from tests.core.lint.helpers import (
    check_of,
    context,
    facts_for,
    facts_of,
    lint_text,
    shape,
    skill_text,
)
from tests.core.lint.workflow_helpers import (
    WF_RULES,
    lines,
    numbered,
    reasons,
    run_wf,
)
from yakiire.core.lint.rules.workflow import wf_001, wf_002, wf_003
from yakiire.core.lint.rules.workflow_steps import MAX_FOUND_NUMBERS
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.skillfmt.parser import parse_text

NO_STEPS = "no numbered steps found"
NO_STEPS_HINT = "write the procedure as a numbered list or as Step 1, Step 2 headings"
IGNORE_WF_001 = '<!-- yakiire:ignore SK-WF-001 reason="optional step, numbered by hand" -->'
IGNORE_WF_002 = '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->'
IGNORE_WF_003 = '<!-- yakiire:ignore SK-WF-003 reason="pure how-to, nothing can fail" -->'
CHECKED = "Run `uv sync` and check the exit code."


def _numbering(body: str) -> list[tuple[int, object]]:
    result = run_wf(body, "SK-WF-001")
    return [
        (item.line, dict(item.data)["found"])
        for item in result.findings
        if item.data["reason"] == "numbering"
    ]


# --- no steps -----------------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", ["SK-WF-001", "SK-WF-002"])
def test_a_body_with_no_steps_fails_wf_001_and_wf_002_once_at_line_1(rule_id: str) -> None:
    result = run_wf("Just text.\n", rule_id)
    assert [shape(item) for item in result.findings] == [
        (rule_id, "warn", NO_STEPS, 1, 1, NO_STEPS_HINT, {"reason": "no_steps"})
    ]
    assert result.findings[0].file == "skill/SKILL.md"
    assert result.findings[0].span is None


def test_a_comment_anywhere_in_the_body_suppresses_the_absence_of_steps() -> None:
    body = f"Just text.\n\n{IGNORE_WF_002}\n"
    result = run_wf(body, "SK-WF-002")
    (item,) = result.findings
    assert item.suppressed
    assert check_of(result, "SK-WF-002").status == "pass"
    (other,) = run_wf(body, "SK-WF-001").findings
    assert other.suppressed is False


# --- the findings of a step ---------------------------------------------------------------------


def test_a_step_finding_is_at_column_1_and_covers_the_lines_of_its_step() -> None:
    body = lines("1. Do it.", "   more", "2. Do it.", "3. Do it.", "   - nested", "   - nested")
    facts = facts_of(skill_text(FM, body))
    found = list(wf_001(facts, context(select=("SK-WF",))))
    assert [(item.line, item.col, item.span) for item in found] == [
        (5, 1, (5, 6)),
        (7, 1, (7, 7)),
        (8, 1, (8, 10)),
    ]


def test_the_findings_of_wf_002_cover_the_step_too() -> None:
    facts = facts_of(skill_text(FM, "1. Do it.\n2. Do it.\n"))
    found = list(wf_002(facts, context(select=("SK-WF",))))
    assert [(item.line, item.col, item.span) for item in found] == [(5, 1, (5, 5)), (6, 1, (6, 6))]


def test_a_finding_of_a_heading_step_covers_it_to_the_next_heading() -> None:
    body = lines("## Step 1: Do it", "x", "", "## Step 2: Do it", "y")
    facts = facts_of(skill_text(FM, body))
    found = list(wf_002(facts, context(select=("SK-WF",))))
    assert [(item.line, item.span) for item in found] == [(5, (5, 7)), (8, (8, 9))]


def test_a_file_name_of_the_folder_is_used_for_every_finding() -> None:
    skill = dataclasses.replace(
        parse_text(skill_text(FM, "Just text.\n"), dir_name="demo"),
        skill_md_name="skill.md",
    )
    ctx = context(select=("SK-WF",))
    for check in (wf_001, wf_002, wf_003):
        (item,) = check(facts_for(skill), ctx)
        assert item.file == "skill.md"


def test_each_step_is_judged_on_its_own_and_numbered_by_its_place() -> None:
    body = lines(
        f"1. {CHECKED}",
        "2. Open the file.",
        f"3. {CHECKED}",
        "4. Do it.",
    )
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert [(item.rule_id, item.data["step"], item.data["reason"]) for item in result.findings] == [
        ("SK-WF-001", 2, "no_verify_cue"),
        ("SK-WF-002", 2, "no_command"),
        ("SK-WF-001", 4, "no_verify_cue"),
        ("SK-WF-002", 4, "no_command"),
    ]


def test_the_step_number_of_a_finding_counts_across_lists() -> None:
    body = lines(f"1. {CHECKED}", f"2. {CHECKED}", "", "text", "", "1. Do it.", "2. Do it.")
    result = run_wf(body, "SK-WF-002")
    assert [(item.data["step"], item.line) for item in result.findings] == [(3, 10), (4, 11)]


def test_a_step_gets_up_to_two_findings_of_wf_001_and_one_of_wf_002() -> None:
    body = "1. Open a. Set b. Write c. Run d.\n2. Do it.\n"
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert [(item.rule_id, item.data["step"], item.data["reason"]) for item in result.findings] == [
        ("SK-WF-001", 1, "too_many_actions"),
        ("SK-WF-001", 1, "no_verify_cue"),
        ("SK-WF-002", 1, "no_command"),
        ("SK-WF-001", 2, "no_verify_cue"),
        ("SK-WF-002", 2, "no_command"),
    ]


@pytest.mark.parametrize(("sentences", "fails"), [(1, False), (3, False), (4, True), (5, True)])
def test_three_actions_pass_and_four_fail(sentences: int, fails: bool) -> None:
    text = " ".join(["Open it."] * sentences) + " Expect ok."
    result = run_wf(f"1. {text}\n2. Check it.\n", "SK-WF-001")
    assert ("too_many_actions" in reasons(result, "SK-WF-001")) is fails


def test_the_count_of_a_step_with_too_many_actions_is_in_the_message_and_the_data() -> None:
    body = "1. " + " ".join(["Open it."] * 7) + " Expect ok.\n2. Check it.\n"
    (item,) = run_wf(body, "SK-WF-001").findings
    assert dict(item.data) == {"step": 1, "reason": "too_many_actions", "count": 7}
    assert item.message == "step 1: 7 actions; at most 3 are allowed"


def test_a_step_that_ends_with_its_command_has_no_cue_and_no_result_check() -> None:
    body = "1. Run:\n\n   ```bash\n   uv sync\n   ```\n2. Run `ls` and check it.\n"
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert [(item.rule_id, item.data["reason"]) for item in result.findings] == [
        ("SK-WF-001", "no_verify_cue"),
        ("SK-WF-002", "no_result_check"),
    ]


def test_a_comment_in_a_step_suppresses_that_step_only_and_only_its_own_rule() -> None:
    body = lines(f"1. Do it. {IGNORE_WF_002}", "2. Do it.")
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert [(item.rule_id, item.data["step"], item.suppressed) for item in result.findings] == [
        ("SK-WF-001", 1, False),
        ("SK-WF-002", 1, True),
        ("SK-WF-001", 2, False),
        ("SK-WF-002", 2, False),
    ]


def test_a_comment_on_a_later_line_of_the_step_suppresses_it() -> None:
    body = lines("1. Do it.", f"   {IGNORE_WF_002}", "2. Do it.")
    result = run_wf(body, "SK-WF-002")
    assert [(item.data["step"], item.suppressed) for item in result.findings] == [
        (1, True),
        (2, False),
    ]


# --- numbering ----------------------------------------------------------------------------------


def test_each_list_is_numbered_on_its_own() -> None:
    body = lines("1. Check it.", "2. Check it.", "", "text", "", "3. Check it.", "4. Check it.")
    assert _numbering(body) == [(10, (3, 4))]


def test_two_lists_that_both_start_at_1_are_both_fine() -> None:
    body = "1. Check it.\n2. Check it.\n\ntext\n\n1. Check it.\n2. Check it.\n"
    assert _numbering(body) == []


@pytest.mark.parametrize(
    "items", [[0, 1], [2, 3], [1, 1], [1, 3], [2, 1], [1, 2, 4], [1, 5, 2], [3, 2, 1]]
)
def test_a_list_that_is_not_1_to_n_is_a_numbering_finding(items: list[int]) -> None:
    body = lines(*(f"{number}. Check it." for number in items))
    (item,) = [
        found for found in run_wf(body, "SK-WF-001").findings if found.data["reason"] == "numbering"
    ]
    assert dict(item.data) == {"reason": "numbering", "found": tuple(items)}
    assert item.message == (
        f"the steps are numbered {', '.join(map(str, items))}; "
        f"they must be numbered 1 to {len(items)}"
    )
    assert (item.line, item.col, item.span) == (5, 1, None)


@pytest.mark.parametrize("count", [2, 3, 11])
def test_a_list_numbered_1_to_n_has_no_numbering_finding(count: int) -> None:
    assert _numbering(numbered(count, "Check it.")) == []


def test_the_heading_steps_are_numbered_as_one_run() -> None:
    body = lines("## Step 1: Check it", "x", "## Step 3: Check it", "y", "## Step 4: Check it", "z")
    assert _numbering(body) == [(5, (1, 3, 4))]


def test_a_numbering_finding_comes_before_the_findings_of_the_steps_at_the_same_place() -> None:
    result = run_wf("2. Do it.\n3. Do it.\n", "SK-WF-001")
    assert [(item.data["reason"], item.line) for item in result.findings] == [
        ("numbering", 5),
        ("no_verify_cue", 5),
        ("no_verify_cue", 6),
    ]


def test_a_numbering_finding_is_suppressed_by_a_comment_on_its_own_line_only() -> None:
    on_line = f"2. Check it. {IGNORE_WF_001}\n3. Check it.\n"
    elsewhere = f"2. Check it.\n3. Check it. {IGNORE_WF_001}\n"
    first = run_wf(on_line, "SK-WF-001")
    assert [(item.data["reason"], item.suppressed) for item in first.findings] == [
        ("numbering", True)
    ]
    second = run_wf(elsewhere, "SK-WF-001")
    assert [(item.data["reason"], item.suppressed) for item in second.findings] == [
        ("numbering", False)
    ]


def test_a_long_run_shows_the_first_numbers_and_the_count() -> None:
    total = MAX_FOUND_NUMBERS + 10
    items = list(range(2, total + 2))
    body = lines(*(f"{number}. Check it." for number in items))
    (item,) = [
        found for found in run_wf(body, "SK-WF-001").findings if found.data["reason"] == "numbering"
    ]
    shown = items[:MAX_FOUND_NUMBERS]
    assert dict(item.data) == {"reason": "numbering", "found": tuple(shown), "count": total}
    assert item.message == (
        f"the steps are numbered {', '.join(map(str, shown))}, ...; "
        f"they must be numbered 1 to {total}"
    )


def test_a_run_of_exactly_the_limit_is_shown_whole_and_one_more_is_cut() -> None:
    whole = list(range(2, MAX_FOUND_NUMBERS + 2))
    body = lines(*(f"{number}. Check it." for number in whole))
    (item,) = [
        found for found in run_wf(body, "SK-WF-001").findings if found.data["reason"] == "numbering"
    ]
    assert dict(item.data) == {"reason": "numbering", "found": tuple(whole)}
    assert "..." not in item.message
    cut = list(range(2, MAX_FOUND_NUMBERS + 3))
    body = lines(*(f"{number}. Check it." for number in cut))
    (item,) = [
        found for found in run_wf(body, "SK-WF-001").findings if found.data["reason"] == "numbering"
    ]
    assert dict(item.data) == {
        "reason": "numbering",
        "found": tuple(cut[:MAX_FOUND_NUMBERS]),
        "count": len(cut),
    }


# --- WF-003 -------------------------------------------------------------------------------------


def test_no_table_is_at_the_heading_of_the_section() -> None:
    body = lines("# T", "", "## Troubleshooting", "", "Write nothing.")
    result = run_wf(body, "SK-WF-003")
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-003",
            "warn",
            "the error-recovery section has no table of failures and fixes",
            7,
            1,
            "add a table with a Failure and a Fix column under the heading",
            {"reason": "no_table"},
        )
    ]
    assert result.findings[0].span is None


@pytest.mark.parametrize(("valid", "total"), [(0, 1), (1, 1), (1, 3), (0, 0)])
def test_the_state_of_a_small_table_is_in_the_message_and_the_data(valid: int, total: int) -> None:
    pairs = [("a", "Fix the url")] * valid + [("b", "x")] * (total - valid)
    table = "| F | X |\n|---|---|\n" + "".join(f"| {a} | {b} |\n" for a, b in pairs)
    (item,) = run_wf(f"## Troubleshooting\n\n{table}", "SK-WF-003").findings
    assert item.message == (
        f"valid rows in the error-recovery table: {valid} of {total}; at least 2 are needed"
    )
    assert dict(item.data) == {"reason": "too_few_valid_rows", "valid": valid, "total": total}
    assert (item.line, item.col) == (7, 1)


def test_a_comment_anywhere_in_the_body_suppresses_every_finding_of_wf_003() -> None:
    for table in ("", "| F | X |\n|---|---|\n| a | Retry |\n"):
        result = run_wf(f"## Troubleshooting\n\n{table}\n{IGNORE_WF_003}\n", "SK-WF-003")
        (item,) = result.findings
        assert item.suppressed
        assert check_of(result, "SK-WF-003").status == "pass"


def test_a_comment_for_another_rule_does_not_suppress_wf_003() -> None:
    (item,) = run_wf(f"## Troubleshooting\n\n{IGNORE_WF_002}\n", "SK-WF-003").findings
    assert item.suppressed is False


@pytest.mark.parametrize(
    "body",
    ["text\n", "## Troubleshooting\n", "## Troubleshooting\n\n| a | b |\n|---|---|\n"],
)
def test_wf_003_gives_one_finding_at_most(body: str) -> None:
    assert len(run_wf(body, "SK-WF-003").findings) == 1


def test_wf_003_passes_a_section_with_two_valid_rows() -> None:
    table = "| a | b |\n|---|---|\n| x | Fix the url |\n| y | Read the log |\n"
    assert run_wf(f"## Troubleshooting\n\n{table}", "SK-WF-003").findings == ()


# --- WF-004 -------------------------------------------------------------------------------------


def test_five_steps_and_no_checklist_is_an_info_at_line_1() -> None:
    result = run_wf(numbered(5), "SK-WF-004")
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-004",
            "info",
            "5 steps and no - [ ] checklist",
            1,
            1,
            "add a checklist the model can tick off, one - [ ] line for each step",
            {"reason": "no_checklist", "steps": 5},
        )
    ]
    assert not result.findings[0].blocking
    assert check_of(result, "SK-WF-004").status == "fail"


@pytest.mark.parametrize(("steps", "fails"), [(0, False), (4, False), (5, True), (6, True)])
def test_the_checklist_is_wanted_from_five_steps(steps: int, fails: bool) -> None:
    body = numbered(steps) if steps else "text\n"
    assert ("no_checklist" in reasons(run_wf(body, "SK-WF-004"), "SK-WF-004")) is fails


def test_a_checklist_anywhere_satisfies_the_rule() -> None:
    assert run_wf(numbered(6) + "\n- [ ] done\n", "SK-WF-004").findings == ()
    assert run_wf("- [x] done\n\n" + numbered(6), "SK-WF-004").findings == ()


def test_the_steps_counted_are_all_the_steps_of_the_body() -> None:
    body = numbered(3) + "\ntext\n\n" + numbered(2)
    (item,) = run_wf(body, "SK-WF-004").findings
    assert dict(item.data)["steps"] == 5


@pytest.mark.parametrize(("count", "fails"), [(1, False), (99, False), (100, False), (101, True)])
def test_a_body_of_more_than_100_lines_wants_a_gotchas_heading(count: int, fails: bool) -> None:
    result = run_wf("x\n" * count, "SK-WF-004")
    assert ("no_gotchas" in reasons(result, "SK-WF-004")) is fails
    if not fails:
        return
    (item,) = result.findings
    assert shape(item) == (
        "SK-WF-004",
        "info",
        f"the body has {count} lines and no Gotchas section",
        1,
        1,
        "add a Gotchas heading for the pitfalls and the mistakes seen so far",
        {"reason": "no_gotchas", "lines": count, "limit": 100},
    )


def test_a_gotchas_heading_satisfies_a_long_body() -> None:
    assert run_wf("## Gotchas\n" + "x\n" * 150, "SK-WF-004").findings == ()


def test_the_lines_counted_are_the_lines_of_the_body_not_of_the_file() -> None:
    result = run_wf("x\n" * 100, "SK-WF-004")
    assert result.findings == ()
    assert result.stages is not None
    assert result.stages.stage2 is not None
    assert result.stages.stage2.body_lines == 100


def test_both_findings_of_wf_004_come_in_the_order_of_the_rule() -> None:
    result = run_wf(numbered(5) + "\n" + "x\n" * 100, "SK-WF-004")
    assert reasons(result, "SK-WF-004") == ["no_checklist", "no_gotchas"]
    assert [item.line for item in result.findings] == [1, 1]


@pytest.mark.parametrize("tier", ["domain", "core", "always-on"])
def test_wf_004_never_blocks_at_any_tier(tier: Tier) -> None:
    result = run_wf(numbered(5), "SK-WF-004", tier=tier)
    assert result.summary.gate == "pass"
    assert result.summary.blocking == 0


def test_an_info_finding_is_never_marked_suppressed() -> None:
    body = numbered(5) + f"\n{IGNORE_WF_001}\n"
    (item,) = run_wf(body, "SK-WF-004").findings
    assert item.suppressed is False


# --- tiers and blocking -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tier", "blocks"), [("domain", False), ("core", True), ("always-on", True)]
)
def test_wf_001_to_wf_003_warn_and_block_from_the_core_tier(tier: Tier, blocks: bool) -> None:
    result = run_wf("Just text.\n", tier=tier)
    found = {item.rule_id: item for item in result.findings}
    assert set(found) == set(WF_RULES[:3])
    for item in found.values():
        assert item.severity == "warn"
        assert item.blocking is blocks


# --- when a rule has no input -------------------------------------------------------------------


def test_a_skill_with_no_closing_delimiter_has_no_body_so_the_rules_are_skipped() -> None:
    text = "---\nname: demo\ndescription: x\n\n# T\n\n1. Do it.\n"
    result = lint_text(text, "SK-WF")
    for rule_id in WF_RULES:
        assert check_of(result, rule_id).status == "skipped"
    assert result.findings == ()
