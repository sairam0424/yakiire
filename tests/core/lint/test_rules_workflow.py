"""SK-WF-001 to SK-WF-004 on the fixtures and on the workflow oracles of the spec (S01 5.4, 5.5, 6).

The oracles are mutations of `checking-api-health`, a skill that passes every rule at every tier
(four steps of a fenced command and a sentence that checks it, and an error-recovery table of two
rows), and of `plug-skill`, whose single step has neither a cue nor a command. Each row of the
oracle table is one test: the findings of the four rules are compared as a whole, with the rule,
the severity, the reason, the step, the place of the finding and what it says.
"""

from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    check_of,
    copy_skill,
    edit_frontmatter,
    lint_folder,
    ran_statuses,
    shape,
    verdicts,
)
from tests.core.lint.workflow_helpers import (
    FIX_ROW_1,
    FIX_ROW_2,
    HEADING,
    SECTION,
    STEP_1,
    STEP_1_SENTENCE,
    STEP_2,
    STEP_3_SENTENCE,
    STEP_4,
    STEP_4_COMMAND,
    WF_RULES,
    fixture_text,
    fixture_variant,
    lines,
    lint_variant,
    reasons,
    run_wf,
    steps_of,
)
from tests.support.trees import copy_fixture
from yakiire.core.lint.models import Finding, SkillResult
from yakiire.core.skillfmt.constants import TIERS, Tier

SECTION_MESSAGE = "no error-recovery section with a table of failures and fixes"
FIRST_STEP_LINE = 8
TABLE_LINE = 39
IGNORE_WF_002 = '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->'
IGNORE_WF_003 = '<!-- yakiire:ignore SK-WF-003 reason="pure how-to, nothing can fail" -->'
REFERENCE_FRONT = "name: demo\ndescription: Use when asked.\nmetadata:\n  yakiire.kind: reference"


def _without_section(text: str) -> str:
    return text.split(SECTION)[0].rstrip("\n") + "\n"


def _statuses(result: SkillResult) -> dict[str, str]:
    return {rule_id: check_of(result, rule_id).status for rule_id in WF_RULES}


def _only(result: SkillResult) -> Finding:
    (item,) = result.findings
    return item


# --- the clean fixture --------------------------------------------------------------------------


def test_the_fixture_passes_the_four_rules_and_has_four_steps() -> None:
    result = lint_variant(fixture_text())
    assert result.findings == ()
    assert _statuses(result) == dict.fromkeys(WF_RULES, "pass")
    found = steps_of(fixture_text().split("---\n", 2)[2], first_line=5).steps
    assert [(step.number, step.line, step.last_line) for step in found] == [
        (1, 8, 14),
        (2, 15, 21),
        (3, 22, 28),
        (4, 29, 36),
    ]


@pytest.mark.parametrize("tier", TIERS)
def test_the_fixture_passes_every_rule_of_the_registry_at_every_tier(
    tier: Tier, tmp_path: Path
) -> None:
    result = lint_folder(copy_skill(tmp_path), tier=tier)
    assert result.findings == ()
    assert result.summary.rules_applicable == 44
    assert result.summary.rules_passed == 44
    assert result.summary.nonblocking_pass_ratio == 1.0
    assert result.summary.gate == "pass"


# --- the oracles of the spec --------------------------------------------------------------------


def test_oracle_1_renumbering_the_steps_to_1_2_4_5_is_a_numbering_finding() -> None:
    text = fixture_variant(
        ("3. Run the bundled smoke script:", "4. Run the bundled smoke script:"),
        (STEP_4, "5. Render the report:"),
    )
    result = lint_variant(text)
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-001",
            "warn",
            "the steps are numbered 1, 2, 4, 5; they must be numbered 1 to 4",
            FIRST_STEP_LINE,
            1,
            None,
            {"reason": "numbering", "found": (1, 2, 4, 5)},
        )
    ]


def test_oracle_2_a_sentence_that_says_nothing_after_the_command_of_step_3() -> None:
    result = lint_variant(fixture_variant((STEP_3_SENTENCE, "   Then move on.")))
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-001",
            "warn",
            "step 3: no soft-verify cue",
            22,
            1,
            None,
            {"step": 3, "reason": "no_verify_cue"},
        ),
        (
            "SK-WF-002",
            "warn",
            "step 3: no result check after the command",
            22,
            1,
            None,
            {"step": 3, "reason": "no_result_check"},
        ),
    ]


def test_oracle_3_four_actions_in_the_intro_of_step_2() -> None:
    intro = "2. Open the terminal. Set the variable. Write the URL. Run the probe:"
    result = lint_variant(fixture_variant((STEP_2, intro)))
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-001",
            "warn",
            "step 2: 4 actions; at most 3 are allowed",
            15,
            1,
            None,
            {"step": 2, "reason": "too_many_actions", "count": 4},
        )
    ]


def test_oracle_4_two_fixes_that_are_only_a_retry_are_zero_valid_rows_of_two() -> None:
    result = lint_variant(fixture_variant((FIX_ROW_1, "Try again."), (FIX_ROW_2, "Retry.")))
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-003",
            "warn",
            "valid rows in the error-recovery table: 0 of 2; at least 2 are needed",
            TABLE_LINE,
            1,
            None,
            {"reason": "too_few_valid_rows", "valid": 0, "total": 2},
        )
    ]


def test_oracle_5_deleting_a_row_leaves_one_valid_row_of_one() -> None:
    text = fixture_text().rstrip("\n").rsplit("\n", 1)[0] + "\n"
    item = _only(lint_variant(text))
    assert (item.rule_id, item.line, item.col) == ("SK-WF-003", TABLE_LINE, 1)
    assert dict(item.data) == {"reason": "too_few_valid_rows", "valid": 1, "total": 1}


def test_oracle_6_deleting_the_section_is_no_error_recovery_section_at_line_1() -> None:
    result = lint_variant(_without_section(fixture_text()))
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-003",
            "warn",
            SECTION_MESSAGE,
            1,
            1,
            None,
            {"reason": "no_error_recovery_section"},
        )
    ]


def test_oracle_7_deleting_the_command_block_of_step_4_is_no_command_for_step_4_only() -> None:
    result = lint_variant(fixture_variant((STEP_4_COMMAND, "")))
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-002",
            "warn",
            "step 4: no concrete command",
            29,
            1,
            None,
            {"step": 4, "reason": "no_command"},
        )
    ]


def test_oracle_8_a_trailing_sentence_replaced_by_done_is_no_result_check_for_step_1() -> None:
    text = fixture_variant(
        (STEP_1, "1. Validate the base URL (it must exit 0):"), (STEP_1_SENTENCE, "   Done.")
    )
    result = lint_variant(text)
    assert verdicts(result) == [("SK-WF-002", "warn", "no_result_check")]
    assert _only(result).data["step"] == 1
    assert check_of(result, "SK-WF-001").status == "pass"


def _step_4_replaced_by(block: str) -> str:
    old = fixture_text()
    return old[: old.index(STEP_4)] + block + old[old.index(SECTION) :]


def test_oracle_9_a_comment_in_step_4_suppresses_its_finding_and_the_rule_passes() -> None:
    text = _step_4_replaced_by(f"4. Confirm the summary to the user. {IGNORE_WF_002}\n\n")
    result = lint_variant(text, tier="core")
    item = _only(result)
    assert (item.rule_id, item.severity, item.data["reason"], item.data["step"]) == (
        "SK-WF-002",
        "warn",
        "no_command",
        4,
    )
    assert item.suppressed
    assert not item.blocking
    assert check_of(result, "SK-WF-002").status == "pass"
    assert result.summary.suppressed == 1
    assert (result.summary.warnings, result.summary.errors, result.summary.infos) == (0, 0, 0)
    assert result.summary.gate == "pass"


def test_oracle_9_the_comment_does_not_reach_another_step() -> None:
    text = _step_4_replaced_by("4. Confirm the summary to the user.\n\n")
    text = text.replace(
        "3. Run the bundled smoke script:", f"3. Run the bundled smoke script: {IGNORE_WF_002}"
    )
    item = _only(lint_variant(text, tier="core"))
    assert (item.data["step"], item.suppressed, item.blocking) == (4, False, True)


def _commented_how_to() -> str:
    text = _without_section(fixture_text())
    return text.replace(f"{HEADING}\n", f"{HEADING}\n{IGNORE_WF_003}\n", 1)


@pytest.mark.parametrize("tier", ["domain", "core"])
def test_oracle_10_a_comment_after_the_heading_suppresses_the_absence_of_the_section(
    tier: Tier,
) -> None:
    result = lint_variant(_commented_how_to(), tier=tier)
    item = _only(result)
    assert (item.rule_id, item.line, item.col) == ("SK-WF-003", 1, 1)
    assert item.data["reason"] == "no_error_recovery_section"
    assert item.suppressed
    assert not item.blocking
    assert check_of(result, "SK-WF-003").status == "pass"
    assert result.summary.suppressed == 1
    assert result.summary.gate == "pass"


def test_oracle_10_at_tier_always_on_the_comment_is_ignored_and_the_finding_blocks() -> None:
    result = lint_variant(_commented_how_to(), tier="always-on")
    item = _only(result)
    assert not item.suppressed
    assert item.blocking
    assert check_of(result, "SK-WF-003").status == "fail"
    assert (result.summary.gate, result.summary.suppressed) == ("fail", 0)
    assert result.ignored_comments == 1


def test_oracle_11_a_body_that_is_only_a_fence_of_numbered_lines_has_no_steps() -> None:
    body = "```\n1. a\n2. b\n3. c\n```\n"
    result = run_wf(body)
    assert steps_of(body).steps == ()
    assert [(item.rule_id, item.line, item.col) for item in result.findings] == [
        ("SK-WF-001", 1, 1),
        ("SK-WF-002", 1, 1),
        ("SK-WF-003", 1, 1),
    ]
    assert reasons(result, "SK-WF-001") == ["no_steps"]
    assert reasons(result, "SK-WF-002") == ["no_steps"]
    assert check_of(result, "SK-WF-001").status == "fail"
    assert check_of(result, "SK-WF-002").status == "fail"


def test_oracle_12_a_fence_at_column_zero_ends_the_list_and_the_remainder_is_numbered_2_3() -> None:
    body = lines("1. one", "", "```", "1. a", "2. b", "3. c", "```", "", "2. two", "3. three")
    result = run_wf(body, "SK-WF-001")
    assert len(steps_of(body).steps) == 2
    numbering = [item for item in result.findings if item.data["reason"] == "numbering"]
    assert [dict(item.data) for item in numbering] == [{"reason": "numbering", "found": (2, 3)}]


def test_oracle_12_the_same_fence_indented_by_three_leaves_three_steps_and_no_numbering() -> None:
    body = lines(
        "1. one", "", "   ```", "   1. a", "   2. b", "   3. c", "   ```", "", "2. two", "3. three"
    )
    result = run_wf(body, "SK-WF-001")
    assert len(steps_of(body).steps) == 3
    assert "numbering" not in reasons(result, "SK-WF-001")


HEADING_STEPS = lines(
    "## Step 1: Install",
    "",
    "```bash",
    "uv sync",
    "```",
    "",
    "Expect the install to finish without errors.",
    "",
    "## Step 2: Test",
    "",
    "```bash",
    "uv run pytest",
    "```",
    "",
    "It should print the number of passed tests.",
    "",
    "## Troubleshooting",
    "",
    "| Failure | Fix |",
    "|---|---|",
    "| uv missing | Install uv first |",
    "| tests fail | Read the output |",
)


def test_oracle_13_two_step_headings_and_a_troubleshooting_table_pass_all_three() -> None:
    result = run_wf(HEADING_STEPS)
    assert result.findings == ()
    assert _statuses(result) == dict.fromkeys(WF_RULES, "pass")
    assert [step.kind for step in steps_of(HEADING_STEPS).steps] == ["heading", "heading"]


def test_oracle_14_applicable_falls_from_44_to_40_for_a_reference_skill(tmp_path: Path) -> None:
    plain = copy_fixture("skills/plug-skill", tmp_path / "plain" / "plug-skill")
    assert lint_folder(plain).summary.rules_applicable == 44
    exempt = copy_fixture("skills/plug-skill", tmp_path / "exempt" / "plug-skill")
    edit_frontmatter(exempt, {"metadata": "{yakiire.kind: reference}"})
    result = lint_folder(exempt)
    assert result.summary.rules_applicable == 40
    assert result.summary.rules_passed == 40
    assert result.findings == ()
    assert _statuses(result) == dict.fromkeys(WF_RULES, "n/a")


# --- plug-skill: the golden of the spec ---------------------------------------------------------


def _plug(tmp_path: Path, tier: Tier) -> SkillResult:
    root = copy_fixture("skills/plug-skill", tmp_path / "plug-skill")
    return lint_folder(root, tier=tier)


def test_plug_skill_has_the_three_findings_of_the_golden_in_report_order(tmp_path: Path) -> None:
    result = _plug(tmp_path, "domain")
    assert [shape(item) for item in result.findings] == [
        (
            "SK-WF-003",
            "warn",
            SECTION_MESSAGE,
            1,
            1,
            None,
            {"reason": "no_error_recovery_section"},
        ),
        (
            "SK-WF-001",
            "warn",
            "step 1: no soft-verify cue",
            8,
            1,
            None,
            {"step": 1, "reason": "no_verify_cue"},
        ),
        (
            "SK-WF-002",
            "warn",
            "step 1: no concrete command",
            8,
            1,
            None,
            {"step": 1, "reason": "no_command"},
        ),
    ]
    assert [item.file for item in result.findings] == ["skill/SKILL.md"] * 3


def _data_keys(item: Finding) -> list[str]:
    data = item.to_dict()["data"]
    assert isinstance(data, dict)
    return list(data)


def test_the_json_of_the_three_findings_is_the_golden_of_the_spec_but_for_the_message(
    tmp_path: Path,
) -> None:
    golden = [
        ("SK-WF-003", 1, {"reason": "no_error_recovery_section"}),
        ("SK-WF-001", 8, {"step": 1, "reason": "no_verify_cue"}),
        ("SK-WF-002", 8, {"step": 1, "reason": "no_command"}),
    ]
    result = _plug(tmp_path, "domain")
    found = [
        {key: value for key, value in item.to_dict().items() if key != "message"}
        for item in result.findings
    ]
    assert found == [
        {
            "rule_id": rule_id,
            "severity": "warn",
            "blocking": False,
            "suppressed": False,
            "source": "yakiire",
            "file": "skill/SKILL.md",
            "line": line,
            "col": 1,
            "hint": None,
            "data": data,
        }
        for rule_id, line, data in golden
    ]
    assert [_data_keys(item) for item in result.findings] == [
        ["reason"],
        ["step", "reason"],
        ["step", "reason"],
    ]


def test_plug_skill_at_domain_has_the_counts_of_the_golden(tmp_path: Path) -> None:
    summary = _plug(tmp_path, "domain").summary
    assert (summary.errors, summary.warnings, summary.infos) == (0, 3, 0)
    assert (summary.rules_applicable, summary.rules_passed) == (44, 41)
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (26, 23)
    assert summary.nonblocking_pass_ratio == 0.8846
    assert (summary.gate, summary.blocking) == ("pass", 0)


def test_plug_skill_at_core_blocks_on_the_three_warnings(tmp_path: Path) -> None:
    result = _plug(tmp_path, "core")
    summary = result.summary
    assert (summary.gate, summary.blocking) == ("fail", 3)
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (14, 14)
    assert summary.nonblocking_pass_ratio == 1.0
    assert all(item.blocking for item in result.findings)


# --- the reference exemption --------------------------------------------------------------------


def test_a_reference_skill_has_no_verdict_from_any_of_the_four_rules() -> None:
    result = run_wf("Just reference text.\n", front=REFERENCE_FRONT)
    assert result.findings == ()
    assert _statuses(result) == dict.fromkeys(WF_RULES, "n/a")
    assert ran_statuses(result) == {}


@pytest.mark.parametrize(
    "metadata",
    [
        "metadata:\n  yakiire.kind: Reference",
        "metadata:\n  yakiire.kind: REFERENCE",
        "metadata:\n  yakiire.kind: references",
        "metadata:\n  yakiire.kind: skill",
        'metadata:\n  yakiire.kind: ""',
        "metadata:\n  yakiire.kind: [reference]",
        "metadata:\n  yakiire.kind: true",
        "metadata:\n  yakiire.kind:",
        "metadata:\n  kind: reference",
        "metadata:\n  yakiire:\n    kind: reference",
        "metadata:\n  Yakiire.kind: reference",
        "metadata:\n  yakiire.kind: other\n  kind: reference",
        "metadata: [reference]",
        "metadata: reference",
        "metadata: yakiire.kind",
        "metadata:",
        "yakiire.kind: reference",
        "kind: reference",
    ],
)
def test_only_the_exact_key_and_value_under_metadata_make_a_skill_a_reference(
    metadata: str,
) -> None:
    front = f"name: demo\ndescription: Use when asked.\n{metadata}"
    result = run_wf("Just text.\n", front=front)
    assert [check_of(result, rule_id).status for rule_id in WF_RULES[:3]] == ["fail"] * 3


def test_a_skill_whose_frontmatter_did_not_load_is_not_a_reference_and_is_checked() -> None:
    result = run_wf("Just text.\n", front="name: demo\ndescription: Use when: asked")
    assert [check_of(result, rule_id).status for rule_id in WF_RULES] == [
        "fail",
        "fail",
        "fail",
        "pass",
    ]
