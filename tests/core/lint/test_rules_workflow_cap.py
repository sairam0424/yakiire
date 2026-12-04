"""The size cap of the workflow rules (S01 5.5, plan S7, HT-20).

markdown-it-py was measured on pathological bodies of 1 MiB before the cap was chosen: `![`
repeated took 9.3 s, `[` repeated 5.9 s, `[a](` repeated 4.6 s, 100,000 lines of `- x` 3.9 s, and
the time grows in step with the size. The workflow rules therefore read a body of at most
`MAX_WORKFLOW_BODY_CHARS` characters, which keeps the worst of those payloads near one second; a
longer body is no verdict from any of the four rules and the run is partial, exactly as for a rule
that raises. The sweep that holds the time to the limit is marked slow, like every test that reads a
clock; the rest is deterministic.
"""

import time
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from tests.core.lint.helpers import check_of, context, copy_skill, skill_text
from tests.core.lint.workflow_helpers import WF_RULES
from yakiire.core.lint.engine import lint_paths, lint_skill
from yakiire.core.lint.gate import exit_code
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.workflow_steps import (
    MAX_FOUND_NUMBERS,
    MAX_NUMBER_DIGITS,
    MAX_WORKFLOW_BODY_CHARS,
    WF_CHECKLIST_MIN_STEPS,
    WF_LONG_BODY_LINES,
    WorkflowBodyTooLarge,
    body_tokens,
    count_actions,
    error_table_state,
    extract_steps,
    find_command,
    has_checklist,
    has_gotchas_heading,
    has_result_check,
    has_verify_cue,
)
from yakiire.core.skillfmt.errors import YakiireLintError
from yakiire.core.skillfmt.parser import parse_text

FM = "name: demo\ndescription: Use when asked."
SWEEP_LIMIT_S = 3.0
SWEEP_CHARS = 16_384
OVER = MAX_WORKFLOW_BODY_CHARS + 1
FILL = "x" * 40 + "\n"


def _lint(body: str) -> SkillResult:
    skill = parse_text(skill_text(FM, body), dir_name="demo")
    return lint_skill(skill, context(select=("SK-WF",)), display="skill")


def _over_the_cap() -> str:
    return FILL * (OVER // len(FILL) + 1)


# --- the numbers --------------------------------------------------------------------------------


def test_the_limits_are_the_ones_the_module_documents() -> None:
    assert MAX_WORKFLOW_BODY_CHARS == 131_072
    assert MAX_FOUND_NUMBERS == 50
    assert MAX_NUMBER_DIGITS == 9
    assert WF_LONG_BODY_LINES == 100
    assert WF_CHECKLIST_MIN_STEPS == 5


def test_the_error_of_the_cap_is_an_error_of_the_lint_code() -> None:
    assert issubclass(WorkflowBodyTooLarge, YakiireLintError)


# --- the cap ------------------------------------------------------------------------------------


def test_a_body_of_exactly_the_cap_is_read() -> None:
    body = "a" * MAX_WORKFLOW_BODY_CHARS
    assert len(body_tokens(body)) == 3
    assert extract_steps(body, 1).steps == ()


def test_a_body_of_one_character_more_is_refused_with_the_sizes_in_the_message() -> None:
    with pytest.raises(WorkflowBodyTooLarge) as caught:
        body_tokens("a" * OVER)
    assert str(caught.value) == (
        "the body has 131,073 characters; the workflow rules read at most 131,072"
    )


@pytest.mark.parametrize(
    "call",
    [
        lambda body: extract_steps(body, 1),
        lambda body: error_table_state(body, 1),
        lambda body: has_checklist(body),
        lambda body: has_gotchas_heading(body),
    ],
    ids=["steps", "table", "checklist", "gotchas"],
)
def test_every_reader_of_a_body_refuses_one_over_the_cap_and_reads_one_at_it(
    call: Callable[[str], object],
) -> None:
    call("a" * MAX_WORKFLOW_BODY_CHARS)
    with pytest.raises(WorkflowBodyTooLarge):
        call("a" * OVER)


def test_the_cap_counts_characters_not_bytes() -> None:
    assert len(body_tokens("é" * MAX_WORKFLOW_BODY_CHARS)) == 3
    with pytest.raises(WorkflowBodyTooLarge):
        body_tokens("é" * OVER)
    with pytest.raises(WorkflowBodyTooLarge):
        body_tokens("\U0001f600" * OVER)


def test_a_blank_body_over_the_cap_is_refused_too() -> None:
    assert body_tokens("\n" * MAX_WORKFLOW_BODY_CHARS) == ()
    with pytest.raises(WorkflowBodyTooLarge):
        body_tokens("\n" * OVER)


# --- what the run does --------------------------------------------------------------------------


def test_a_body_at_the_cap_is_judged_and_the_run_is_whole() -> None:
    result = _lint("x" * MAX_WORKFLOW_BODY_CHARS)
    assert result.internal_errors == ()
    assert result.partial is False
    assert [check_of(result, rule_id).status for rule_id in WF_RULES] == [
        "fail",
        "fail",
        "fail",
        "pass",
    ]


def test_a_body_over_the_cap_gives_no_verdict_and_makes_the_run_partial() -> None:
    result = _lint(_over_the_cap())
    assert result.partial is True
    assert result.findings == ()
    assert [check_of(result, rule_id).status for rule_id in WF_RULES] == ["skipped"] * 4
    assert [(item.rule_id, item.file) for item in result.internal_errors] == [
        (rule_id, "skill/SKILL.md") for rule_id in WF_RULES
    ]
    for item in result.internal_errors:
        assert item.exception.startswith("WorkflowBodyTooLarge: the body has ")
        assert item.exception.endswith("characters; the workflow rules read at most 131,072")


def test_the_other_rules_still_run_on_a_body_over_the_cap() -> None:
    skill = parse_text(skill_text(FM, _over_the_cap()), dir_name="demo")
    result = lint_skill(skill, context(select=("SK-BODY",)), display="skill")
    assert result.internal_errors == ()
    assert check_of(result, "SK-BODY-003").status == "pass"


def test_a_skill_file_over_the_cap_is_partial_with_exit_code_3(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    (root / "SKILL.md").write_text(
        skill_text("name: checking-api-health\ndescription: Use when asked.", _over_the_cap()),
        encoding="utf-8",
    )
    report = lint_paths([root], context(select=("SK-WF",)))
    assert report.coverage == "partial"
    assert len(report.internal_errors) == 4
    assert exit_code(report, "blocking") == 3


# --- the parts of the sweep that are no clock ---------------------------------------------------


def _payloads(size: int) -> Mapping[str, str]:
    def fill(unit: str) -> str:
        return unit * (size // len(unit))

    return {
        "brackets": fill("["),
        "bang brackets": fill("!["),
        "stars": fill("*"),
        "backticks": fill("`"),
        "link opens": fill("[a]("),
        "lt": fill("<"),
        "quote lines": fill("> x\n"),
        "dash lines": fill("- x\n"),
        "ordered lines": fill("1. x\n"),
        "bare ordered lines": fill("1.\n"),
        "fences": fill("```\n"),
        "fenced blocks": fill("```bash\nx\n```\n"),
        "headings": fill("# h\n"),
        "step headings": fill("## Step 1\n"),
        "table rows": "| a | b |\n|---|---|\n" + fill("| x | y |\n"),
        "one wide table": "|" + "x|" * (size // 2) + "\n|" + "-|" * (size // 2) + "\n",
        "trailing spaces": fill("a  \n"),
        "nested lists": "".join("  " * depth + "- x\n" for depth in range(200)),
        "nested ordered lists": "".join("   " * depth + "1. x\n" for depth in range(200)),
        "reference definitions": fill("[a]: b\n"),
        "emphasis": fill("*a_"),
        "blanks": fill("\n"),
        "tabs": fill("\t"),
        "numbered 1.": fill("1. "),
    }


PAYLOAD_NAMES = tuple(_payloads(1024))


def _read_everything(body: str) -> None:
    found = extract_steps(body, 1)
    for step in found.steps[:50]:
        count_actions(step)
        has_verify_cue(step)
        command = find_command(step)
        if command is not None:
            has_result_check(step, command)
    error_table_state(body, 1)
    has_checklist(body)
    has_gotchas_heading(body)


@pytest.mark.parametrize("name", PAYLOAD_NAMES)
def test_each_pathological_payload_is_read_by_every_function_without_error(name: str) -> None:
    _read_everything(_payloads(SWEEP_CHARS)[name])


@pytest.mark.parametrize("name", PAYLOAD_NAMES)
def test_each_pathological_payload_gives_the_rules_a_verdict_and_no_internal_error(
    name: str,
) -> None:
    result = _lint(_payloads(SWEEP_CHARS)[name])
    assert result.internal_errors == ()


# --- the clock ----------------------------------------------------------------------------------


@pytest.mark.slow
@pytest.mark.parametrize("name", PAYLOAD_NAMES)
def test_a_pathological_body_of_the_cap_costs_the_four_rules_under_the_limit(name: str) -> None:
    body = _payloads(MAX_WORKFLOW_BODY_CHARS)[name]
    started = time.perf_counter()
    result = _lint(body[:MAX_WORKFLOW_BODY_CHARS])
    elapsed = time.perf_counter() - started
    assert result.internal_errors == ()
    assert elapsed < SWEEP_LIMIT_S, f"{name}: {elapsed:.2f} s"
