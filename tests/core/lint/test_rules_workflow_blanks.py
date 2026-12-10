"""The workflow rules on blank input and on very long text (S01 5.5).

A body of one blank (a space, a tab, a newline) or of nothing has no steps and no section; an item
of a list that holds only a blank is still a step, with no cue and no command; a blank is no first
cell, no fix, no heading and no command. Nothing the author wrote is ever shown in a message or in
the data of a finding, so a text of ten thousand characters in a step, a heading or a cell changes
neither: the findings of the long text are the findings of the short one.
"""

import pytest

from tests.core.lint.helpers import check_of, shape
from tests.core.lint.workflow_helpers import WF_RULES, lines, reasons, rows, run_wf, steps_of
from yakiire.core.lint.rules.workflow_steps import (
    error_table_state,
    find_command,
    has_checklist,
    has_gotchas_heading,
)

BLANK_BODIES = {
    "nothing": "",
    "a space": " ",
    "a tab": "\t",
    "a newline": "\n",
    "two newlines": "\n\n",
    "a line of blanks": " \t \n",
    "blanks and newlines": "\n \n\t\n",
}
EMPTY_ITEMS = {
    "a space": "1. \n2. \n",
    "a tab": "1.\t\n2.\t\n",
    "nothing": "1.\n2.\n",
    "a tab and a space": "1. \t\n2. \t\n",
}
LONG = 10_000
LONG_FIX = 5_000  # words of one fix: the whole body stays under the cap of the workflow rules
LONG_RUN = 5_000  # repeats of one word in a step, for the same reason
MANY_STEPS = 3_000  # items of one list, for the same reason
HEADER = "| Failure | Fix |\n|---|---|\n"


# --- a body of blanks ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", list(BLANK_BODIES.values()), ids=list(BLANK_BODIES))
def test_a_body_of_blanks_has_no_steps_and_no_section(body: str) -> None:
    result = run_wf(body)
    assert steps_of(body).steps == ()
    assert [(item.rule_id, item.line, item.col) for item in result.findings] == [
        ("SK-WF-001", 1, 1),
        ("SK-WF-002", 1, 1),
        ("SK-WF-003", 1, 1),
    ]
    assert [item.data["reason"] for item in result.findings] == [
        "no_steps",
        "no_steps",
        "no_error_recovery_section",
    ]
    assert check_of(result, "SK-WF-004").status == "pass"


@pytest.mark.parametrize("body", list(BLANK_BODIES.values()), ids=list(BLANK_BODIES))
def test_a_body_of_blanks_has_no_table_no_checklist_and_no_gotchas(body: str) -> None:
    assert error_table_state(body, 1).kind == "no_section"
    assert not has_checklist(body)
    assert not has_gotchas_heading(body)


# --- items and headings of blanks ---------------------------------------------------------------


@pytest.mark.parametrize("body", list(EMPTY_ITEMS.values()), ids=list(EMPTY_ITEMS))
def test_a_list_of_empty_items_is_two_steps_with_no_cue_and_no_command(body: str) -> None:
    found = steps_of(body)
    assert [(step.number, step.parts) for step in found.steps] == [(1, ()), (2, ())]
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert [(item.rule_id, item.data["step"], item.data["reason"]) for item in result.findings] == [
        ("SK-WF-001", 1, "no_verify_cue"),
        ("SK-WF-002", 1, "no_command"),
        ("SK-WF-001", 2, "no_verify_cue"),
        ("SK-WF-002", 2, "no_command"),
    ]


@pytest.mark.parametrize("blank", ["", " ", "\t", "  \t"], ids=["none", "space", "tab", "mixed"])
def test_a_heading_of_blanks_is_neither_a_step_a_filter_nor_a_section(blank: str) -> None:
    body = f"##{blank}\n\n1. a\n2. b\n"
    assert [step.kind for step in steps_of(body).steps] == ["list", "list"]
    assert error_table_state(
        f"##{blank}\n\n{HEADER}{rows([('a', 'Fix the url')] * 2)}", 1
    ).kind == ("no_section")
    assert not has_gotchas_heading(f"##{blank}\n")


# --- code of blanks -----------------------------------------------------------------------------


@pytest.mark.parametrize("content", [" ", "\t", " \t ", "\n", "\n \n"], ids=repr)
def test_a_fence_without_a_language_that_holds_only_blanks_is_no_command(content: str) -> None:
    body = (
        "1. Do:\n\n   ```\n"
        + "".join(f"   {line}\n" for line in content.split("\n"))
        + "   ```\n2. x\n"
    )
    (step, _) = steps_of(body).steps
    assert find_command(step) is None


@pytest.mark.parametrize("content", [" ", "\t", "\n"], ids=repr)
def test_a_fence_of_a_shell_language_is_a_command_even_when_it_holds_only_blanks(
    content: str,
) -> None:
    body = (
        "1. Do:\n\n   ```bash\n"
        + "".join(f"   {line}\n" for line in content.split("\n"))
        + "   ```\n2. x\n"
    )
    (step, _) = steps_of(body).steps
    assert find_command(step) is not None


@pytest.mark.parametrize("code", [" ", "  ", " \t"], ids=repr)
def test_an_inline_code_span_of_blanks_is_no_command(code: str) -> None:
    (step, _) = steps_of(f"1. Run `{code}` now.\n2. x\n").steps
    assert find_command(step) is None


# --- cells of blanks ----------------------------------------------------------------------------


def _valid(pairs: list[tuple[str, str]]) -> int:
    return error_table_state(f"## Troubleshooting\n\n{HEADER}{rows(pairs)}", 1).valid


@pytest.mark.parametrize("blank", ["", " ", "&nbsp;", "` `", "`  `"], ids=repr)
def test_a_first_cell_of_blanks_makes_the_row_invalid(blank: str) -> None:
    assert _valid([(blank, "Fix the url"), ("b", "Fix the url")]) == 1
    assert _valid([(blank, "Fix the url"), (blank, "Fix the url")]) == 0


@pytest.mark.parametrize("blank", ["", " ", "&nbsp;", "` `", "&nbsp; &nbsp;"], ids=repr)
def test_a_last_cell_of_blanks_makes_the_row_invalid(blank: str) -> None:
    assert _valid([("a", blank), ("b", "Fix the url")]) == 1
    assert _valid([("a", blank), ("b", blank)]) == 0


def test_a_cell_of_a_word_between_blanks_is_one_word() -> None:
    assert _valid([("a", "&nbsp;Fix&nbsp;"), ("b", " \tFix\t ")]) == 0
    assert _valid([("a", "&nbsp;Fix&nbsp;it"), ("b", "Fix&nbsp;it")]) == 2


# --- long text ----------------------------------------------------------------------------------


def test_a_step_of_a_very_long_line_gives_the_findings_of_a_short_one() -> None:
    short = run_wf("1. Do it.\n2. Do it.\n")
    long = run_wf(f"1. Do it {'x' * LONG}.\n2. Do it {'y' * LONG}.\n")
    assert [shape(item) for item in long.findings] == [shape(item) for item in short.findings]
    assert max(len(item.message) for item in long.findings) < 100


def test_a_heading_step_of_a_very_long_heading_shows_none_of_it() -> None:
    body = lines(f"## Step 1: {'h' * LONG}", "x", f"## Step 2: {'k' * LONG}", "y")
    short = run_wf(lines("## Step 1: h", "x", "## Step 2: k", "y"))
    long = run_wf(body)
    assert [shape(item) for item in long.findings] == [shape(item) for item in short.findings]
    for item in long.findings:
        assert "hhhh" not in item.message
        assert "hhhh" not in repr(dict(item.data))
        assert item.hint is None


def test_a_very_long_fix_is_a_fix_and_a_very_long_failure_is_a_failure() -> None:
    rows_ = [("f" * LONG, "word " * LONG_FIX), ("g" * LONG, "z" * LONG + " " + "z" * LONG)]
    assert _valid(rows_) == 2
    result = run_wf(f"## Troubleshooting\n\n{HEADER}{rows(rows_[:1])}", "SK-WF-003")
    (item,) = result.findings
    assert dict(item.data) == {"reason": "too_few_valid_rows", "valid": 1, "total": 1}
    assert "ffff" not in item.message


def test_the_numbers_shown_are_cut_however_many_steps_there_are() -> None:
    body = lines(*(f"{number}. Check it." for number in range(2, MANY_STEPS)))
    result = run_wf(body, "SK-WF-001")
    (item,) = [found for found in result.findings if found.data["reason"] == "numbering"]
    found = dict(item.data)["found"]
    assert isinstance(found, tuple)
    assert found == tuple(range(2, 52))
    assert dict(item.data)["count"] == MANY_STEPS - 2
    assert len(item.message) < 400


def test_a_very_long_run_of_one_word_has_no_sentence_and_no_cue() -> None:
    result = run_wf(f"1. {'word' * LONG_RUN}\n2. {'word ' * LONG_RUN}\n", "SK-WF-001", "SK-WF-002")
    assert reasons(result, "SK-WF-001") == ["no_verify_cue", "no_verify_cue"]
    assert reasons(result, "SK-WF-002") == ["no_command", "no_command"]


def test_a_cue_at_the_very_end_of_a_very_long_step_is_found() -> None:
    body = f"1. Run `uv sync`. {'word ' * LONG}and check the exit code\n2. Run `ls` and check it.\n"
    result = run_wf(body, "SK-WF-001", "SK-WF-002")
    assert result.findings == ()


def test_every_rule_runs_on_a_body_of_blanks_and_long_lines_without_an_internal_error() -> None:
    result = run_wf(" " * LONG + "\n" + "\t" * LONG + "\n" + "1. " + " " * LONG + "\n")
    assert result.internal_errors == ()
    for rule_id in WF_RULES:
        assert check_of(result, rule_id).status in ("pass", "fail")
