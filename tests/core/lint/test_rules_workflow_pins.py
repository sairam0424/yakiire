"""What a mutation sweep of the workflow rules left open (S01 5.5).

Each test holds one place where a changed line of `workflow_steps` or `workflow` did not turn any
earlier test red: the end of a heading step that is nested three deep, the ordinal of a heading
step, an item that starts with a fence, an inline code span in the middle of a sentence, the first
line of a fence that is a lone prompt, and the last cell of a wide table when the cell before it
is the good one; then a run of blanks inside a heading that is compared with the words of a
non-procedure heading, a sentence that starts with a blank before its connective, and the last line
of a body that ends without a line feed.
"""

import pytest

from tests.core.lint.workflow_helpers import first_step, lines, run_wf, steps_of
from yakiire.core.lint.rules.workflow_steps import (
    count_actions,
    error_table_state,
    find_command,
    has_checklist,
)

HEADER3 = "| Failure | Fix | Note |\n|---|---|---|\n"


def rows3(triples: list[tuple[str, str, str]]) -> str:
    return lines(*(f"| {a} | {b} | {c} |" for a, b, c in triples))


# --- heading steps ------------------------------------------------------------------------------


def test_a_step_heading_ends_at_the_next_heading_of_its_level_or_above_when_nested_three_deep() -> (
    None
):
    body = lines("# Step 1: a", "x", "## Step 2: b", "y", "### Step 3: c", "z", "## Step 4: d", "w")
    found = steps_of(body)
    assert [(step.number, step.line, step.last_line) for step in found.steps] == [
        (1, 1, 8),
        (2, 3, 6),
        (3, 5, 6),
        (4, 7, 8),
    ]


def test_a_step_heading_ends_where_a_heading_of_a_higher_level_starts_after_deeper_ones() -> None:
    body = lines("### Step 1: a", "## Step 2: b", "#### Step 3: c", "### d", "# e", "f")
    found = steps_of(body)
    assert [(step.number, step.line, step.last_line) for step in found.steps] == [
        (1, 1, 1),
        (2, 2, 4),
        (3, 3, 3),
    ]


def test_the_ordinals_of_heading_steps_run_from_1() -> None:
    body = lines("## Step 3: a", "x", "## Step 1: b", "y", "## Step 2: c", "z")
    found = steps_of(body)
    assert [(step.ordinal, step.number) for step in found.steps] == [(1, 3), (2, 1), (3, 2)]


def test_a_finding_of_a_heading_step_names_it_by_its_ordinal_not_its_number() -> None:
    result = run_wf("## Step 5: Do it\n\n## Step 7: Do it\n", "SK-WF-002")
    assert [(item.data["step"], item.message) for item in result.findings] == [
        (1, "step 1: no concrete command"),
        (2, "step 2: no concrete command"),
    ]


# --- parts of an item ---------------------------------------------------------------------------


def test_an_item_that_starts_with_a_fence_has_the_fence_as_its_first_part() -> None:
    step = first_step("1. ```bash\n   uv sync\n   ```\n2. b\n")
    assert [(part.kind, part.lang) for part in step.parts] == [("fence", "bash")]
    assert find_command(step) == 0


def test_an_item_that_starts_with_an_indented_code_block_has_it_as_its_first_part() -> None:
    step = first_step("1.     git status\n2. b\n")
    assert [part.kind for part in step.parts if part.kind != "break"] == ["fence"]
    assert find_command(step) == 0


# --- sentences ----------------------------------------------------------------------------------


def _item(*item_lines: str) -> str:
    head, *rest = item_lines
    return f"1. {head}\n" + "".join(f"   {line}\n" for line in rest) + "2. next\n"


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("Run `a` and open `b`.", 1),
        ("Run `a` then open b.", 1),
        ("Run `a`. Then open `b`.", 2),
        ("Open `a`, `b` and `c`.", 1),
        ("Open `a` Run `b` Save `c`.", 1),
    ],
)
def test_an_inline_code_span_does_not_end_a_sentence(text: str, count: int) -> None:
    assert count_actions(first_step(_item(text))) == count


# --- a command that starts with a prompt --------------------------------------------------------


def test_a_prompt_alone_on_the_first_line_of_a_fence_is_not_a_command_for_what_follows() -> None:
    body = _item("Do:", "", "```", "$", "git status", "```")
    assert find_command(first_step(body)) is None
    assert find_command(first_step(_item("Do:", "", "```", "$ git status", "```"))) is not None


# --- a table of three columns -------------------------------------------------------------------


def test_the_last_cell_decides_even_when_the_one_before_it_is_a_good_fix() -> None:
    table = HEADER3 + rows3([("x", "Fix the url", "y"), ("z", "Read the log", "w")])
    state = error_table_state(f"## Troubleshooting\n\n{table}", 1)
    assert (state.kind, state.valid, state.total) == ("too_few_rows", 0, 2)


def test_the_last_cell_decides_when_it_is_the_good_one() -> None:
    table = HEADER3 + rows3([("x", "y", "Fix the url"), ("z", "w", "Read the log")])
    state = error_table_state(f"## Troubleshooting\n\n{table}", 1)
    assert (state.kind, state.valid, state.total) == ("ok", 2, 2)


# --- blanks inside a heading and at the start of a sentence -------------------------------------


@pytest.mark.parametrize(
    "heading",
    ["When  to use", "When\tto\tuse", "When  to   use", "Error  recovery", "Failure \t modes"],
)
def test_a_run_of_blanks_in_a_heading_is_one_blank_when_the_heading_is_compared(
    heading: str,
) -> None:
    assert steps_of(f"## {heading}\n\n1. Run a.\n2. Run b.\n").steps == ()
    assert len(steps_of("## Steps\n\n1. Run a.\n2. Run b.\n").steps) == 2


@pytest.mark.parametrize(
    "text", ["&nbsp;Then run it.", "&#32;Then run it.", "![ Then run it.](x.png)"]
)
def test_a_sentence_that_starts_with_a_blank_is_read_from_its_first_word(text: str) -> None:
    assert count_actions(first_step(_item(text))) == 1


# --- the last line of a body that has no final line feed ----------------------------------------


def test_a_heading_step_on_the_last_line_of_a_body_without_a_line_feed_ends_on_it() -> None:
    found = steps_of("## Step 1\nx\n## Step 2", first_line=5)
    assert [(step.line, step.last_line) for step in found.steps] == [(5, 6), (7, 7)]


def test_an_empty_last_item_of_a_body_without_a_line_feed_ends_on_its_own_line() -> None:
    found = steps_of("1. a\n2.", first_line=5)
    assert [(step.line, step.last_line) for step in found.steps] == [(5, 5), (6, 6)]


# --- prose is no command, a comment is no heading text, a row needs two cells ---------------------


@pytest.mark.parametrize(
    "text",
    ["git status is what the tool shows.", "uv sync", "./run.sh is the script", "scripts/x.py"],
)
def test_prose_that_starts_like_a_command_is_no_command(text: str) -> None:
    assert find_command(first_step(_item(text))) is None
    assert find_command(first_step(_item("Do it:", "", text))) is None


def test_a_comment_in_a_heading_is_not_part_of_its_text() -> None:
    table = "| Failure | Fix |\n|---|---|\n| a | Fix the url |\n| b | Read the log |\n"
    found = error_table_state(f"## Error recovery <!-- note -->\n\n{table}", 1)
    assert (found.kind, found.valid, found.total) == ("ok", 2, 2)
    steps = steps_of("## Step 1 <!-- a -->\n\n## Step 2 <!-- b -->\n").steps
    assert [step.number for step in steps] == [1, 2]


def test_a_table_of_one_column_has_no_valid_row_whatever_its_cells_say() -> None:
    table = "| Failure |\n|---|\n| Fix the url now |\n| Read the log again |\n"
    found = error_table_state(f"## Troubleshooting\n\n{table}", 1)
    assert (found.kind, found.valid, found.total) == ("too_few_rows", 0, 2)


# --- a checklist next to empty items --------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "found"),
    [
        ("-\n", False),
        ("- \n", False),
        ("1.\n", False),
        ("- a\n", False),
        ("- [ ]\n", True),
        ("- [x] a\n", True),
        ("-\n- [ ] b\n", True),
        ("- a\n\n  - [X] b\n", True),
        ("1. [ ] a\n", True),
    ],
)
def test_a_checklist_is_found_after_an_empty_item_and_at_the_very_end_of_the_body(
    body: str, found: bool
) -> None:
    assert has_checklist(body) is found
