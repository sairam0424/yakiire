"""Where the steps of a body are (S01 5.5 steps 1 to 3 and 10, oracle rows 12 and 13).

Heading steps are the headings that `STEP_HEAD_RE` matches, and they are the steps when there are at
least two of them. Otherwise the steps are the items of the top-level ordered lists of two items or
more whose nearest preceding heading is not `NONPROC_RE`; if no list qualifies, the one-item
lists that pass the same filter; else there are none. A step spans its `map` lines, nested content
included, a heading step to the next heading of its level or above, and its number is the one the
author wrote. Fenced code is never a step, and neither is a list inside a quote or another list.
"""

import pytest

from tests.core.lint.workflow_helpers import first_step, lines, numbers_of, steps_of
from yakiire.core.lint.rules.workflow_steps import (
    MAX_NUMBER_DIGITS,
    OVERFLOW_NUMBER,
    NumberRun,
)
from yakiire.core.skillfmt.constants import SHELL_LANGS

NONPROC_HEADINGS = [
    "When to use",
    "Use when",
    "Trigger",
    "Triggers",
    "Prerequisite",
    "Prerequisites",
    "Requirement",
    "Requirements",
    "Input",
    "Inputs",
    "Output",
    "Outputs",
    "Example",
    "Examples",
    "Options",
    "Flags",
    "Arguments",
    "Note",
    "Notes",
    "Reference",
    "References",
    "Gotchas",
    "Checklist",
    "Error recovery",
    "Error handling",
    "Troubleshooting",
    "Failure mode",
    "Failure modes",
]
LIST = "1. a\n2. b\n"


# --- heading steps ------------------------------------------------------------------------------


def test_two_step_headings_are_the_steps_and_the_list_below_them_is_not() -> None:
    body = lines("## Step 1: Install", "", "1. x", "2. y", "", "## Step 2: Test", "", "z")
    found = steps_of(body)
    assert [(step.kind, step.number) for step in found.steps] == [("heading", 1), ("heading", 2)]


def test_one_step_heading_is_not_enough_and_a_list_beside_it_takes_over() -> None:
    assert steps_of("## Step 1: Install\n\nRun it.\n").steps == ()
    found = steps_of("## Step 1: Install\n\n" + LIST)
    assert [(step.kind, step.number) for step in found.steps] == [("list", 1), ("list", 2)]


@pytest.mark.parametrize(
    ("heading", "number"),
    [
        ("Step 1: Install", 1),
        ("step 2", 2),
        ("STEP 3 - go", 3),
        ("Step3", 3),
        ("Step   4: x", 4),
        ("Phase 5", 5),
        ("Stage 6: x", 6),
        ("7. Install", 7),
        ("8) Install", 8),
        ("Step 007: x", 7),
        ("Step 0: x", 0),
    ],
)
def test_a_heading_that_names_a_step_gives_its_number(heading: str, number: int) -> None:
    found = steps_of(f"## {heading}\n\nx\n\n## Step 99\n\ny\n")
    assert [step.number for step in found.steps] == [number, 99]


@pytest.mark.parametrize(
    "heading",
    ["Steps to follow", "Step", "Step one", "3.Install", "Phased rollout", "Install", "x 1. y", ""],
)
def test_a_heading_that_is_no_step_is_not_one(heading: str) -> None:
    assert steps_of(f"## {heading}\n\nx\n\n## Step 1\n\ny\n").steps == ()


def test_a_heading_step_with_a_number_of_ten_digits_is_shown_as_the_overflow_number() -> None:
    nine = "9" * MAX_NUMBER_DIGITS
    ten = "1" * (MAX_NUMBER_DIGITS + 1)
    found = steps_of(f"## Step {nine}\n\nx\n\n## Step {ten}\n\ny\n")
    assert [step.number for step in found.steps] == [int(nine), OVERFLOW_NUMBER]
    assert OVERFLOW_NUMBER == 10**MAX_NUMBER_DIGITS


def test_zeros_in_front_of_a_number_do_not_count_as_digits() -> None:
    zeros = "0" * 30
    found = steps_of(f"## Step {zeros}7\n\nx\n\n## Step {zeros}\n\ny\n")
    assert [step.number for step in found.steps] == [7, 0]


def test_a_number_of_thousands_of_digits_is_read_without_error() -> None:
    found = steps_of(f"## Step {'7' * 5000}\n\nx\n\n## Step 2\n\ny\n")
    assert [step.number for step in found.steps] == [OVERFLOW_NUMBER, 2]


def test_a_heading_step_spans_to_the_next_heading_of_its_level_or_above() -> None:
    body = lines(
        "## Step 1: a",  # 10
        "text",
        "### Detail",
        "more",
        "",
        "## Step 2: b",  # 15
        "text",
        "# Top",  # 17
        "after",
    )
    one, two = steps_of(body, first_line=10).steps
    assert (one.line, one.last_line) == (10, 14)
    assert (two.line, two.last_line) == (15, 16)


def test_the_last_heading_step_spans_to_the_last_line_of_the_body() -> None:
    body = lines("## Step 1: a", "x", "## Step 2: b", "y", "z")
    one, two = steps_of(body, first_line=7).steps
    assert (one.line, one.last_line) == (7, 8)
    assert (two.line, two.last_line) == (9, 11)


def test_a_heading_step_of_one_line_ends_on_that_line() -> None:
    one, two = steps_of(lines("## Step 1", "## Step 2"), first_line=3).steps
    assert (one.line, one.last_line) == (3, 3)
    assert (two.line, two.last_line) == (4, 4)


def test_a_setext_heading_step_spans_both_its_lines() -> None:
    body = lines("Step 1", "======", "text", "", "Step 2", "======", "more")
    one, two = steps_of(body, first_line=1).steps
    assert (one.number, one.line, one.last_line) == (1, 1, 4)
    assert (two.number, two.line, two.last_line) == (2, 5, 7)


def test_a_setext_heading_step_at_the_end_ends_on_its_second_line() -> None:
    body = lines("x", "", "Step 1", "======", "", "Step 2", "======")
    one, two = steps_of(body, first_line=1).steps
    assert (one.line, one.last_line) == (3, 5)
    assert (two.line, two.last_line) == (6, 7)


def test_heading_steps_of_different_levels_nest() -> None:
    body = lines("# Step 1: a", "x", "## Step 2: b", "y", "# Step 3: c", "z")
    one, two, three = steps_of(body).steps
    assert [(step.line, step.last_line) for step in (one, two, three)] == [(1, 4), (3, 4), (5, 6)]


def test_a_heading_inside_a_quote_is_not_a_boundary_nor_a_step() -> None:
    body = lines("## Step 1: a", "> ## Step 7: not a step", "", "## Step 2: b")
    found = steps_of(body)
    assert [step.number for step in found.steps] == [1, 2]
    assert found.steps[0].last_line == 3


def test_the_heading_steps_form_one_run_that_starts_at_the_first_of_them() -> None:
    body = lines("intro", "## Step 1: a", "x", "## Step 2: b", "y")
    found = steps_of(body, first_line=5)
    assert found.runs == (NumberRun(line=6, numbers=(1, 2)),)


# --- list steps ---------------------------------------------------------------------------------


def test_the_items_of_an_ordered_list_of_two_are_the_steps() -> None:
    found = steps_of("1. a\n2. b\n")
    assert [(step.kind, step.number, step.ordinal) for step in found.steps] == [
        ("list", 1, 1),
        ("list", 2, 2),
    ]


def test_a_list_of_one_item_is_a_step_when_no_list_has_two() -> None:
    assert [step.number for step in steps_of("1. only\n").steps] == [1]
    assert numbers_of("text\n\n1. a\n\ntext\n\n1. b\n") == [1, 1]


def test_one_item_lists_do_not_count_beside_a_list_of_two_or_more() -> None:
    body = "1. a\n2. b\n\ntext\n\n1. c\n"
    assert numbers_of(body) == [1, 2]
    assert [step.ordinal for step in steps_of(body).steps] == [1, 2]


def test_every_list_of_two_or_more_gives_steps_and_the_ordinals_run_on() -> None:
    body = "1. a\n2. b\n\ntext\n\n1. c\n2. d\n3. e\n"
    found = steps_of(body)
    assert [step.number for step in found.steps] == [1, 2, 1, 2, 3]
    assert [step.ordinal for step in found.steps] == [1, 2, 3, 4, 5]


def test_each_list_is_a_run_of_its_own_with_the_line_of_its_first_step() -> None:
    body = "intro\n\n1. a\n2. b\n\ntext\n\n3. c\n4. d\n"
    found = steps_of(body, first_line=10)
    assert found.runs == (NumberRun(12, (1, 2)), NumberRun(17, (3, 4)))


def test_a_list_numbers_are_the_ones_written_not_a_count() -> None:
    assert numbers_of("3. a\n4. b\n") == [3, 4]
    assert numbers_of("1) a\n2) b\n") == [1, 2]
    assert numbers_of("0. a\n1. b\n") == [0, 1]
    assert numbers_of("01. a\n02. b\n") == [1, 2]
    assert numbers_of("1. a\n1. b\n1. c\n") == [1, 1, 1]
    assert numbers_of("1. a\n5. b\n2. c\n") == [1, 5, 2]


def test_a_number_of_nine_digits_is_a_list_item_and_is_read() -> None:
    assert numbers_of("123456789. a\n123456790. b\n") == [123456789, 123456790]


def test_a_list_item_spans_its_lines_nested_content_included() -> None:
    body = lines(
        "1. a",  # 3
        "   - nested",
        "   - more",
        "2. b",  # 6
        "   text",
        "3. c",  # 8
    )
    one, two, three = steps_of(body, first_line=3).steps
    assert [(step.line, step.last_line) for step in (one, two, three)] == [(3, 5), (6, 7), (8, 8)]


def test_a_list_item_that_holds_a_fence_spans_the_fence() -> None:
    body = lines("1. a", "", "   ```bash", "   x", "   ```", "2. b")
    one, two = steps_of(body).steps
    assert (one.line, one.last_line) == (1, 5)
    assert (two.line, two.last_line) == (6, 6)


def test_a_step_that_starts_in_a_list_indented_by_three_is_at_column_one_of_its_line() -> None:
    one, two = steps_of("intro\n\n   1. a\n   2. b\n", first_line=1).steps
    assert (one.line, two.line) == (3, 4)


@pytest.mark.parametrize("heading", NONPROC_HEADINGS)
def test_a_list_below_a_heading_that_is_no_procedure_gives_no_steps(heading: str) -> None:
    assert steps_of(f"## {heading}\n\n{LIST}").steps == ()
    assert steps_of(f"## {heading.upper()}\n\n{LIST}").steps == ()
    assert steps_of(f"## {heading.lower()} and more\n\n{LIST}").steps == ()


@pytest.mark.parametrize("heading", ["Notebook setup", "Optional steps", "Outputting", "Inputs2"])
def test_a_heading_that_only_starts_with_such_a_word_is_a_procedure(heading: str) -> None:
    assert len(steps_of(f"## {heading}\n\n{LIST}").steps) == 2


def test_the_nearest_heading_decides_for_each_list() -> None:
    body = "## Prerequisites\n\n1. a\n2. b\n\n## Steps\n\n1. c\n2. d\n"
    assert [step.line for step in steps_of(body).steps] == [8, 9]
    body = "## Steps\n\n1. a\n2. b\n\n## Notes\n\n1. c\n2. d\n"
    assert [step.line for step in steps_of(body).steps] == [3, 4]


def test_a_deeper_heading_is_the_nearest_heading_too() -> None:
    assert steps_of("## Steps\n### Prerequisites\n\n" + LIST).steps == ()
    assert len(steps_of("## Prerequisites\n### Steps\n\n" + LIST).steps) == 2


def test_a_list_before_any_heading_is_a_procedure() -> None:
    assert len(steps_of(LIST).steps) == 2


def test_a_heading_in_a_quote_is_not_the_nearest_heading() -> None:
    assert len(steps_of("> ## Notes\n\n" + LIST).steps) == 2


def test_a_list_of_one_item_below_such_a_heading_is_not_a_step_either() -> None:
    assert steps_of("## Notes\n\n1. a\n").steps == ()


def test_the_one_item_lists_are_used_only_when_they_pass_the_heading_filter() -> None:
    body = "## Notes\n\n1. a\n\n## Steps\n\n1. b\n"
    assert [step.line for step in steps_of(body).steps] == [7]


def test_a_two_item_list_under_a_bad_heading_leaves_the_one_item_lists_to_count() -> None:
    body = "## Notes\n\n1. a\n2. b\n\n## Steps\n\n1. c\n"
    assert [step.line for step in steps_of(body).steps] == [8]


# --- what is no step ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "- a\n- b\n",
        "* a\n* b\n",
        "+ a\n+ b\n",
        "- x\n  1. a\n  2. b\n",
        "> 1. a\n> 2. b\n",
        "```\n1. a\n2. b\n3. c\n```\n",
        "~~~\n1. a\n2. b\n~~~\n",
        "    1. a\n    2. b\n",
        "Text 1. a\n2. b\n",
        "",
        "\n",
        "just text\n",
    ],
)
def test_these_bodies_have_no_steps(body: str) -> None:
    assert steps_of(body).steps == ()
    assert steps_of(body).runs == ()


def test_an_ordered_list_inside_an_ordered_item_belongs_to_that_item() -> None:
    body = "1. a\n   1. b\n   2. c\n2. d\n"
    found = steps_of(body)
    assert [step.number for step in found.steps] == [1, 2]
    assert first_step(body).parts[0].text == "a"
    texts = [part.text for part in found.steps[0].parts if part.kind == "text"]
    assert texts == ["a", "b", "c"]


def test_a_fence_that_ends_a_list_leaves_the_list_after_it_alone() -> None:
    body = lines("1. one", "", "```", "1. a", "2. b", "3. c", "```", "", "2. two", "3. three")
    found = steps_of(body)
    assert [step.number for step in found.steps] == [2, 3]
    assert [(step.line, step.last_line) for step in found.steps] == [(9, 9), (10, 10)]
    assert found.runs == (NumberRun(9, (2, 3)),)


def test_a_fence_indented_into_an_item_leaves_the_list_whole() -> None:
    body = lines(
        "1. one", "", "   ```", "   1. a", "   2. b", "   3. c", "   ```", "", "2. two", "3. three"
    )
    found = steps_of(body)
    assert [step.number for step in found.steps] == [1, 2, 3]
    assert found.runs == (NumberRun(1, (1, 2, 3)),)


def test_a_fence_that_follows_the_last_item_does_not_change_the_steps() -> None:
    assert numbers_of("1. a\n2. b\n```\n1. x\n2. y\n3. z\n```\n") == [1, 2]


# --- what a step holds --------------------------------------------------------------------------


def test_the_parts_of_a_step_are_its_text_its_code_and_its_fences_in_order() -> None:
    body = lines(
        "1. Run `uv sync` now.",
        "",
        "   ```bash",
        "   uv sync",
        "   ```",
        "",
        "   Done.",
        "2. next",
    )
    parts = [(part.kind, part.text, part.lang) for part in first_step(body).parts]
    assert parts == [
        ("text", "Run ", ""),
        ("code", "uv sync", ""),
        ("text", " now.", ""),
        ("break", "", ""),
        ("fence", "uv sync\n", "bash"),
        ("text", "Done.", ""),
        ("break", "", ""),
    ]


def test_a_fence_language_is_its_first_word_in_lower_case() -> None:
    body = "1. a\n\n   ```Bash {title=x}\n   y\n   ```\n2. b\n"
    (fence,) = [part for part in first_step(body).parts if part.kind == "fence"]
    assert fence.lang == "bash"


@pytest.mark.parametrize("info", ["", "   ", "\t"])
def test_a_fence_without_a_language_has_the_empty_language(info: str) -> None:
    body = f"1. a\n\n   ```{info}\n   y\n   ```\n2. b\n"
    (fence,) = [part for part in first_step(body).parts if part.kind == "fence"]
    assert fence.lang == ""


def test_an_indented_code_block_is_a_fence_without_a_language() -> None:
    body = "1. a\n\n       code here\n2. b\n"
    (fence,) = [part for part in first_step(body).parts if part.kind == "fence"]
    assert (fence.text, fence.lang) == ("code here\n", "")


def test_a_comment_is_no_part_of_the_text_of_a_step() -> None:
    body = lines("1. run it <!-- hidden --> now", "", "   <!-- block comment -->", "2. b")
    texts = [part.text for part in first_step(body).parts if part.kind == "text"]
    assert texts == ["run it ", " now"]


def test_the_alt_text_of_an_image_and_the_text_of_a_link_are_text() -> None:
    body = "1. See ![the logo](a.png) and [the docs](http://x.example/check).\n2. b\n"
    texts = "".join(part.text for part in first_step(body).parts if part.kind == "text")
    assert texts == "See the logo and the docs."


def test_an_escape_and_an_entity_are_text() -> None:
    body = "1. a \\* b &amp; c\n2. x\n"
    texts = "".join(part.text for part in first_step(body).parts if part.kind == "text")
    assert texts == "a * b & c"


def test_a_line_break_in_a_step_is_a_space() -> None:
    body = "1. first line\n   second line\n2. b\n"
    texts = "".join(part.text for part in first_step(body).parts if part.kind == "text")
    assert texts == "first line second line"
    body = "1. first line  \n   second line\n2. b\n"
    texts = "".join(part.text for part in first_step(body).parts if part.kind == "text")
    assert texts == "first line second line"


def test_the_text_of_a_heading_step_is_the_heading_and_what_follows_it() -> None:
    body = "## Step 1: Install\n\nRun `x`.\n\n## Step 2: b\n"
    texts = [(part.kind, part.text) for part in first_step(body).parts]
    assert texts == [
        ("text", "Step 1: Install"),
        ("break", ""),
        ("text", "Run "),
        ("code", "x"),
        ("text", "."),
        ("break", ""),
    ]


def test_a_step_that_holds_a_table_reads_its_cells_as_text() -> None:
    body = "1. a\n\n   | h |\n   |---|\n   | c |\n2. b\n"
    texts = [part.text for part in first_step(body).parts if part.kind == "text"]
    assert texts == ["a", "h", "c"]


@pytest.mark.parametrize("lang", sorted(SHELL_LANGS))
def test_every_shell_language_is_read_as_written(lang: str) -> None:
    body = f"1. a\n\n   ```{lang}\n   y\n   ```\n2. b\n"
    (fence,) = [part for part in first_step(body).parts if part.kind == "fence"]
    assert fence.lang == lang


# --- lines of the file --------------------------------------------------------------------------


@pytest.mark.parametrize("first_line", [1, 5, 40])
def test_the_lines_of_a_step_are_lines_of_the_file(first_line: int) -> None:
    body = "\n# Title\n\n1. a\n2. b\n"
    one, two = steps_of(body, first_line).steps
    assert (one.line, two.line) == (first_line + 3, first_line + 4)
    assert (one.last_line, two.last_line) == (first_line + 3, first_line + 4)


def test_a_lone_carriage_return_is_no_line_break_of_the_file() -> None:
    found = steps_of("1. a\n2. b\r3. c\n")
    assert [step.number for step in found.steps] == [1, 2]
    assert [step.line for step in found.steps] == [1, 2]


def test_a_carriage_return_inside_a_step_does_not_move_the_steps_after_it() -> None:
    found = steps_of("1. a\rb\n2. c\n3. d\n")
    assert [step.line for step in found.steps] == [1, 2, 3]
