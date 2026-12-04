"""The error-recovery table, the checklist and the Gotchas heading (S01 5.5 steps 8 and 9).

The first heading whose text, with every character that is neither a word character nor blank
removed, is one of `ERR_HEADING_RE` opens the section; it runs to the next heading of its level or
above and must hold a table. A data row is valid when it has two cells or more, a first cell that is
not empty, and a last cell of two words or more (inline markup stripped) that is not only a retry;
two valid rows pass. A checklist is a list item that starts with `[ ]` or `[x]`; a Gotchas heading
is Gotchas, Gotcha, Pitfalls or Common mistakes.
"""

import pytest

from tests.core.lint.workflow_helpers import lines, rows
from yakiire.core.lint.rules.workflow_steps import (
    error_table_state,
    has_checklist,
    has_gotchas_heading,
)

HEADER = "| Failure | Fix |\n|---|---|\n"
GOOD_ROWS = rows([("a", "Fix the url"), ("b", "Read the output")])
ERR_HEADINGS = [
    "Error recovery",
    "Error handling",
    "Troubleshooting",
    "Failure mode",
    "Failure modes",
    "Common errors",
    "Common failures",
    "Common problems",
    "Common errors and fixes",
    "Common failures and remedies",
    "Common problems and fixes",
    "Failure and fixes",
    "Failures and remedies",
    "Failure and remedies",
    "Failures and fixes",
    "Recovery",
]
RETRY_ONLY = [
    "Try again",
    "Try again.",
    "try again!",
    "Please try again",
    "Just try again",
    "Please just try again.",
    "Retry later",
    "Please retry",
    "Re-run it",
    "Rerun it",
    "Run it again",
    "Run again",
    "Try it once more",
    "Try once more",
    "Try again later.",
    "TRY AGAIN",
    "Try   again",
]


def _section(heading: str, table: str, *, level: str = "###") -> str:
    return f"# Title\n\n{level} {heading}\n\n{table}"


def _state(body: str, first_line: int = 1) -> tuple[str, int, int, int]:
    found = error_table_state(body, first_line)
    return found.kind, found.line, found.valid, found.total


def _with(pairs: list[tuple[str, str]]) -> str:
    return _section("Error recovery", HEADER + rows(pairs))


# --- the section --------------------------------------------------------------------------------


@pytest.mark.parametrize("heading", ERR_HEADINGS)
def test_every_error_heading_opens_the_section_in_any_case(heading: str) -> None:
    for text in (heading, heading.upper(), heading.lower()):
        assert error_table_state(_section(text, HEADER + GOOD_ROWS), 1).kind == "ok"


@pytest.mark.parametrize("level", ["#", "##", "###", "####", "#####", "######"])
def test_a_heading_of_every_level_opens_the_section(level: str) -> None:
    assert error_table_state(
        _section("Error recovery", HEADER + GOOD_ROWS, level=level), 1
    ).kind == ("ok")


@pytest.mark.parametrize(
    "heading",
    [
        "Error recovery:",
        "Error recovery!",
        "**Error recovery**",
        "_Error recovery_",
        "`Error recovery`",
        "Error recovery ##",
        "(Error recovery)",
        "Error recovery 🙂",
        "Error. recovery",
        "Error  recovery",
        "Error\trecovery",
    ],
)
def test_punctuation_and_symbols_in_the_heading_are_removed_before_it_is_compared(
    heading: str,
) -> None:
    assert error_table_state(_section(heading, HEADER + GOOD_ROWS), 1).kind == "ok"


@pytest.mark.parametrize(
    "heading",
    [
        "Recovery plan",
        "Error-recovery",
        "Errors",
        "Error recoveries",
        "Error",
        "Fixes",
        "Failure",
        "Troubleshoot",
        "Common errors and",
        "Uncommon errors",
        "My error recovery",
        "Error recovery steps",
        "",
    ],
)
def test_a_heading_that_is_not_one_of_them_opens_no_section(heading: str) -> None:
    assert error_table_state(_section(heading, HEADER + GOOD_ROWS), 1).kind == "no_section"


def test_a_setext_heading_opens_the_section() -> None:
    body = "Title\n\nError recovery\n--------------\n\n" + HEADER + GOOD_ROWS
    assert error_table_state(body, 1).kind == "ok"


def test_a_heading_inside_a_quote_opens_no_section() -> None:
    body = "> ## Error recovery\n\n" + HEADER + GOOD_ROWS
    assert error_table_state(body, 1).kind == "no_section"


def test_a_body_with_no_heading_has_no_section_at_line_one_whatever_the_first_line() -> None:
    assert _state(HEADER + GOOD_ROWS) == ("no_section", 1, 0, 0)
    assert _state("") == ("no_section", 1, 0, 0)
    assert _state("\n") == ("no_section", 1, 0, 0)
    assert _state(HEADER + GOOD_ROWS, first_line=40) == ("no_section", 1, 0, 0)


def test_the_first_error_heading_is_the_one_that_counts() -> None:
    body = "## Error recovery\n\nnothing here\n\n## Troubleshooting\n\n" + HEADER + GOOD_ROWS
    assert error_table_state(body, 1).kind == "no_table"
    body = "## Troubleshooting\n\n" + HEADER + GOOD_ROWS + "\n## Error recovery\n\nnothing\n"
    assert error_table_state(body, 1).kind == "ok"


def test_the_section_ends_at_a_heading_of_its_level_or_above() -> None:
    other = HEADER + GOOD_ROWS
    assert error_table_state(f"### Error recovery\n\ntext\n\n### Other\n\n{other}", 1).kind == (
        "no_table"
    )
    assert error_table_state(f"### Error recovery\n\ntext\n\n## Other\n\n{other}", 1).kind == (
        "no_table"
    )
    assert error_table_state(f"### Error recovery\n\ntext\n\n# Other\n\n{other}", 1).kind == (
        "no_table"
    )


def test_a_deeper_heading_stays_inside_the_section() -> None:
    body = f"### Error recovery\n\ntext\n\n#### Network\n\n{HEADER}{GOOD_ROWS}"
    assert error_table_state(body, 1).kind == "ok"


def test_a_table_before_the_heading_is_not_in_its_section() -> None:
    body = f"{HEADER}{GOOD_ROWS}\n## Error recovery\n\ntext\n"
    assert error_table_state(body, 1).kind == "no_table"


def test_a_table_after_the_section_is_not_in_it() -> None:
    body = f"## Error recovery\n\ntext\n\n# Next\n\n{HEADER}{GOOD_ROWS}"
    assert error_table_state(body, 1).kind == "no_table"


# --- the table ----------------------------------------------------------------------------------


def test_a_table_of_two_valid_rows_passes_and_the_state_counts_them() -> None:
    kind, _, valid, total = _state(_with([("a", "Fix the url"), ("b", "Read the output")]))
    assert (kind, valid, total) == ("ok", 2, 2)


def test_more_valid_rows_pass_and_the_invalid_ones_are_counted_in_the_total() -> None:
    pairs = [("a", "Fix the url"), ("b", "Retry"), ("c", "Read the output"), ("d", "x")]
    kind, _, valid, total = _state(_with(pairs))
    assert (kind, valid, total) == ("ok", 2, 4)


def test_one_valid_row_of_one_is_too_few() -> None:
    kind, line, valid, total = _state(_with([("a", "Fix the url")]))
    assert (kind, valid, total) == ("too_few_rows", 1, 1)
    assert line == 5


def test_one_valid_row_of_two_is_too_few() -> None:
    kind, _, valid, total = _state(_with([("a", "Fix the url"), ("b", "Retry")]))
    assert (kind, valid, total) == ("too_few_rows", 1, 2)


def test_a_table_with_no_data_rows_is_too_few() -> None:
    kind, _, valid, total = _state(_section("Error recovery", HEADER))
    assert (kind, valid, total) == ("too_few_rows", 0, 0)


def test_the_header_row_is_no_data_row() -> None:
    body = _section("Error recovery", "| Failure | Fix the url now |\n|---|---|\n")
    assert _state(body)[2:] == (0, 0)


def test_a_section_without_a_table_is_no_table_at_the_line_of_its_heading() -> None:
    assert _state("# T\n\n### Error recovery\n\nWrite nothing.\n", first_line=10) == (
        "no_table",
        12,
        0,
        0,
    )
    assert _state("# T\n\n### Error recovery\n", first_line=1)[:2] == ("no_table", 3)
    assert _state("Error recovery\n------\n", first_line=5)[:2] == ("no_table", 5)


def test_the_line_of_a_table_that_is_too_small_is_the_line_of_its_header_row() -> None:
    body = "# T\n\n### Error recovery\n\ntext\n\n| a | b |\n|---|---|\n| x | Fix the url |\n"
    assert _state(body, first_line=3)[:2] == ("too_few_rows", 9)


def test_a_list_that_looks_like_a_table_is_no_table() -> None:
    body = _section("Error recovery", "- Failure: a. Fix: b c.\n- Failure: d. Fix: e f.\n")
    assert error_table_state(body, 1).kind == "no_table"


def test_only_the_first_table_of_the_section_is_read() -> None:
    first = HEADER + rows([("a", "Retry")])
    second = HEADER + GOOD_ROWS
    kind, _, valid, total = _state(_section("Error recovery", f"{first}\ntext\n\n{second}"))
    assert (kind, valid, total) == ("too_few_rows", 0, 1)


# --- the rows -----------------------------------------------------------------------------------


@pytest.mark.parametrize("fix", ["Fix the url", "Read the output", "a b", "Check a, then b"])
def test_a_fix_of_two_words_or_more_is_valid(fix: str) -> None:
    assert _state(_with([("a", fix), ("b", fix)]))[2:] == (2, 2)


@pytest.mark.parametrize("fix", ["Fix", "Retry", "x", "a_b", "Fix.", "Fix!", "`a`", "&amp;"])
def test_a_fix_of_one_word_is_not_valid(fix: str) -> None:
    assert _state(_with([("a", fix), ("b", fix)]))[2:] == (0, 2)


def test_the_words_of_a_code_span_in_the_fix_count() -> None:
    assert _state(_with([("a", "`a b`."), ("b", "`a b`")]))[2:] == (2, 2)


def test_the_words_of_a_fix_are_the_blank_separated_pieces_of_its_text() -> None:
    assert _state(_with([("a", "a b"), ("b", "a　b")]))[2:] == (2, 2)
    assert _state(_with([("a", "a  b"), ("b", "a - b")]))[2:] == (2, 2)
    assert _state(_with([("a", "a-b"), ("b", "a/b")]))[2:] == (0, 2)


@pytest.mark.parametrize("fix", RETRY_ONLY)
def test_a_fix_that_is_only_a_retry_is_not_valid(fix: str) -> None:
    assert _state(_with([("a", fix), ("b", fix)]))[2:] == (0, 2)
    assert _state(_with([("a", fix), ("b", f"{fix} with a new token")]))[2:] == (1, 2)
    assert _state(_with([("a", f"First fix the url, then {fix.lower()}"), ("b", fix)]))[2:] == (
        1,
        2,
    )


def test_markup_in_the_last_cell_is_stripped_before_the_words_are_counted() -> None:
    assert _state(_with([("a", "**Fix** `it`"), ("b", "[Fix it](http://very.long/url)")]))[2:] == (
        2,
        2,
    )
    assert _state(_with([("a", "`Fix`"), ("b", "[Fix](http://very.long/url/path)")]))[2:] == (0, 2)
    assert _state(_with([("a", "*Try* **again**"), ("b", "`Retry`")]))[2:] == (0, 2)
    assert _state(_with([("a", "![alt text](x.png)"), ("b", "Fix **it** now")]))[2:] == (2, 2)


def test_an_empty_first_cell_makes_a_row_invalid() -> None:
    assert _state(_with([("", "Fix the url"), ("b", "Fix the url")]))[2:] == (1, 2)
    assert _state(_with([("&nbsp;", "Fix the url"), ("b", "Fix the url")]))[2:] == (1, 2)
    assert _state(_with([("`x`", "Fix the url"), ("**b**", "Fix the url")]))[2:] == (2, 2)
    assert _state(_with([("a", "Fix the url"), (" ", "Fix the url")]))[2:] == (1, 2)


def test_a_row_of_fewer_than_two_cells_is_invalid() -> None:
    body = _section("Error recovery", "| Failure |\n|---|\n| a |\n| b |\n")
    assert _state(body)[2:] == (0, 2)


def test_the_last_cell_is_the_one_that_is_read_in_a_wider_table() -> None:
    table = "| a | b | c |\n|---|---|---|\n| x | Fix the url | y |\n| x | y | Fix the url |\n"
    assert _state(_section("Error recovery", table))[2:] == (1, 2)


def test_a_row_shorter_than_the_header_has_an_empty_last_cell() -> None:
    table = "| a | b | c |\n|---|---|---|\n| x | Fix the url |\n| x | y | Fix the url |\n"
    assert _state(_section("Error recovery", table))[2:] == (1, 2)


def test_cells_beyond_the_header_are_dropped() -> None:
    table = "| a | b |\n|---|---|\n| x | Fix the url | Fix the url |\n| x | y |\n"
    assert _state(_section("Error recovery", table))[2:] == (1, 2)


def test_a_table_with_the_pipes_of_a_cell_escaped_keeps_the_cell() -> None:
    table = HEADER + "| a \\| b | Fix the url |\n| c | Read the output |\n"
    assert _state(_section("Error recovery", table))[2:] == (2, 2)


def test_the_first_line_of_the_body_moves_only_the_line_of_the_state() -> None:
    body = "# T\n\n### Error recovery\n\ntext\n"
    assert _state(body, 1)[0] == _state(body, 77)[0]
    assert _state(body, 77)[1] == 79


# --- the checklist ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "item",
    [
        "- [ ] a",
        "- [x] a",
        "- [X] a",
        "* [ ] a",
        "+ [ ] a",
        "1. [ ] a",
        "1) [x] a",
        "- [ ]",
        "- [ ] ",
    ],
)
def test_a_list_item_that_starts_with_a_box_is_a_checklist(item: str) -> None:
    assert has_checklist(f"{item}\n")
    assert has_checklist(f"Steps:\n\n{item}\n- other\n")
    assert has_checklist(f"- first\n  {item}\n")
    assert has_checklist(f"> {item}\n")


@pytest.mark.parametrize(
    "text",
    [
        "- [] a",
        "- [  ] a",
        "- [y] a",
        "- [ ]a",
        "- a [ ] b",
        "[ ] a",
        "text - [ ] a",
        "- (x) a",
        "-[ ] a",
        "```\n- [ ] a\n```",
        "    - [ ] a",
        "",
        "\n",
        "- a\n- b",
    ],
)
def test_other_text_is_no_checklist(text: str) -> None:
    assert not has_checklist(f"{text}\n")


def test_a_box_in_the_second_paragraph_of_an_item_is_no_checklist() -> None:
    assert not has_checklist("- a\n\n  [ ] b\n")


# --- the Gotchas heading ------------------------------------------------------------------------


@pytest.mark.parametrize("heading", ["Gotchas", "Gotcha", "Pitfalls", "Common mistakes"])
def test_these_headings_are_a_gotchas_heading_in_any_case_and_at_any_level(heading: str) -> None:
    for text in (heading, heading.upper(), heading.lower()):
        for level in ("#", "##", "######"):
            assert has_gotchas_heading(f"{level} {text}\n\nx\n")
    assert has_gotchas_heading(f"{heading}\n-----\n")


@pytest.mark.parametrize("heading", ["Gotchas:", "**Gotchas**", "Gotchas!", "Gotchas ##"])
def test_punctuation_around_the_heading_is_ignored(heading: str) -> None:
    assert has_gotchas_heading(f"## {heading}\n")


@pytest.mark.parametrize(
    "heading",
    [
        "Known gotchas",
        "Gotchas and tips",
        "Pitfall",
        "Common mistake",
        "Mistakes",
        "Gotch",
        "Common  mistakes list",
        "",
    ],
)
def test_other_headings_are_not(heading: str) -> None:
    assert not has_gotchas_heading(f"## {heading}\n\nx\n")


def test_a_gotchas_heading_inside_a_quote_or_a_fence_is_none() -> None:
    assert not has_gotchas_heading("> ## Gotchas\n")
    assert not has_gotchas_heading("```\n## Gotchas\n```\n")
    assert not has_gotchas_heading("Gotchas\n")
    assert not has_gotchas_heading(lines("a", "", "Gotchas: x"))
