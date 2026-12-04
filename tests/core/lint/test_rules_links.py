"""`rules.links`: the files a Markdown text names (S01 5.4, SK-REF-001 and SK-REF-002).

A text names a file in two ways. Anything that `PATH_REF_RE` matches, line by line and wherever it
stands (code too), and the target of a Markdown link, an image or a link definition, outside code.
A target that is a URL (it has a scheme) or an absolute path is not a file of the skill; a fragment
and a query are cut off, then the rest is percent-decoded (so `%2e%2e` cannot hide a `..`).
Links are found by a scan of each line, not by a Markdown parser: markdown-it-py takes 10 to 40
seconds for a megabyte of hostile text, and the scan stops at the first bracket or space it cannot
take, so it costs a fixed amount per line however it is fed. Positions are real: the line of the
file and the column of the first character of the path.
"""

import pytest

from yakiire.core.lint.rules.links import Reference, references
from yakiire.core.lint.rules.paths import Resolved

type Row = tuple[int, int, str, str, bool]


def _rows(text: str, first_line: int = 1, base: str = "") -> list[Row]:
    return [
        (item.line, item.col, item.written, item.resolved.rel, item.resolved.outside)
        for item in references(text, first_line, base=base)
    ]


def _written(text: str) -> list[str]:
    return [item.written for item in references(text, 1)]


# --- paths in the text -----------------------------------------------------------------------


def test_a_path_in_prose_is_named_at_its_line_and_column() -> None:
    assert _rows("see scripts/run.py and ./references/a.md\n") == [
        (1, 5, "scripts/run.py", "scripts/run.py", False),
        (1, 24, "./references/a.md", "references/a.md", False),
    ]


def test_the_skill_dir_variable_names_the_skill_folder() -> None:
    assert _rows("run ${CLAUDE_SKILL_DIR}/scripts/x.sh now\n") == [
        (1, 5, "${CLAUDE_SKILL_DIR}/scripts/x.sh", "scripts/x.sh", False)
    ]


def test_the_lines_are_numbered_from_the_first_line_given() -> None:
    assert _rows("a\nscripts/x.py\n", first_line=7) == [
        (8, 1, "scripts/x.py", "scripts/x.py", False)
    ]


def test_a_path_in_a_fenced_block_or_in_code_is_named_too() -> None:
    text = "```bash\npython3 scripts/run.py\n```\n`assets/x.png`\n"
    assert [(row[0], row[2]) for row in _rows(text)] == [(2, "scripts/run.py"), (4, "assets/x.png")]


def test_a_path_that_follows_a_slash_or_a_dot_is_not_matched() -> None:
    assert _rows("../scripts/x.py and a/scripts/x.py and x.scripts/y.py\n") == []


def test_a_path_that_climbs_out_is_named_and_marked_outside() -> None:
    assert _rows("see scripts/../../x.md\n") == [(1, 5, "scripts/../../x.md", "../x.md", True)]


def test_text_with_no_path_names_nothing() -> None:
    assert _rows("") == []
    assert _rows("   \n\t\n") == []
    assert _rows("nothing here\n") == []


def test_a_path_that_goes_on_as_a_percent_escape_is_left_to_the_link_that_holds_it() -> None:
    assert _rows("see scripts/a%20b.py\n") == []
    assert _rows("see scripts/a%2\n") == [(1, 5, "scripts/a", "scripts/a", False)]
    assert _rows("see scripts/a%zz\n") == [(1, 5, "scripts/a", "scripts/a", False)]
    assert _rows("see scripts/a%\n") == [(1, 5, "scripts/a", "scripts/a", False)]


# --- links -----------------------------------------------------------------------------------


def test_a_link_names_its_target() -> None:
    assert _rows("[the guide](docs/guide.md)\n") == [
        (1, 13, "docs/guide.md", "docs/guide.md", False)
    ]


def test_an_image_names_its_target() -> None:
    assert _rows("![chart](assets/chart.png)\n") == [
        (1, 10, "assets/chart.png", "assets/chart.png", False)
    ]


def test_a_link_and_a_path_at_the_same_place_are_one_reference() -> None:
    assert _rows("[a](references/a.md)\n") == [(1, 5, "references/a.md", "references/a.md", False)]
    assert _rows("[a](./references/a.md#top)\n") == [
        (1, 5, "./references/a.md", "references/a.md", False)
    ]


def test_a_link_to_a_path_that_climbs_out_is_outside() -> None:
    assert _rows("[x](../other/SKILL.md)\n") == [
        (1, 5, "../other/SKILL.md", "../other/SKILL.md", True)
    ]


def test_the_fragment_and_the_query_are_cut_off_the_target() -> None:
    assert _written("[a](docs/a.md#top)") == ["docs/a.md"]
    assert _written("[a](docs/a.md?raw=1)") == ["docs/a.md"]
    assert _written("[a](docs/a.md?x#y)") == ["docs/a.md"]
    assert _written("[a](docs/a.md#x?y)") == ["docs/a.md"]


@pytest.mark.parametrize("target", ["#top", "?x=1", "#", "?", "#a?b"])
def test_a_target_of_only_a_fragment_or_a_query_names_nothing(target: str) -> None:
    assert _rows(f"[a]({target})\n") == []


def test_the_target_is_percent_decoded_after_the_cut() -> None:
    assert _written("[a](docs/a%20b.md)") == ["docs/a b.md"]
    assert _written("[a](docs/%C3%A9.md)") == ["docs/\u00e9.md"]
    assert _written("[a](docs/a%23b.md#x)") == ["docs/a#b.md"]
    assert _written("[a](docs/a%3Fb.md)") == ["docs/a?b.md"]


def test_a_percent_escape_cannot_hide_a_climb() -> None:
    assert _rows("[a](%2e%2e/x.md)\n") == [(1, 5, "../x.md", "../x.md", True)]
    assert _rows("[a](a/%2E%2E/%2e%2e/x.md)\n") == [(1, 5, "a/../../x.md", "../x.md", True)]


def test_a_percent_escape_of_an_absolute_path_is_outside() -> None:
    assert _rows("[a](%2Fetc%2Fpasswd)\n") == [(1, 5, "/etc/passwd", "/etc/passwd", True)]


def test_a_bad_percent_escape_stays_as_written() -> None:
    assert _written("[a](docs/100%.md)") == ["docs/100%.md"]
    assert _written("[a](docs/%zz.md)") == ["docs/%zz.md"]
    assert _written("[a](docs/%ff.md)") == ["docs/\ufffd.md"]
    assert _written("[a](docs/a%00b.md)") == ["docs/a\x00b.md"]


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com/a.md",
        "http://example.com",
        "mailto:a@example.com",
        "ftp://x/y",
        "data:text/plain,hi",
        "javascript:alert(1)",
        "C:/Users/x.md",
        "a+b-c.d:x",
        "/abs/path.md",
        "//host/share",
    ],
)
def test_a_url_or_an_absolute_path_is_not_a_file_of_the_skill(target: str) -> None:
    assert _rows(f"[a]({target})\n") == []


def test_a_target_with_a_colon_after_a_slash_is_a_path() -> None:
    assert _written("[a](docs/a:b.md)") == ["docs/a:b.md"]
    assert _written("[a](./a:b.md)") == ["./a:b.md"]


def test_a_title_after_the_target_is_not_part_of_it() -> None:
    assert _written('[a](docs/a.md "The guide")') == ["docs/a.md"]
    assert _written("[a](docs/a.md 'The guide')") == ["docs/a.md"]
    assert _written('[a](docs/a.md   "t"  )') == ["docs/a.md"]


def test_blanks_around_the_target_are_not_part_of_it() -> None:
    assert _rows("[a](  docs/a.md  )\n") == [(1, 7, "docs/a.md", "docs/a.md", False)]
    assert _rows("[a](\tdocs/a.md\t)\n") == [(1, 6, "docs/a.md", "docs/a.md", False)]


def test_an_angle_bracket_target_may_hold_spaces() -> None:
    assert _rows("[a](<docs/my file.md>)\n") == [
        (1, 6, "docs/my file.md", "docs/my file.md", False)
    ]
    assert _written("[a](<docs/a.md#x>)") == ["docs/a.md"]


def test_an_angle_bracket_target_that_is_empty_or_blank_names_nothing() -> None:
    assert _rows("[a](<>)\n") == []
    assert _rows("[a](< >)\n") == []
    assert _rows("[a](<\t>)\n") == []


def test_an_angle_bracket_path_is_the_whole_target_not_its_first_word() -> None:
    assert _rows("[a](<references/my notes.md>)\n") == [
        (1, 6, "references/my notes.md", "references/my notes.md", False)
    ]


def test_a_target_may_hold_balanced_parentheses() -> None:
    assert _written("[a](docs/a(1).md)") == ["docs/a(1).md"]
    assert _written("[a](docs/a(1).md) and [b](docs/b.md)") == ["docs/a(1).md", "docs/b.md"]


@pytest.mark.parametrize(
    "text",
    [
        "[a]()",
        "[a]( )",
        "[a](docs/a(1.md)",
        "[a](docs/a.md",
        '[a](docs/a.md "title)',
        "[a](docs/a b.md)",
        "[a] (docs/a.md)",
        "[a](docs/[b].md)",
        "[a](docs/<b>.md)",
        "a](docs/a.md) with no opening bracket",
    ],
)
def test_text_that_is_not_a_whole_link_names_nothing(text: str) -> None:
    assert _rows(text + "\n") == []


def test_an_escaped_bracket_is_not_a_link() -> None:
    assert _rows("[a\\](docs/a.md)\n") == []


def test_every_link_of_a_line_is_found_in_order() -> None:
    text = "[a](one.md) text ![b](two.png) more [c](three.md)\n"
    assert [(row[1], row[2]) for row in _rows(text)] == [
        (5, "one.md"),
        (23, "two.png"),
        (41, "three.md"),
    ]


def test_a_link_and_a_path_of_one_line_come_in_the_order_of_their_columns() -> None:
    text = "scripts/a.py then [b](docs/b.md) then assets/c.png\n"
    assert [(row[1], row[2]) for row in _rows(text)] == [
        (1, "scripts/a.py"),
        (23, "docs/b.md"),
        (39, "assets/c.png"),
    ]


def test_a_link_in_a_code_span_names_nothing_but_a_path_in_it_does() -> None:
    assert _rows("`[a](docs/a.md)`\n") == []
    assert _rows("`[a](references/a.md)`\n") == [
        (1, 6, "references/a.md", "references/a.md", False)
    ]
    assert _rows("``[a](docs/a.md)`` and [b](docs/b.md)\n") == [
        (1, 28, "docs/b.md", "docs/b.md", False)
    ]


def test_a_link_whose_text_is_code_is_a_link() -> None:
    assert _rows("[`code`](docs/a.md)\n") == [(1, 10, "docs/a.md", "docs/a.md", False)]
    assert _rows("[a `b` c `d`](docs/a.md)\n") == [(1, 15, "docs/a.md", "docs/a.md", False)]
    assert _written("[``x``](docs/a.md) and `[y](docs/b.md)`") == ["docs/a.md"]


def test_a_backtick_that_closes_nothing_does_not_hide_a_link() -> None:
    assert _written("a ` b [x](docs/x.md)") == ["docs/x.md"]


def test_a_link_in_a_fenced_block_names_nothing_but_a_path_in_it_does() -> None:
    text = "```\n[a](docs/a.md)\n[b](references/b.md)\n```\n[c](docs/c.md)\n"
    assert [(row[0], row[2]) for row in _rows(text)] == [(3, "references/b.md"), (5, "docs/c.md")]


def test_a_link_in_an_unclosed_fence_names_nothing() -> None:
    assert _rows("~~~\n[a](docs/a.md)\n") == []


# --- link definitions ------------------------------------------------------------------------


def test_a_link_definition_names_its_target() -> None:
    assert _rows("[ref]: docs/a.md\n") == [(1, 8, "docs/a.md", "docs/a.md", False)]
    assert _rows("[ref]:docs/a.md\n") == [(1, 7, "docs/a.md", "docs/a.md", False)]
    assert _rows('   [Ref One]: docs/a.md "title"\n') == [(1, 15, "docs/a.md", "docs/a.md", False)]
    assert _rows("[ref]: <docs/my file.md>\n") == [
        (1, 9, "docs/my file.md", "docs/my file.md", False)
    ]


def test_a_link_definition_is_cut_and_decoded_like_a_link() -> None:
    assert _written("[ref]: docs/a%20b.md#top") == ["docs/a b.md"]
    assert _rows("[ref]: https://example.com\n") == []
    assert _rows("[ref]: #top\n") == []
    assert _rows("[ref]: <>\n") == []


def test_a_definition_indented_four_spaces_is_code_and_a_definition_in_a_fence_is_ignored() -> None:
    assert _rows("    [ref]: docs/a.md\n") == []
    assert _rows("```\n[ref]: docs/a.md\n```\n") == []


def test_text_that_only_looks_like_a_definition_names_nothing() -> None:
    assert _rows("[ref] docs/a.md\n") == []
    assert _rows("not [ref]: docs/a.md\n") == []


def test_a_target_that_goes_on_past_where_the_path_pattern_stops_is_the_whole_reference() -> None:
    assert _written("[a](references/a+b.md)") == ["references/a+b.md"]
    assert _written("[a](references/a,b.md)") == ["references/a,b.md"]
    assert _written("[a](<references/a b.md>)") == ["references/a b.md"]
    assert _written("[a](assets/x%20y.png)") == ["assets/x y.png"]


# --- the folder of the file that holds the text -----------------------------------------------


def test_a_link_is_taken_from_the_folder_of_its_file_and_a_path_from_the_skill_folder() -> None:
    text = "[b](b.md) [c](../c.md) [d](../../d.md) and references/e.md\n"
    assert [(row[2], row[3], row[4]) for row in _rows(text, base="references")] == [
        ("b.md", "references/b.md", False),
        ("../c.md", "c.md", False),
        ("../../d.md", "../d.md", True),
        ("references/e.md", "references/e.md", False),
    ]


def test_a_link_that_reads_as_a_skill_path_is_read_both_ways_when_the_ways_differ() -> None:
    assert _rows("[b](references/b.md)\n", base="references") == [
        (1, 5, "references/b.md", "references/b.md", False),
        (1, 5, "references/b.md", "references/references/b.md", False),
    ]
    assert _rows("[b](references/b.md)\n") == [(1, 5, "references/b.md", "references/b.md", False)]


def test_a_variable_path_in_a_link_is_taken_from_the_skill_folder() -> None:
    assert _rows("[a](${CLAUDE_SKILL_DIR}/scripts/a.py)\n", base="references") == [
        (1, 5, "${CLAUDE_SKILL_DIR}/scripts/a.py", "scripts/a.py", False)
    ]


# --- lines and hostile text ------------------------------------------------------------------


def test_a_line_over_the_regex_limit_is_not_read_and_the_numbers_go_on() -> None:
    long_line = "scripts/a.py " * 1000
    assert len(long_line) > 10_000
    text = f"scripts/first.py\n{long_line}\nscripts/last.py\n"
    assert [(row[0], row[2]) for row in _rows(text)] == [
        (1, "scripts/first.py"),
        (3, "scripts/last.py"),
    ]


def test_a_line_of_exactly_the_limit_is_read() -> None:
    line = "scripts/a.py" + " " * (10_000 - len("scripts/a.py"))
    assert len(line) == 10_000
    assert _written(line) == ["scripts/a.py"]
    assert _written(line + " ") == []


def test_crlf_text_is_read_by_its_lines() -> None:
    assert _rows("a\r\nscripts/x.py\r\n[b](c.md)\r\n") == [
        (2, 1, "scripts/x.py", "scripts/x.py", False),
        (3, 5, "c.md", "c.md", False),
    ]


@pytest.mark.parametrize(
    "unit",
    ["](a", "](<", "[](", "](a (", '](a "', "](a(", "![", "`](a`", "[a]: ", "](\\", "](a b "],
)
def test_a_line_of_one_unit_repeated_is_read_without_trouble(unit: str) -> None:
    line = (unit * (10_000 // len(unit) + 1))[:10_000]
    assert isinstance(list(references(line + "\n", 1)), list)


def test_a_reference_compares_by_what_it_holds() -> None:
    (item,) = references("scripts/a.py\n", 1)
    assert item == Reference(1, 1, "scripts/a.py", Resolved("scripts/a.py", outside=False))
