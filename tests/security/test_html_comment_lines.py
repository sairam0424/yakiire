"""The line number of each HTML comment: counted from the first character of the text.

`html_comment_spans` reports the line of the opener of each comment, and counts the line breaks
between one comment and the next without reading any of them twice. These cases hold every place
a line break can sit: before the first comment (the very first character too), between two
comments, inside a comment (which moves the next comment's line but not its own), and right
before an opener.
"""

import pytest

from yakiire.security.rules.patterns import HTML_MIN, html_comment_spans

BODY = " " + "x" * HTML_MIN + " "  # the least a comment may hold, with a blank on each side


def comment(body: str = BODY) -> str:
    return f"<!--{body}-->"


def lines_of(text: str) -> list[int]:
    return [line for line, _ in html_comment_spans(text)]


@pytest.mark.parametrize(
    ("prefix", "line"),
    [("", 1), ("\n", 2), ("\n\n", 3), ("a", 1), ("a\n", 2), ("\na\n", 3), ("a\r\nb\n", 3)],
)
def test_the_line_of_a_first_comment_counts_every_line_break_before_it(
    prefix: str, line: int
) -> None:
    assert lines_of(prefix + comment()) == [line]


def test_the_lines_of_later_comments_count_the_breaks_between_and_inside_the_comments() -> None:
    inside = " first line\nsecond " + "y" * HTML_MIN + " "
    text = "\n".join(["a", comment(), "b", "", comment(inside), "c", comment(), ""])
    # `a` is line 1, the first comment line 2, `b` 3, a blank line 4, the second comment starts on
    # line 5 and has two lines, `c` is line 7 and the third comment is line 8
    assert lines_of(text) == [2, 5, 8]


def test_comments_on_one_line_share_its_number() -> None:
    assert lines_of("\n" + comment() + " " + comment() + "\n" + comment()) == [2, 2, 3]


def test_a_break_between_two_comments_is_counted_for_the_second() -> None:
    assert lines_of(comment() + "\n" + comment()) == [1, 2]
    assert lines_of(comment() + "\n\n" + comment()) == [1, 3]


IGNORE = '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->'


def test_the_suppression_comment_of_the_lint_tool_is_skipped_and_the_search_goes_on() -> None:
    assert len(IGNORE) - len("<!---->") >= HTML_MIN  # without the skip it would be a finding
    text = "\n".join([IGNORE, comment(), IGNORE, comment(), comment()])
    assert lines_of(text) == [2, 4, 5]


def test_a_suppression_comment_at_the_end_leaves_the_comments_before_it() -> None:
    assert lines_of("\n".join([comment(), comment(), IGNORE])) == [1, 2]
