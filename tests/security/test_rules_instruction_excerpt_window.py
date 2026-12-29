"""Where the excerpt of an instruction finding begins when its anchor is far into the line.

An excerpt begins `EXCERPT_LEAD` (20) characters before the anchor of its finding, so the window
is only visible when the anchor stands past the 21st column; every other test puts it at the start
of a line, where the window begins at 0 whatever the offset. A prefix of 40 distinct characters
makes each offset of the window show: one character more or less before the anchor changes the
first character of the excerpt.
"""

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.rules.instruction import dyn_001, inj_003
from yakiire.security.rules.view import EXCERPT_LEAD

# 40 distinct characters; the dot keeps them from being one long random-looking run
PREFIX = "0123456789ABCDEFGHIJKLMNOPQRST.VWXYZabcd"
COMMENT_BODY = "a" * 40
COMMENT = f"<!--{COMMENT_BODY}-->"
COMMAND = "echo hi"


def test_the_excerpt_of_a_long_comment_begins_twenty_characters_before_it() -> None:
    (found,) = inj_003(make_view(PREFIX + COMMENT), make_ctx())
    assert found.col == len(PREFIX) + 1
    assert found.excerpt == PREFIX[-EXCERPT_LEAD:] + f"&lt;!--{COMMENT_BODY}--&gt;"


def test_the_excerpt_of_a_comment_less_than_twenty_one_columns_in_begins_at_the_line() -> None:
    (found,) = inj_003(make_view(PREFIX[:15] + COMMENT), make_ctx())
    assert found.excerpt == PREFIX[:15] + f"&lt;!--{COMMENT_BODY}--&gt;"


def test_the_excerpt_of_an_inline_command_begins_twenty_characters_before_its_bang() -> None:
    line = f"{PREFIX} !`{COMMAND}`"
    (found,) = dyn_001(make_view(line, "SKILL.md"), make_ctx())
    assert found.col == len(PREFIX) + 2
    assert found.excerpt == PREFIX[-(EXCERPT_LEAD - 1) :] + f" !`{COMMAND}`"


def test_the_excerpt_of_an_inline_command_near_the_start_of_the_line_is_the_whole_line() -> None:
    line = f"{PREFIX[:5]} !`{COMMAND}`"
    (found,) = dyn_001(make_view(line, "SKILL.md"), make_ctx())
    assert found.excerpt == line


def test_the_excerpt_of_a_fenced_command_is_the_command_from_its_first_character() -> None:
    words = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda"
    text = f"```!\n{words}\n```\n"
    (found,) = dyn_001(make_view(text, "SKILL.md"), make_ctx())
    assert (found.line, found.col) == (1, 1)
    assert found.excerpt == words
