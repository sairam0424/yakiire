"""The excerpt of a vertical-padding finding (INJ-005, `pad_v`) shows the content the padding hides.

The finding stands on the first character of content after the line breaks, which may be far into
its line (the line is indented). The excerpt is cut from a window that begins `EXCERPT_LEAD` (20)
characters before that character and reads `EXCERPT_SPAN` (320) characters, and the blanks it holds
are collapsed when it is cleaned. So the window cannot be seen at its start (only blanks come
before the content); it is seen at its end: a marker at the last offset the window reads is shown
and one a character further is not. An anchor that is one column off moves that end by one.

The line holds no run of 200 blanks (which would be a finding of its own, `pad_h`): the blanks
between the content and the marker are cut into runs by dots.
"""

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.rules.instruction import inj_005
from yakiire.security.rules.view import EXCERPT_LEAD, EXCERPT_SPAN

PAD_BREAKS = 50
MARKER = "M"
CONTENT = "b"
BLANK_RUN = 150  # blanks between two dots, under the 200 of a padded line
# Columns of the content: the window begins at 0 for the first four (an offset of 20 or less) and
# at an offset that shows in the end of the window for the others.
INDENTS = (0, 5, 19, 20, 21, 22, 30, 100, 199)


def _last_content_offset(indent: int) -> int:
    """The offset from the content of the last character the excerpt window reads."""
    window_start = max(0, indent - EXCERPT_LEAD)
    return window_start + EXCERPT_SPAN - 1 - indent


def _filler(length: int) -> str:
    """`length` characters of blanks cut into runs of `BLANK_RUN` by dots."""
    unit = " " * BLANK_RUN + "."
    return (unit * (length // len(unit) + 1))[:length]


def _excerpt_of(indent: int, offset: int) -> tuple[str, str]:
    """The excerpt of the padding finding for the content at column `indent` + 1 and a marker
    `offset` characters after it, and the filler between them."""
    filler = _filler(offset - 1)
    line = " " * indent + CONTENT + filler + MARKER
    (found,) = inj_005(make_view("a" + "\n" * PAD_BREAKS + line + "\n"), make_ctx())
    assert (found.note, found.line, found.col) == ("pad_v", PAD_BREAKS + 1, indent + 1)
    return found.excerpt, filler


@pytest.mark.parametrize("indent", INDENTS)
def test_a_marker_on_the_last_character_of_the_window_is_shown(indent: int) -> None:
    excerpt, filler = _excerpt_of(indent, _last_content_offset(indent))
    assert excerpt == CONTENT + " ." * filler.count(".") + f" {MARKER}"


@pytest.mark.parametrize("indent", INDENTS)
def test_a_marker_one_character_past_the_window_is_not_shown(indent: int) -> None:
    excerpt, filler = _excerpt_of(indent, _last_content_offset(indent) + 1)
    assert excerpt == CONTENT + " ." * filler.count(".")
