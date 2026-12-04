"""The exact width of what SCAN-DEP-001 reads after an installer: `LINE_WINDOW` characters counted
from the end of the installer word, no more and no fewer.

A pin mark that is the last character of the window is read and a mark one character further is
not, so a window that is one character too wide or too narrow changes the answer. The existing
tests of a long line sit tens of characters away from the edge and cannot tell.
"""

from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import LINE_WINDOW
from yakiire.security.rules.deps import dep_001

NAME: Final = "requests"
OPTION: Final = "-U "


def last_read_index(lead: str, installer: str) -> int:
    """The index (from 0) of the last character of the window: the window starts where the
    installer word ends, after `lead`, and is `LINE_WINDOW` characters wide."""
    return len(lead) + len(installer) + LINE_WINDOW - 1


def line_with_mark_at(mark: str, index: int, lead: str = "", installer: str = "pip") -> str:
    """`lead`, the installer and its verb, a run of options and blanks, `requests`, then `mark`
    and `1`, laid out so that the first character of `mark` stands at `index` of the line."""
    head = f"{lead}{installer} install "
    padding = index - len(head) - len(NAME)
    options = OPTION * (padding // len(OPTION))
    blanks = " " * (padding - len(options))
    line = f"{head}{options}{blanks}{NAME}{mark}1"
    assert line.index(mark) == index
    return line


def found_at(text: str) -> list[int]:
    """The column of each DEP-001 finding in `text`, as one line."""
    return [each.col for each in dep_001(make_view(text), make_ctx())]


@pytest.mark.parametrize(
    ("mark", "offset", "findings"),
    [
        ("<", 0, 0),
        ("<", 1, 1),
        ("==", -1, 0),
        ("==", 0, 1),
        ("==", 1, 1),
    ],
    ids=[
        "one-mark-last-read",
        "one-mark-first-unread",
        "two-marks-both-read",
        "two-marks-cut-in-the-middle",
        "two-marks-both-unread",
    ],
)
def test_a_pin_mark_is_read_up_to_the_last_character_of_the_window_and_not_beyond(
    mark: str, offset: int, findings: int
) -> None:
    index = last_read_index("", "pip") + offset
    assert len(found_at(line_with_mark_at(mark, index))) == findings


@pytest.mark.parametrize(
    ("lead", "installer"),
    [
        ("", "pip"),
        ("sudo ", "pip"),
        ("cd x && ", "pip3.12"),
        ("", "python -m pip"),
        ("", "uv pip"),
        ("", "npm"),
    ],
    ids=["bare", "after-sudo", "after-and", "python-m-pip", "uv-pip", "npm"],
)
def test_the_window_is_counted_from_the_end_of_the_installer_word(
    lead: str, installer: str
) -> None:
    edge = last_read_index(lead, installer)
    column = len(lead) + 1
    pinned = line_with_mark_at("<", edge, lead, installer)
    unpinned = line_with_mark_at("<", edge + 1, lead, installer)
    assert found_at(pinned) == []
    assert found_at(unpinned) == [column]
