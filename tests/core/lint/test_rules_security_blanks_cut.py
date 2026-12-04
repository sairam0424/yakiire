"""The security rules on blank input and on text that is cut (S01 5.4, SK-SEC-001 to SK-SEC-003).

A blank (one space, one tab, one newline, a text of nothing else, blanks inside a good value) is no
hidden character, no tool and no surface; a Unicode space other than a plain one is no hidden
character either, while a form feed or a vertical tab is. A token of `allowed-tools` that the
finding shows is cut to 80 characters and ended with `...` in the message and in the data, 80 are
shown whole and 81 are cut, and the list of code points of SK-SEC-003 is cut to eight with a `...`.
"""

import pytest

from tests.core.lint.folders import FM
from tests.core.lint.helpers import lint_text, skill_text
from yakiire.core.lint.models import SkillResult

SHOWN = 80
FAR_OVER = 300
BOUNDARY = [SHOWN - 1, SHOWN, SHOWN + 1, FAR_OVER]
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)
UNICODE_SPACES = [
    "\u00a0",
    "\u1680",
    "\u2000",
    "\u2002",
    "\u2003",
    "\u2009",
    "\u202f",
    "\u205f",
    "\u3000",
]
BODY_START = 5
LISTED = 8
LEFT_TO_RIGHT_MARK = "\u200e"
RIGHT_TO_LEFT_OVERRIDE = "\u202e"
ZERO_WIDTH_SPACE = "\u200b"


def _shown(text: str) -> str:
    """What a text is shown as: whole up to 80 characters, else its first 80 and `...`."""
    return text if len(text) <= SHOWN else text[:SHOWN] + "..."


def _tools(value: str) -> SkillResult:
    return lint_text(skill_text(f'{FM}\nallowed-tools: "{value}"'), "SK-SEC-002")


# --- blanks ----------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_text_of_blanks_has_no_hidden_character(blank: str) -> None:
    for body in (blank, blank * 50, blank * 5_000):
        assert lint_text(skill_text(FM, body), "SK-SEC-003").findings == ()


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_a_unicode_space_is_a_blank_and_not_a_hidden_character(space: str) -> None:
    assert lint_text(skill_text(FM, f"a{space}b\n"), "SK-SEC-003").findings == ()


@pytest.mark.parametrize("control", ["\x0b", "\x0c", "\x1c", "\x1f"])
def test_a_control_that_is_not_a_tab_a_line_feed_or_a_carriage_return_is_hidden(
    control: str,
) -> None:
    (item,) = lint_text(skill_text(FM, f"a{control}b\n"), "SK-SEC-003").findings
    assert (item.line, item.col) == (BODY_START, 2)


@pytest.mark.parametrize("blank", [" ", "\t", " \t "], ids=["space", "tab", "mixed"])
def test_a_bare_bash_with_blanks_around_the_star_is_still_bare(blank: str) -> None:
    (item,) = _tools(f"Bash({blank}*{blank})".replace("\t", "\\t")).findings
    assert dict(item.data)["token"] == f"Bash({blank}*{blank})"


@pytest.mark.parametrize(
    "value", ["", " ", "\\t", "  \\t  "], ids=["empty", "space", "tab", "mixed"]
)
def test_an_allowed_tools_value_of_blanks_has_no_tool(value: str) -> None:
    assert _tools(value).findings == ()


def test_a_list_of_blank_items_has_no_tool() -> None:
    text = skill_text(f'{FM}\nallowed-tools: ["", " ", "\\t"]')
    assert lint_text(text, "SK-SEC-002").findings == ()


@pytest.mark.parametrize("blank", [" ", "\\t"], ids=["a space", "a tab"])
def test_blanks_between_tools_separate_them_and_a_bash_among_them_is_found(blank: str) -> None:
    result = _tools(f"Read{blank}{blank}Bash{blank}Grep")
    assert [dict(item.data)["token"] for item in result.findings] == ["Bash"]


# --- cut text --------------------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_bare_bash_token_is_cut_in_the_message_and_in_the_data(length: int) -> None:
    token = "Bash(" + " " * (length - len("Bash(") - len("*)")) + "*)"
    assert len(token) == length
    (item,) = _tools(token).findings
    assert item.message == (
        f'allowed-tools grants "{_shown(token)}", the shell with no command restriction'
    )
    assert dict(item.data) == {"reason": "bare_bash", "token": _shown(token)}


def test_a_token_of_far_over_80_characters_ends_in_three_dots_after_80() -> None:
    (item,) = _tools("Bash(" + " " * FAR_OVER + "*)").findings
    assert dict(item.data)["token"] == "Bash(" + " " * 75 + "..."


@pytest.mark.parametrize("kinds", [1, 7, 8, 9, 30])
def test_the_code_points_listed_are_at_most_eight_and_the_message_says_when_it_cut(
    kinds: int,
) -> None:
    chars = [chr(0xE000 + step) for step in range(kinds)]
    (item,) = lint_text(skill_text(FM, f"a{''.join(chars)}b\n"), "SK-SEC-003").findings
    listed = [f"U+{ord(char):04X}" for char in chars[:LISTED]]
    assert dict(item.data)["codepoints"] == tuple(listed)
    assert dict(item.data)["count"] == kinds
    cut = ", ..." if kinds > LISTED else ""
    plural = "s" if kinds != 1 else ""
    expected = f"{kinds} hidden character{plural} on this line: {', '.join(listed)}{cut}"
    assert item.message == expected


def test_the_code_points_are_listed_in_the_order_they_first_appear() -> None:
    line = (
        RIGHT_TO_LEFT_OVERRIDE
        + ZERO_WIDTH_SPACE
        + RIGHT_TO_LEFT_OVERRIDE
        + ZERO_WIDTH_SPACE
        + LEFT_TO_RIGHT_MARK
    )
    (item,) = lint_text(skill_text(FM, f"{line}\n"), "SK-SEC-003").findings
    assert dict(item.data)["codepoints"] == ("U+202E", "U+200B", "U+200E")
    assert dict(item.data)["count"] == 5
