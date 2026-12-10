"""Two edges of the name rules that the other tests leave open (S01 5.4, oracles 1 and 4).

SK-NAME-004 compares the whole name with the two reserved names (`synced`, `anthropic-skills`): a
name that only contains one of them is not reserved. SK-NAME-001 lists `invalid_char` only for a
character of ASCII that is not a letter, a digit or a hyphen; a character outside ASCII is
`non_ascii` and nothing else, however little of a letter it is (a euro sign, a dash, a no-break
space).
"""

import json

import pytest

from tests.core.lint.helpers import lint_text, skill_text
from yakiire.core.lint.models import SkillResult

DESC = "Use when the user asks for a demo."

EURO = "\u20ac"
EN_DASH = "\u2013"
ELLIPSIS = "\u2026"
NO_BREAK_SPACE = "\u00a0"
ZERO_WIDTH_SPACE = "\u200b"
MIDDLE_DOT = "\u00b7"
INVERTED_QUESTION_MARK = "\u00bf"


def _name(value: str, *select: str) -> SkillResult:
    text = skill_text(f"name: {json.dumps(value)}\ndescription: {DESC}")
    return lint_text(text, *select, dir_name=value)


# --- SK-NAME-004: the reserved names are matched whole ----------------------------------------


@pytest.mark.parametrize("name", ["synced-docs", "my-synced", "xsynced", "synced2", "unsynced"])
def test_a_name_that_only_contains_synced_is_not_reserved(name: str) -> None:
    assert _name(name, "SK-NAME-004").findings == ()


@pytest.mark.parametrize(
    "name", ["anthropic-skills-2", "my-anthropic-skills", "anthropic-skills2", "xanthropic-skills"]
)
def test_a_name_that_only_contains_anthropic_skills_is_not_reserved(name: str) -> None:
    (item,) = _name(name, "SK-NAME-004").findings
    assert dict(item.data) == {"reason": "reserved_substring", "words": ("anthropic",)}


@pytest.mark.parametrize("name", ["Synced", "SYNCED", "Anthropic-Skills"])
def test_a_reserved_name_in_other_letters_is_not_reserved_and_is_an_invalid_name_instead(
    name: str,
) -> None:
    reasons = [item.data["reason"] for item in _name(name, "SK-NAME-004").findings]
    assert "reserved" not in reasons
    assert [item.data["reason"] for item in _name(name, "SK-NAME-001").findings] == ["uppercase"]


# --- SK-NAME-001: a character outside ASCII is non_ascii only ---------------------------------


@pytest.mark.parametrize(
    "name",
    [
        pytest.param(f"a{EURO}", id="euro"),
        pytest.param(EURO, id="euro alone"),
        pytest.param(f"a{EN_DASH}b", id="en dash"),
        pytest.param(f"a{ELLIPSIS}", id="ellipsis"),
        pytest.param(f"a{NO_BREAK_SPACE}b", id="no-break space"),
        pytest.param(f"a{ZERO_WIDTH_SPACE}", id="zero-width space"),
        pytest.param(f"ab{MIDDLE_DOT}c", id="middle dot"),
        pytest.param(f"{INVERTED_QUESTION_MARK}que", id="inverted question mark"),
    ],
)
def test_a_character_outside_ascii_that_is_not_a_letter_is_not_also_an_invalid_char(
    name: str,
) -> None:
    assert not name.isascii()
    (item,) = _name(name, "SK-NAME-001").findings
    assert dict(item.data) == {"reason": "non_ascii", "reasons": ("non_ascii",)}


def test_an_ascii_character_beside_one_outside_ascii_is_still_an_invalid_char() -> None:
    (item,) = _name(f"a{EURO}_b", "SK-NAME-001").findings
    assert dict(item.data) == {"reason": "non_ascii", "reasons": ("non_ascii", "invalid_char")}
