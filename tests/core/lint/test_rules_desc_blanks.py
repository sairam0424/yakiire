"""SK-DESC-006 measures the description without the blanks around it (S01 5.4).

The spec says only "at least 40 characters"; the rule counts the text that is left once the blanks
at both ends are cut off, because the blanks of a padded scalar say nothing about the skill. That
choice is ours, and these tests are what pins it: each case below has an unstripped length of 40
or more and a stripped length under 40, so a rule that counted the raw text would let it pass
where this one reports `too_short`. test_rules_desc_style.py holds the other cases of the rule.
"""

import json

import pytest

from tests.core.lint.helpers import lint_description, lint_text, shape, skill_text, verdicts
from yakiire.core.lint.models import SkillResult
from yakiire.core.skillfmt.constants import MIN_DESC_CHARS

SPECIFIC_HINT = "name the input, the output and the situation"
WORD = "p" * 30


def _too_short_lengths(result: SkillResult) -> list[object]:
    return [item.data["length"] for item in result.findings if item.data["reason"] == "too_short"]


def _block_scalar(indicator: str, text: str) -> SkillResult:
    frontmatter = f"name: demo\ndescription: {indicator}\n  {text}"
    return lint_text(skill_text(frontmatter), "SK-DESC-006")


def test_blanks_on_both_sides_do_not_count_toward_the_forty_characters() -> None:
    padded = " " * 3 + WORD + " " * 7
    assert len(padded) == MIN_DESC_CHARS
    (item,) = lint_description(padded, "SK-DESC-006").findings
    assert shape(item) == (
        "SK-DESC-006",
        "warn",
        "description is 30 characters long; at least 40 are expected",
        3,
        1,
        SPECIFIC_HINT,
        {"reason": "too_short", "length": 30, "minimum": MIN_DESC_CHARS},
    )


@pytest.mark.parametrize(
    "padded",
    [" " * 10 + WORD, WORD + " " * 10],
    ids=["leading blanks only", "trailing blanks only"],
)
def test_blanks_on_one_side_do_not_count_either(padded: str) -> None:
    assert len(padded) == MIN_DESC_CHARS
    assert _too_short_lengths(lint_description(padded, "SK-DESC-006")) == [30]


def test_a_tab_is_a_blank_too() -> None:
    padded = "\t" * 10 + WORD
    assert json.dumps(padded).count("\\t") == 10
    assert _too_short_lengths(lint_description(padded, "SK-DESC-006")) == [30]


def test_forty_characters_of_text_pass_whatever_the_blanks_around_them() -> None:
    padded = " " * 5 + "p" * MIN_DESC_CHARS + " " * 5
    assert lint_description(padded, "SK-DESC-006").findings == ()


def test_a_text_of_thirty_nine_characters_fails_whatever_the_blanks_around_it() -> None:
    padded = " " * 5 + "p" * (MIN_DESC_CHARS - 1) + " " * 5
    assert _too_short_lengths(lint_description(padded, "SK-DESC-006")) == [MIN_DESC_CHARS - 1]


def test_the_line_break_that_a_block_scalar_keeps_does_not_count() -> None:
    # `|` keeps one final line break, so the 39 characters of text are 40 in the parsed string.
    short = _block_scalar("|", "p" * (MIN_DESC_CHARS - 1))
    assert _too_short_lengths(short) == [MIN_DESC_CHARS - 1]
    assert _block_scalar("|", "p" * MIN_DESC_CHARS).findings == ()


def test_a_folded_scalar_is_measured_the_same_way() -> None:
    short = _block_scalar(">", "p" * (MIN_DESC_CHARS - 1))
    assert verdicts(short) == [("SK-DESC-006", "warn", "too_short")]
    assert _too_short_lengths(short) == [MIN_DESC_CHARS - 1]
