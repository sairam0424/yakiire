"""The blanks of a text count as characters in the limits of five rules (S01 5.4).

The spec says "at most N characters" of the parsed string, so a blank is a character like any
other and the rules measure `len(text)`, never `len(text.strip())`. SK-DESC-006 is the one rule that
cuts the blanks at both ends before it counts (test_rules_desc_blanks.py pins that). For
SK-DESC-002, SK-DESC-003, SK-NAME-002, SK-FM-007 and the matchers of SK-HOOK-001 the choice is ours
too and only these tests hold it: every case sits on the cap and is padded with blanks, so a rule
that counted the stripped text would let it pass where the real one reports the whole length.
"""

import json

import pytest

from tests.core.lint.helpers import (
    context,
    facts_with_frontmatter,
    lint_description,
    lint_text,
    skill_text,
)
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.hooks import hook_001
from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    HOOK_MAX_MATCHER_CHARS,
    MAX_COMPAT_CHARS,
    MAX_DESC_CHARS,
    MAX_NAME_LEN,
)

DESC = "Use when the user asks for a demo."
FRONT = f"name: demo\ndescription: {DESC}"
BLANKS = {"a space": " ", "a tab": "\t", "a no-break space": "\u00a0"}


def _lengths(result: SkillResult, reason: str, key: str = "length") -> list[object]:
    return [item.data[key] for item in result.findings if item.data["reason"] == reason]


# --- SK-DESC-002 ------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", list(BLANKS.values()), ids=list(BLANKS))
def test_a_blank_after_1024_characters_makes_a_description_too_long(blank: str) -> None:
    padded = "d" * MAX_DESC_CHARS + blank
    assert _lengths(lint_description(padded, "SK-DESC-002"), "too_long") == [MAX_DESC_CHARS + 1]


def test_a_blank_before_1024_characters_makes_a_description_too_long() -> None:
    padded = " " + "d" * MAX_DESC_CHARS
    assert _lengths(lint_description(padded, "SK-DESC-002"), "too_long") == [MAX_DESC_CHARS + 1]


def test_blanks_on_both_sides_are_added_to_the_length_of_a_description() -> None:
    padded = " " * 3 + "d" * MAX_DESC_CHARS + " " * 4
    assert _lengths(lint_description(padded, "SK-DESC-002"), "too_long") == [MAX_DESC_CHARS + 7]


def test_a_description_of_nothing_but_blanks_is_as_long_as_the_blanks() -> None:
    padded = " " * (MAX_DESC_CHARS + 1)
    assert _lengths(lint_description(padded, "SK-DESC-002"), "too_long") == [MAX_DESC_CHARS + 1]


def test_a_description_of_1024_characters_that_has_blanks_in_them_passes() -> None:
    padded = " " + "d" * (MAX_DESC_CHARS - 2) + " "
    assert len(padded) == MAX_DESC_CHARS
    assert lint_description(padded, "SK-DESC-002").findings == ()


# --- SK-DESC-003 ------------------------------------------------------------------------------


def _listing(description: str, when_to_use: str | None = None) -> list[object]:
    extra = "" if when_to_use is None else f"when_to_use: {json.dumps(when_to_use)}"
    return _lengths(lint_description(description, "SK-DESC-003", extra=extra), "listing_truncated")


def test_a_trailing_blank_after_1536_characters_of_description_truncates_the_listing() -> None:
    assert _listing("d" * CC_LISTING_DESC_CAP + " ") == [CC_LISTING_DESC_CAP + 1]


def test_a_leading_blank_before_1536_characters_of_description_truncates_the_listing() -> None:
    assert _listing(" " + "d" * CC_LISTING_DESC_CAP) == [CC_LISTING_DESC_CAP + 1]


def test_a_description_of_nothing_but_blanks_fills_the_listing_as_far_as_it_goes() -> None:
    assert _listing(" " * (CC_LISTING_DESC_CAP + 1)) == [CC_LISTING_DESC_CAP + 1]


def test_blanks_in_when_to_use_count_toward_the_listing() -> None:
    description = "d" * 1000
    assert _listing(description, "w" * 534 + " ") == []
    assert _listing(description, "w" * 535 + " ") == [1000 + 1 + 536]
    assert _listing(description, " " + "w" * 535) == [1000 + 1 + 536]


def test_a_when_to_use_of_one_blank_is_present_and_adds_itself_and_the_separator() -> None:
    assert _listing("d" * (CC_LISTING_DESC_CAP - 2), " ") == []
    assert _listing("d" * (CC_LISTING_DESC_CAP - 1), " ") == [CC_LISTING_DESC_CAP + 1]


# --- SK-NAME-002 ------------------------------------------------------------------------------


def _name_lengths(name: str) -> list[tuple[object, object]]:
    text = skill_text(f"name: {json.dumps(name)}\ndescription: {DESC}")
    result = lint_text(text, "SK-NAME-002", dir_name=name)
    return [(item.data["reason"], item.data["length"]) for item in result.findings]


def test_a_name_of_one_blank_is_one_character_long() -> None:
    assert _name_lengths(" ") == []


def test_a_blank_after_64_characters_makes_a_name_too_long() -> None:
    assert _name_lengths("a" * MAX_NAME_LEN + " ") == [("too_long", MAX_NAME_LEN + 1)]


def test_a_blank_before_64_characters_makes_a_name_too_long() -> None:
    assert _name_lengths(" " + "a" * MAX_NAME_LEN) == [("too_long", MAX_NAME_LEN + 1)]


def test_a_name_of_64_characters_with_a_blank_among_them_passes() -> None:
    assert _name_lengths(" " + "a" * (MAX_NAME_LEN - 1)) == []


# --- SK-FM-007 --------------------------------------------------------------------------------


def _compatibility(value: str) -> list[tuple[object, object]]:
    result = lint_text(skill_text(f"{FRONT}\ncompatibility: {json.dumps(value)}"), "SK-FM-007")
    return [(item.data["reason"], item.data.get("length")) for item in result.findings]


def test_a_trailing_blank_after_500_characters_makes_a_compatibility_too_long() -> None:
    assert _compatibility("c" * MAX_COMPAT_CHARS + " ") == [("too_long", MAX_COMPAT_CHARS + 1)]


def test_a_leading_blank_before_500_characters_makes_a_compatibility_too_long() -> None:
    assert _compatibility(" " + "c" * MAX_COMPAT_CHARS) == [("too_long", MAX_COMPAT_CHARS + 1)]


def test_a_compatibility_of_nothing_but_blanks_is_as_long_as_the_blanks() -> None:
    assert _compatibility(" " * (MAX_COMPAT_CHARS + 1)) == [("too_long", MAX_COMPAT_CHARS + 1)]


def test_a_compatibility_of_500_characters_with_a_blank_among_them_passes() -> None:
    assert _compatibility(" " + "c" * (MAX_COMPAT_CHARS - 1)) == []


# --- SK-HOOK-001 ------------------------------------------------------------------------------


def _handler() -> dict[str, object]:
    return {"type": "command", "command": "true"}


def _matcher_chars(matcher: str, handlers: int = 1) -> list[tuple[object, object]]:
    group = {"matcher": matcher, "hooks": [_handler() for _ in range(handlers)]}
    facts = facts_with_frontmatter(
        {"name": "demo", "description": "d", "hooks": {"PreToolUse": [group]}}
    )
    found = hook_001(facts, context(select=("SK-HOOK-001",)))
    return [(item.data["reason"], item.data["chars"]) for item in found]


def test_a_trailing_blank_after_16384_characters_of_matcher_is_over_the_limit() -> None:
    assert _matcher_chars("m" * HOOK_MAX_MATCHER_CHARS + " ") == [
        ("matchers_too_long", HOOK_MAX_MATCHER_CHARS + 1)
    ]


def test_a_leading_blank_before_16384_characters_of_matcher_is_over_the_limit() -> None:
    assert _matcher_chars(" " + "m" * HOOK_MAX_MATCHER_CHARS) == [
        ("matchers_too_long", HOOK_MAX_MATCHER_CHARS + 1)
    ]


def test_a_matcher_of_nothing_but_blanks_counts_every_blank() -> None:
    assert _matcher_chars(" " * (HOOK_MAX_MATCHER_CHARS + 1)) == [
        ("matchers_too_long", HOOK_MAX_MATCHER_CHARS + 1)
    ]


def test_the_blanks_of_a_matcher_count_once_for_each_handler_of_its_group() -> None:
    half = HOOK_MAX_MATCHER_CHARS // 2
    assert _matcher_chars(" " * half, handlers=2) == []
    assert _matcher_chars(" " * (half + 1), handlers=2) == [("matchers_too_long", 2 * (half + 1))]


def test_a_matcher_of_16384_characters_with_a_blank_among_them_passes() -> None:
    assert _matcher_chars(" " + "m" * (HOOK_MAX_MATCHER_CHARS - 1)) == []
