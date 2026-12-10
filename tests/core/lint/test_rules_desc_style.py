"""SK-DESC-005 to SK-DESC-007: how a description is written (S01 5.4, oracles 5 and 8).

DESC-005 wants the third person outside quotes and backticks; DESC-006 wants a description of at
least 40 characters that does not open with a vague phrase, and emits `too_short` and then `vague`;
DESC-007 refuses angle brackets, an error for the `claude-ai` target. The rest of the description
rules are in test_rules_name_desc.py.
"""

import pytest

from tests.core.lint.helpers import check_of, lint_text, shape, skill_text, verdicts
from tests.core.lint.helpers import lint_description as _desc
from yakiire.core.lint.models import SkillResult
from yakiire.core.skillfmt.constants import MAX_REGEX_LINE_CHARS, TIERS

DESC = "Runs the demo checks. Use when the user asks for a demo."
THIRD_PERSON_HINT = "rewrite it in the third person, without I, we or you"
SPECIFIC_HINT = "name the input, the output and the situation"


def _reasons(result: SkillResult) -> list[object]:
    return [item.data["reason"] for item in result.findings]


# --- SK-DESC-005: the point of view (oracle 8) ------------------------------------------------


def test_oracle_8_first_and_second_person_fail_and_third_person_passes() -> None:
    first = _desc("I can help you process Excel files", "SK-DESC-005")
    second = _desc("You can use this to process Excel files", "SK-DESC-005")
    third = _desc("Processes Excel files and generates reports", "SK-DESC-005")
    assert [verdicts(item) for item in (first, second, third)] == [
        [("SK-DESC-005", "warn", "first_or_second_person")],
        [("SK-DESC-005", "warn", "first_or_second_person")],
        [],
    ]


def test_the_finding_names_the_first_word_found() -> None:
    (item,) = _desc("I can help you process Excel files", "SK-DESC-005", tier="core").findings
    assert shape(item) == (
        "SK-DESC-005",
        "warn",
        'description uses the first or second person ("I")',
        3,
        1,
        THIRD_PERSON_HINT,
        {"reason": "first_or_second_person", "word": "I"},
    )
    assert item.blocking is True


@pytest.mark.parametrize("word", ["I", "me", "my", "we", "our", "you", "your", "You", "WE"])
def test_each_pronoun_is_found(word: str) -> None:
    assert _reasons(_desc(f"Parses files for {word} today", "SK-DESC-005")) == [
        "first_or_second_person"
    ]


@pytest.mark.parametrize(
    "text",
    [
        "Replies to `you` in logs",
        'Use when the user says "help me" or "show you"',
        "Use when the user says \u201chelp me\u201d",
        "Use when the user says 'help me'",
        "Handles `I` and \"we\" and 'you' markers",
        "Parses the user's invoices and Bob's receipts",
    ],
)
def test_a_pronoun_inside_quotes_or_backticks_is_not_the_authors_voice(text: str) -> None:
    assert _desc(text, "SK-DESC-005").findings == ()


def test_an_apostrophe_is_not_a_quote_and_an_unclosed_quote_hides_nothing() -> None:
    assert _reasons(_desc("Parses the user's files for you", "SK-DESC-005")) == [
        "first_or_second_person"
    ]
    assert _reasons(_desc('Parses "files for you', "SK-DESC-005")) == ["first_or_second_person"]


def test_words_that_only_contain_a_pronoun_are_not_pronouns() -> None:
    assert _desc("Parses wedding photos and mercury records", "SK-DESC-005").findings == ()


def test_a_description_over_the_line_limit_is_not_read_by_the_pattern() -> None:
    at_limit = "x" * (MAX_REGEX_LINE_CHARS - 2) + " I"
    assert len(at_limit) == MAX_REGEX_LINE_CHARS
    assert _reasons(_desc(at_limit, "SK-DESC-005")) == ["first_or_second_person"]
    result = _desc(at_limit + " ", "SK-DESC-005")
    assert result.findings == ()
    assert check_of(result, "SK-DESC-005").status == "skipped"


def test_a_description_of_thousands_of_unclosed_quotes_is_skipped_not_scanned() -> None:
    result = _desc("\u201ca " * 12_000, "SK-DESC-005")
    assert check_of(result, "SK-DESC-005").status == "skipped"


# --- SK-DESC-006: specific enough (oracle 5) --------------------------------------------------


def test_oracle_5_a_short_vague_description_has_three_findings_in_order() -> None:
    result = _desc("Helps with PDFs.", "SK-DESC-004", "SK-DESC-006")
    assert [(item.rule_id, item.severity, item.data["reason"]) for item in result.findings] == [
        ("SK-DESC-004", "warn", "no_trigger"),
        ("SK-DESC-006", "warn", "too_short"),
        ("SK-DESC-006", "warn", "vague"),
    ]


def test_the_two_findings_of_the_specificity_rule_say_what_is_wrong() -> None:
    short, vague = _desc("Helps with PDFs.", "SK-DESC-006").findings
    assert shape(short) == (
        "SK-DESC-006",
        "warn",
        "description is 16 characters long; at least 40 are expected",
        3,
        1,
        SPECIFIC_HINT,
        {"reason": "too_short", "length": 16, "minimum": 40},
    )
    assert shape(vague) == (
        "SK-DESC-006",
        "warn",
        "description only says that the skill helps with something",
        3,
        1,
        SPECIFIC_HINT,
        {"reason": "vague"},
    )
    assert (short.blocking, vague.blocking) == (False, False)


def test_a_description_is_long_enough_from_forty_characters() -> None:
    assert _reasons(_desc("p" * 39, "SK-DESC-006")) == ["too_short"]
    assert _desc("p" * 40, "SK-DESC-006").findings == ()


def test_the_length_is_that_of_the_text_without_blanks_around_it() -> None:
    assert _reasons(_desc("   " + "p" * 30 + "   ", "SK-DESC-006")) == ["too_short"]


def test_a_short_description_that_is_not_vague_is_only_too_short() -> None:
    assert _reasons(_desc("Parses PDFs.", "SK-DESC-006")) == ["too_short"]


@pytest.mark.parametrize(
    "text",
    [
        "Helps with PDFs.",
        "helps with " + "x" * 29,
        "Assists with spreadsheets.",
        "Processes data.",
        "Handles files and more.",
        "Manages documents",
        "Does stuff with things around the house all day long.",
        "  Helps with PDFs.",
    ],
)
def test_the_vague_openings_are_found(text: str) -> None:
    assert "vague" in _reasons(_desc(text, "SK-DESC-006"))


@pytest.mark.parametrize(
    "text",
    [
        "Helps with " + "x" * 41,
        "Processes data " + "x" * 30,
        "Extracts the line items from an invoice PDF into a CSV file.",
        "Helps the team with PDFs and other kinds of documents today.",
    ],
)
def test_a_description_that_says_more_is_not_vague(text: str) -> None:
    assert _desc(text, "SK-DESC-006").findings == ()


# --- SK-DESC-007: angle brackets --------------------------------------------------------------


@pytest.mark.parametrize("text", ["Use <this> skill", "a < b", "a > b", "Use <tag"])
def test_an_angle_bracket_in_a_description_is_a_warning(text: str) -> None:
    (item,) = _desc(text, "SK-DESC-007").findings
    assert shape(item) == (
        "SK-DESC-007",
        "warn",
        "description contains an angle bracket",
        3,
        1,
        "write the placeholder in words, without angle brackets",
        {"reason": "angle_brackets"},
    )
    assert item.blocking is False


def test_the_angle_bracket_is_an_error_for_the_claude_ai_target() -> None:
    for tier in TIERS:
        (item,) = _desc(
            "Use <this> skill", "SK-DESC-007", tier=tier, targets=("claude-ai",)
        ).findings
        assert (item.severity, item.blocking) == ("error", True)


def test_a_description_with_no_angle_bracket_passes() -> None:
    result = _desc("Use this skill to parse [invoices] & {receipts}", "SK-DESC-007")
    assert result.findings == ()
    assert check_of(result, "SK-DESC-007").status == "pass"


# --- description rules that are skipped -------------------------------------------------------


@pytest.mark.parametrize("line", ["description:", "description: 42", "description: [a]"])
def test_a_missing_empty_or_non_text_description_skips_every_description_rule(line: str) -> None:
    result = lint_text(skill_text(f"name: demo\n{line}"), "SK-DESC")
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["skipped"] * 7
    assert result.internal_errors == ()


def test_a_skill_with_no_description_key_skips_every_description_rule() -> None:
    result = lint_text(skill_text("name: demo"), "SK-DESC")
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["skipped"] * 7


def test_the_description_rules_run_when_the_name_is_missing() -> None:
    result = lint_text(skill_text(f"description: {DESC}"), "SK-DESC")
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 7
