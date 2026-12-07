"""Blanks in a name and a description: one blank, one tab, one newline, and blanks around a good
value (S01 5.4, oracles 1 to 6 and 8).

A blank is a character like any other for the rules of `name` and `description`. The name rules
read the name as written: `" "` is a name of one character that is not allowed (SK-NAME-001
`invalid_char`, never `empty`), is as long as one character (SK-NAME-002), is compared whole with
the folder (SK-NAME-003) and with the reserved words (SK-NAME-004), and is no generic word
(SK-NAME-005). The description rules read it the same way except for the two that say so:
SK-DESC-001 and SK-DESC-006 cut the blanks at both ends before they look. Every case here pins
the whole finding (message, position, hint and data), not only its rule id.
"""

import json

import pytest

from tests.core.lint.helpers import (
    check_of,
    lint_description,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import SkillResult
from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    MAX_REGEX_LINE_CHARS,
    MIN_DESC_CHARS,
)

BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)
NO_BREAK_SPACE = "\u00a0"
EM_SPACE = "\u2003"

GOOD_DESC = "Runs the demo checks. Use when the user asks for a demo."
GOOD_NAME = "my-skill"
NAME_HINT = "use lowercase letters, digits and single hyphens, like my-skill"
INVALID_CHAR_WHY = "it has a character other than a-z, 0-9 and -"
FOLDER_HINT = "rename the folder or the name so that they are the same"
EMPTY_HINT = "write one or two sentences that say what the skill does and when to use it"
TRIGGER_HINT = 'add a sentence such as "Use when the user asks for ..."'
SPECIFIC_HINT = "name the input, the output and the situation"
THIRD_PERSON_HINT = "rewrite it in the third person, without I, we or you"
BRACKET_HINT = "write the placeholder in words, without angle brackets"


def _name(value: str, *select: str, dir_name: str | None = None) -> SkillResult:
    """The rules `select` on a skill named `value` whose folder is `dir_name` (default: `value`)."""
    text = skill_text(f"name: {json.dumps(value)}\ndescription: {GOOD_DESC}")
    folder = value if dir_name is None else dir_name
    return lint_text(text, *select, dir_name=folder)


def _reasons(result: SkillResult) -> list[object]:
    return [dict(item.data)["reasons"] for item in result.findings]


# --- SK-NAME-001: a blank is an invalid character, never an empty name -------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_name_of_one_blank_is_an_invalid_char_and_not_empty(blank: str) -> None:
    (item,) = _name(blank, "SK-NAME-001").findings
    assert shape(item) == (
        "SK-NAME-001",
        "error",
        f'name "{blank}" is not valid: {INVALID_CHAR_WHY}',
        2,
        1,
        NAME_HINT,
        {"reason": "invalid_char", "reasons": ("invalid_char",)},
    )
    assert item.blocking is True


@pytest.mark.parametrize("blanks", ["  ", "\t\t", "\n\n", " \t\n", "     "])
def test_a_name_of_several_blanks_is_an_invalid_char_and_not_empty(blanks: str) -> None:
    (item,) = _name(blanks, "SK-NAME-001").findings
    assert dict(item.data) == {"reason": "invalid_char", "reasons": ("invalid_char",)}


@pytest.mark.parametrize(
    "name",
    [
        f" {GOOD_NAME}",
        f"{GOOD_NAME} ",
        f"\t{GOOD_NAME}",
        f"{GOOD_NAME}\t",
        f"\n{GOOD_NAME}",
        f"{GOOD_NAME}\n",
        f" {GOOD_NAME} ",
        "my skill",
        "my\tskill",
        "my-\nskill",
    ],
)
def test_blanks_around_or_inside_a_good_name_make_it_an_invalid_char(name: str) -> None:
    (item,) = _name(name, "SK-NAME-001").findings
    assert shape(item) == (
        "SK-NAME-001",
        "error",
        f'name "{name}" is not valid: {INVALID_CHAR_WHY}',
        2,
        1,
        NAME_HINT,
        {"reason": "invalid_char", "reasons": ("invalid_char",)},
    )


@pytest.mark.parametrize(
    "name, reasons",
    [
        (" A", ("uppercase", "invalid_char")),
        (" -", ("trailing_hyphen", "invalid_char")),
        ("- ", ("leading_hyphen", "invalid_char")),
        ("- -", ("leading_hyphen", "trailing_hyphen", "invalid_char")),
        ("é ", ("non_ascii", "invalid_char")),
        ("a-- b", ("double_hyphen", "invalid_char")),
    ],
)
def test_a_blank_adds_invalid_char_last_to_the_other_reasons(
    name: str, reasons: tuple[str, ...]
) -> None:
    (item,) = _name(name, "SK-NAME-001").findings
    assert dict(item.data) == {"reason": reasons[0], "reasons": reasons}


def test_only_the_empty_name_is_empty() -> None:
    assert _reasons(_name("", "SK-NAME-001")) == [("empty",)]
    for blank in BLANK_VALUES:
        assert ("empty",) not in _reasons(_name(blank, "SK-NAME-001"))


# --- SK-NAME-002: a blank is one character -----------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_name_of_one_blank_is_not_too_short(blank: str) -> None:
    result = _name(blank, "SK-NAME-002")
    assert result.findings == ()
    assert check_of(result, "SK-NAME-002").status == "pass"


def test_an_empty_name_is_too_short_and_no_blank_is() -> None:
    (item,) = _name("", "SK-NAME-002").findings
    assert dict(item.data) == {"reason": "too_short", "length": 0, "minimum": 1}


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_name_of_64_characters_plus_a_blank_is_65_long(blank: str) -> None:
    (item,) = _name("a" * 64 + blank, "SK-NAME-002").findings
    assert shape(item) == (
        "SK-NAME-002",
        "error",
        "name is 65 characters long; the limit is 64",
        2,
        1,
        "shorten the name",
        {"reason": "too_long", "length": 65, "limit": 64},
    )


# --- SK-NAME-003: the name is compared as written ----------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_blank_name_in_a_folder_of_the_same_blank_matches(blank: str) -> None:
    assert _name(blank, "SK-NAME-003", dir_name=blank).findings == ()


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_blank_name_does_not_match_another_folder(blank: str) -> None:
    (item,) = _name(blank, "SK-NAME-003", dir_name="demo").findings
    assert shape(item) == (
        "SK-NAME-003",
        "error",
        f'name "{blank}" does not match the folder "demo"',
        2,
        1,
        FOLDER_HINT,
        {"reason": "mismatch", "name": blank, "dir": "demo"},
    )


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_folder_that_is_a_blank_does_not_match_a_name(blank: str) -> None:
    (item,) = _name("demo", "SK-NAME-003", dir_name=blank).findings
    assert dict(item.data) == {"reason": "mismatch", "name": "demo", "dir": blank}


@pytest.mark.parametrize(
    "name, folder",
    [
        ("demo ", "demo"),
        ("demo", "demo "),
        (" demo", "demo"),
        ("demo", "\tdemo"),
        ("demo\n", "demo"),
        ("demo", "demo\n"),
    ],
)
def test_a_blank_before_or_after_the_name_or_the_folder_is_a_mismatch(
    name: str, folder: str
) -> None:
    (item,) = _name(name, "SK-NAME-003", dir_name=folder).findings
    assert dict(item.data) == {"reason": "mismatch", "name": name, "dir": folder}
    assert item.message == f'name "{name}" does not match the folder "{folder}"'


# --- SK-NAME-004: the reserved names are matched whole, the reserved words anywhere ------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_name_of_one_blank_is_not_reserved(blank: str) -> None:
    result = _name(blank, "SK-NAME-004")
    assert result.findings == ()
    assert check_of(result, "SK-NAME-004").status == "pass"


@pytest.mark.parametrize(
    "name",
    [" synced", "synced ", "\tsynced", "synced\n", " anthropic-skills", "anthropic-skills\t"],
)
def test_a_reserved_name_with_a_blank_beside_it_is_not_that_reserved_name(name: str) -> None:
    reasons = [dict(item.data)["reason"] for item in _name(name, "SK-NAME-004").findings]
    assert "reserved" not in reasons


@pytest.mark.parametrize("name", [" synced", "synced ", "\tsynced", "synced\n"])
def test_a_blank_beside_synced_leaves_nothing_to_report(name: str) -> None:
    assert _name(name, "SK-NAME-004").findings == ()


@pytest.mark.parametrize("name", [" claude", "claude ", "\tclaude\n", "my claude"])
def test_a_reserved_word_is_found_beside_a_blank(name: str) -> None:
    (item,) = _name(name, "SK-NAME-004").findings
    assert shape(item) == (
        "SK-NAME-004",
        "warn",
        "name contains a reserved word: claude",
        2,
        1,
        "pick a name without anthropic or claude",
        {"reason": "reserved_substring", "words": ("claude",)},
    )


@pytest.mark.parametrize("name", [" <b>", "<b> ", "a <b>", "\t<", ">\n"])
def test_an_angle_bracket_is_found_beside_a_blank(name: str) -> None:
    (item,) = _name(name, "SK-NAME-004").findings
    assert shape(item) == (
        "SK-NAME-004",
        "error",
        "name must not contain < or >",
        2,
        1,
        "remove the angle brackets",
        {"reason": "xml_tag"},
    )


# --- SK-NAME-005: a segment with a blank in it is not a generic word ---------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_name_of_one_blank_has_no_generic_word(blank: str) -> None:
    result = _name(blank, "SK-NAME-005")
    assert result.findings == ()
    assert check_of(result, "SK-NAME-005").status == "pass"


@pytest.mark.parametrize(
    "name",
    [
        " helper",
        "helper ",
        "\thelper",
        "helper\n",
        "my-helper ",
        " data-x",
        "files\t-x",
        "a- tools",
    ],
)
def test_a_generic_word_with_a_blank_beside_it_is_not_that_generic_word(name: str) -> None:
    assert _name(name, "SK-NAME-005").findings == ()


def test_the_same_generic_words_without_a_blank_are_reported() -> None:
    (item,) = _name("my-helper", "SK-NAME-005").findings
    assert shape(item) == (
        "SK-NAME-005",
        "warn",
        "name uses generic words: helper",
        2,
        1,
        "name the task, not the kind of thing",
        {"reason": "generic_segment", "segments": ("helper",)},
    )


# --- SK-FM-004 and SK-FM-006: a blank or empty text is a value, not a missing one --------------


@pytest.mark.parametrize("value", ["", *BLANK_VALUES], ids=["empty", *BLANK_IDS])
def test_a_name_that_is_empty_or_blank_text_is_present_and_text(value: str) -> None:
    result = _name(value, "SK-FM-004", "SK-FM-006")
    assert result.findings == ()
    assert [check_of(result, rule).status for rule in ("SK-FM-004", "SK-FM-006")] == [
        "pass",
        "pass",
    ]


@pytest.mark.parametrize("value", ["", *BLANK_VALUES], ids=["empty", *BLANK_IDS])
def test_a_description_that_is_empty_or_blank_text_is_present_and_text(value: str) -> None:
    text = skill_text(f"name: demo\ndescription: {json.dumps(value)}")
    result = lint_text(text, "SK-FM-004", "SK-FM-006")
    assert result.findings == ()
    assert [check_of(result, rule).status for rule in ("SK-FM-004", "SK-FM-006")] == [
        "pass",
        "pass",
    ]


# --- SK-DESC-001, 004 and 006: a description of blanks says nothing -----------------------------

EMPTY_DESCRIPTION = [
    (
        "SK-DESC-001",
        "error",
        "description is empty",
        3,
        1,
        EMPTY_HINT,
        {"reason": "empty"},
    ),
    (
        "SK-DESC-004",
        "warn",
        "description has no trigger phrase",
        3,
        1,
        TRIGGER_HINT,
        {"reason": "no_trigger"},
    ),
    (
        "SK-DESC-006",
        "warn",
        "description is 0 characters long; at least 40 are expected",
        3,
        1,
        SPECIFIC_HINT,
        {"reason": "too_short", "length": 0, "minimum": MIN_DESC_CHARS},
    ),
]


@pytest.mark.parametrize(
    "value",
    ["", " ", "\t", "\n", "  \t\n ", NO_BREAK_SPACE, EM_SPACE],
    ids=["empty", "space", "tab", "newline", "mixed", "no-break space", "em space"],
)
def test_a_description_of_nothing_but_blanks_is_empty_without_a_trigger_and_too_short(
    value: str,
) -> None:
    result = lint_description(value)
    assert [shape(item) for item in result.findings] == EMPTY_DESCRIPTION
    assert [item.blocking for item in result.findings] == [True, False, False]


@pytest.mark.parametrize("value", BLANK_VALUES, ids=BLANK_IDS)
def test_a_description_of_one_blank_is_text_for_the_other_description_rules(value: str) -> None:
    result = lint_description(value)
    statuses = {item.spec.id: item.status for item in result.outcomes if item.status != "n/a"}
    assert statuses == {
        "SK-DESC-001": "fail",
        "SK-DESC-002": "pass",
        "SK-DESC-003": "pass",
        "SK-DESC-004": "fail",
        "SK-DESC-005": "pass",
        "SK-DESC-006": "fail",
        "SK-DESC-007": "pass",
    }


@pytest.mark.parametrize(
    "value",
    [
        f" {GOOD_DESC}",
        f"{GOOD_DESC} ",
        f"\t{GOOD_DESC}",
        f"{GOOD_DESC}\t",
        f"\n{GOOD_DESC}",
        f"{GOOD_DESC}\n",
        f"  \t{GOOD_DESC}\n ",
    ],
)
def test_blanks_around_a_good_description_change_no_verdict(value: str) -> None:
    assert len(GOOD_DESC) >= MIN_DESC_CHARS
    assert lint_description(value).findings == ()


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_vague_opening_is_vague_after_a_leading_blank(blank: str) -> None:
    result = lint_description(f"{blank}Helps with files", "SK-DESC-006")
    assert [shape(item) for item in result.findings] == [
        (
            "SK-DESC-006",
            "warn",
            "description is 16 characters long; at least 40 are expected",
            3,
            1,
            SPECIFIC_HINT,
            {"reason": "too_short", "length": 16, "minimum": MIN_DESC_CHARS},
        ),
        (
            "SK-DESC-006",
            "warn",
            "description only says that the skill helps with something",
            3,
            1,
            SPECIFIC_HINT,
            {"reason": "vague"},
        ),
    ]


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_vague_opening_is_vague_before_a_trailing_blank(blank: str) -> None:
    result = lint_description(f"Helps with files{blank}", "SK-DESC-006")
    assert [dict(item.data)["reason"] for item in result.findings] == ["too_short", "vague"]


# --- SK-DESC-004: the trigger phrase of either field --------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_when_to_use_of_one_blank_gives_no_trigger_phrase(blank: str) -> None:
    extra = f"when_to_use: {json.dumps(blank)}"
    plain = "Runs the demo checks on every build of the demo."
    (item,) = lint_description(plain, "SK-DESC-004", extra=extra).findings
    assert dict(item.data) == {"reason": "no_trigger"}
    assert lint_description(GOOD_DESC, "SK-DESC-004", extra=extra).findings == ()


def test_a_trigger_phrase_in_when_to_use_is_enough() -> None:
    extra = 'when_to_use: "Use when the user asks for a demo."'
    plain = "Runs the demo checks on every build of the demo."
    assert lint_description(plain, "SK-DESC-004", extra=extra).findings == ()


# --- SK-DESC-005: the person of the description ------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_description_of_one_blank_has_no_pronoun(blank: str) -> None:
    result = lint_description(blank, "SK-DESC-005")
    assert result.findings == ()
    assert check_of(result, "SK-DESC-005").status == "pass"


@pytest.mark.parametrize(
    "value",
    [" You summarize files.", "\tYou summarize files.", "\nYou summarize files.", "You\n"],
)
def test_a_pronoun_beside_a_blank_is_found_in_its_own_letters(value: str) -> None:
    (item,) = lint_description(value, "SK-DESC-005").findings
    assert shape(item) == (
        "SK-DESC-005",
        "warn",
        'description uses the first or second person ("You")',
        3,
        1,
        THIRD_PERSON_HINT,
        {"reason": "first_or_second_person", "word": "You"},
    )


# --- SK-DESC-007: angle brackets ---------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_description_of_one_blank_has_no_angle_bracket(blank: str) -> None:
    result = lint_description(blank, "SK-DESC-007")
    assert result.findings == ()
    assert check_of(result, "SK-DESC-007").status == "pass"


@pytest.mark.parametrize("value", [" < ", "\t>\n", " <b> ", "\n<"])
def test_an_angle_bracket_beside_blanks_is_found(value: str) -> None:
    (item,) = lint_description(value, "SK-DESC-007").findings
    assert shape(item) == (
        "SK-DESC-007",
        "warn",
        "description contains an angle bracket",
        3,
        1,
        BRACKET_HINT,
        {"reason": "angle_brackets"},
    )


# --- SK-DESC-003: the listing counts a when_to_use that holds a blank ------------------------


def test_an_empty_when_to_use_adds_nothing_to_the_listing_and_one_blank_adds_two() -> None:
    description = "d" * CC_LISTING_DESC_CAP
    assert lint_description(description, "SK-DESC-003", extra='when_to_use: ""').findings == ()
    (item,) = lint_description(description, "SK-DESC-003", extra='when_to_use: " "').findings
    assert shape(item) == (
        "SK-DESC-003",
        "warn",
        "description and when_to_use are 1,538 characters together; "
        "Claude Code cuts the listing at 1,536",
        3,
        1,
        "shorten them, or move detail into the body",
        {"reason": "listing_truncated", "length": CC_LISTING_DESC_CAP + 2, "limit": 1536},
    )


# --- SK-NAME-001: a blank of Unicode is a character outside ASCII ------------------------------


@pytest.mark.parametrize("blank", [NO_BREAK_SPACE, EM_SPACE], ids=["no-break space", "em space"])
@pytest.mark.parametrize("pattern", ["{}", "a{}", "{}a", "a{}b"])
def test_a_blank_of_unicode_in_a_name_is_non_ascii_only(blank: str, pattern: str) -> None:
    name = pattern.format(blank)
    (item,) = _name(name, "SK-NAME-001").findings
    assert dict(item.data) == {"reason": "non_ascii", "reasons": ("non_ascii",)}
    assert item.message == f'name "{name}" is not valid: it has a character outside ASCII'


@pytest.mark.parametrize("blank", [NO_BREAK_SPACE, EM_SPACE], ids=["no-break space", "em space"])
def test_a_name_of_one_blank_of_unicode_is_one_character_and_not_the_folder(blank: str) -> None:
    assert _name(blank, "SK-NAME-002").findings == ()
    assert _name(blank, "SK-NAME-003", dir_name=blank).findings == ()
    (item,) = _name(blank, "SK-NAME-003", dir_name="demo").findings
    assert dict(item.data) == {"reason": "mismatch", "name": blank, "dir": "demo"}


# --- SK-DESC-005 and SK-DESC-006: where the blanks of a description count -----------------------


def test_a_description_over_the_regex_cap_is_not_read_for_a_pronoun_however_many_blanks() -> None:
    at_cap = " " * (MAX_REGEX_LINE_CHARS - 1) + "I"
    assert len(at_cap) == MAX_REGEX_LINE_CHARS
    (item,) = lint_description(at_cap, "SK-DESC-005").findings
    assert dict(item.data) == {"reason": "first_or_second_person", "word": "I"}
    over = " " * MAX_REGEX_LINE_CHARS + "I"
    result = lint_description(over, "SK-DESC-005")
    assert result.findings == ()
    assert check_of(result, "SK-DESC-005").status == "skipped"


def test_the_blanks_after_a_vague_opening_count_toward_its_forty_characters() -> None:
    opening = "Helps with"
    assert [
        dict(item.data)["reason"]
        for item in lint_description(opening + " " + "x" * 39, "SK-DESC-006").findings
    ] == ["vague"]
    for tail in [" ", "\t"]:
        found = lint_description(opening + " " + "x" * 39 + tail, "SK-DESC-006").findings
        assert [dict(item.data)["reason"] for item in found] == []
    assert [
        dict(item.data)["reason"]
        for item in lint_description(opening + " " + "x" * 39 + "\n", "SK-DESC-006").findings
    ] == ["vague"]
