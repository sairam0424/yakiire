"""Blanks in the frontmatter: one blank, one tab, one newline, and blanks around a good value
(S01 5.4, SK-FM-001 to SK-FM-007 and SK-HOOK-001).

The rules read what the author wrote and never trim it. A text of blanks is text (SK-FM-006 lets it
pass for every text field), a key or an enum word with a blank beside it is another key or another
word (SK-FM-005, SK-FM-006), a switch with a blank beside `true` is no switch, `compatibility` of
one blank is one character long and only the empty text is empty (SK-FM-007), an event with a blank
in its name is no event of the six (SK-HOOK-001), and an `if` is a condition by its key, whatever
it holds. Every case pins the whole finding: rule, severity, message, position, hint and data.
"""

import json

import pytest

from tests.core.lint.helpers import (
    check_of,
    context,
    facts_with_frontmatter,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import Finding, SkillResult
from yakiire.core.lint.rules.hooks import hook_001

FM = "name: demo\ndescription: Use when the user asks for a demo."
KEY_LINE = 4
SWITCH = "a switch: true, false, yes, no, on, off, 1 or 0"
EFFORT = "low, medium, high, xhigh, max"
NO_SUGGESTION = "Claude Code ignores a key it does not know; keep custom values under metadata"
METADATA_HINT = "write every key and value of metadata as text, in quotes"
IF_HINT = (
    'use "if" only under PermissionDenied, PermissionRequest, PostToolUse, '
    "PostToolUseFailure, PreSkillShellCommand, PreToolUse"
)
HOOK_NOT_MAPPING_HINT = "list each event with its matcher groups and their handlers"
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)


def _run(line: str, *select: str) -> SkillResult:
    """The rules `select` on the standard frontmatter plus `line` (at line 4)."""
    return lint_text(skill_text(f"{FM}\n{line}"), *select)


def _rows(result: SkillResult) -> list[tuple[str, str, str, int, str | None, dict[str, object]]]:
    """(rule, severity, message, line, hint, data) of each finding, with the column checked."""
    assert all(item.col == 1 for item in result.findings)
    return [
        (item.rule_id, item.severity, item.message, item.line, item.hint, dict(item.data))
        for item in result.findings
    ]


def _quoted(value: str) -> str:
    """The YAML text of `value` as a double-quoted scalar."""
    return json.dumps(value)


# --- SK-FM-001, 002 and 003: the delimiters and the block --------------------------------------

OPENING_INDENTED = (
    "SK-FM-001",
    "error",
    "the opening --- line is indented, so the file has no frontmatter",
    1,
    "remove the spaces before ---",
    {"reason": "leading_whitespace"},
)
OPENING_BLANK_LINE = (
    "SK-FM-001",
    "error",
    "the first line is blank, so the file has no frontmatter",
    1,
    "make line 1 exactly ---",
    {"reason": "leading_blank_line"},
)
OPENING_MISSING = (
    "SK-FM-001",
    "error",
    "the file does not start with a --- line, so it has no frontmatter",
    1,
    "start the file with a --- line",
    {"reason": "no_opening_delimiter"},
)
UNCLOSED = (
    "SK-FM-002",
    "error",
    "the frontmatter is never closed: no --- line follows it",
    1,
    "close the frontmatter with a --- line",
    {"reason": "unclosed"},
)


@pytest.mark.parametrize(
    "text, expected",
    [
        (" ---\nname: x\n---\nbody\n", [OPENING_INDENTED]),
        ("\t---\nname: x\n---\nbody\n", [OPENING_INDENTED]),
        ("\n---\nname: x\n---\nbody\n", [OPENING_BLANK_LINE]),
        ("--- \nname: x\n---\nbody\n", [OPENING_MISSING]),
        ("---\t\nname: x\n---\nbody\n", [OPENING_MISSING]),
        (" ", [OPENING_MISSING]),
        ("\t", [OPENING_MISSING]),
        (" \n", [OPENING_MISSING]),
        ("\n", [OPENING_BLANK_LINE]),
        ("\n\n", [OPENING_BLANK_LINE]),
        ("\r\n", [OPENING_BLANK_LINE]),
        ("", [OPENING_BLANK_LINE]),
        ("---\nname: x\n--- \nbody\n", []),
        ("---\nname: x\n---\t\nbody\n", [UNCLOSED]),
        ("---\n \n---\nbody\n", []),
        ("---\n\n---\nbody\n", []),
        ("---\n\n\n---\n", []),
    ],
    ids=[
        "indented by a space",
        "indented by a tab",
        "blank first line",
        "blank after the opening ---",
        "tab after the opening ---",
        "one blank",
        "one tab",
        "one blank and a newline",
        "one newline",
        "two newlines",
        "a CRLF",
        "nothing",
        "blank after the closing ---",
        "tab after the closing ---",
        "a block of one blank",
        "an empty block",
        "an empty block of two lines",
    ],
)
def test_delimiter_lines_and_blocks_of_blanks_are_judged_as_written(
    text: str, expected: list[tuple[object, ...]]
) -> None:
    result = lint_text(text, "SK-FM-001", "SK-FM-002", "SK-FM-003")
    assert _rows(result) == expected


def test_a_block_of_one_tab_is_a_yaml_error_at_its_line() -> None:
    result = lint_text("---\n\t\n---\nbody\n", "SK-FM-001", "SK-FM-002", "SK-FM-003")
    assert [
        (item.rule_id, item.severity, item.line, item.col, dict(item.data))
        for item in result.findings
    ] == [("SK-FM-003", "error", 2, 1, {"reason": "yaml_syntax"})]


@pytest.mark.parametrize("text", ["", " ", "\t", "\n"], ids=["nothing", "space", "tab", "newline"])
def test_a_file_of_blanks_has_no_frontmatter_to_close_or_load(text: str) -> None:
    result = lint_text(text, "SK-FM-002", "SK-FM-003")
    assert result.findings == ()
    assert [check_of(result, rule).status for rule in ("SK-FM-002", "SK-FM-003")] == [
        "skipped" if not text else "pass"
    ] * 2


# --- SK-FM-005: a key is matched as written -----------------------------------------------------


@pytest.mark.parametrize(
    "key, hint",
    [
        (" ", NO_SUGGESTION),
        ("\t", NO_SUGGESTION),
        ("\n", NO_SUGGESTION),
        ("", NO_SUGGESTION),
        ("name ", 'did you mean "name"?'),
        (" name", 'did you mean "name"?'),
        ("name\n", 'did you mean "name"?'),
        ("\tname", 'did you mean "name"?'),
        ("effort ", 'did you mean "effort"?'),
        ("model\t", 'did you mean "model"?'),
    ],
)
def test_a_key_of_blanks_or_with_a_blank_beside_a_field_is_an_unknown_key(
    key: str, hint: str
) -> None:
    result = _run(f"{_quoted(key)}: x", "SK-FM-005")
    assert _rows(result) == [
        (
            "SK-FM-005",
            "warn",
            f'unknown frontmatter key "{key}"',
            KEY_LINE,
            hint,
            {"reason": "unknown_key", "key": key},
        )
    ]


def test_the_same_keys_without_a_blank_are_known() -> None:
    assert _run("effort: high\nmodel: opus", "SK-FM-005").findings == ()


# --- SK-FM-006: types of the values of blanks ---------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
@pytest.mark.parametrize("key", ["when_to_use", "license", "allowed-tools", "paths", "arguments"])
def test_a_text_field_of_one_blank_is_text(key: str, blank: str) -> None:
    result = _run(f"{key}: {_quoted(blank)}", "SK-FM-006")
    assert result.findings == ()
    assert check_of(result, "SK-FM-006").status == "pass"


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
@pytest.mark.parametrize("key", ["allowed-tools", "paths", "arguments"])
def test_a_list_of_one_blank_is_a_list_of_text(key: str, blank: str) -> None:
    assert _run(f"{key}: [{_quoted(blank)}]", "SK-FM-006").findings == ()


@pytest.mark.parametrize(
    "value", ["", *BLANK_VALUES, " true", "true ", "true\n", "\ttrue", " 0", "0 ", "no\t"]
)
@pytest.mark.parametrize("key", ["disable-model-invocation", "user-invocable", "background"])
def test_a_switch_of_blanks_or_with_a_blank_beside_a_word_is_no_switch(
    key: str, value: str
) -> None:
    result = _run(f"{key}: {_quoted(value)}", "SK-FM-006")
    assert _rows(result) == [
        (
            "SK-FM-006",
            "error",
            f'{key} must be {SWITCH}, found "{value}"',
            KEY_LINE,
            None,
            {"reason": "wrong_type", "key": key, "expected": SWITCH, "found": f'"{value}"'},
        )
    ]


@pytest.mark.parametrize("value", ["true", "False", "YES", "off", "1", "0"])
def test_a_switch_without_a_blank_is_a_switch(value: str) -> None:
    assert _run(f"background: {_quoted(value)}", "SK-FM-006").findings == ()


@pytest.mark.parametrize(
    "key, words",
    [("effort", EFFORT), ("context", "fork"), ("shell", "bash, powershell")],
)
@pytest.mark.parametrize("value", ["", *BLANK_VALUES])
def test_an_enum_of_blanks_is_a_bad_enum(key: str, words: str, value: str) -> None:
    result = _run(f"{key}: {_quoted(value)}", "SK-FM-006")
    assert _rows(result) == [
        (
            "SK-FM-006",
            "warn",
            f'{key} must be one of {words}, found "{value}"',
            KEY_LINE,
            None,
            {"reason": "bad_enum", "key": key, "expected": words, "found": f'"{value}"'},
        )
    ]


@pytest.mark.parametrize(
    "key, word", [("effort", "high"), ("effort", "max"), ("context", "fork"), ("shell", "bash")]
)
@pytest.mark.parametrize("pad", [" {}", "{} ", "\t{}", "{}\n"])
def test_an_enum_word_with_a_blank_beside_it_is_a_bad_enum(key: str, word: str, pad: str) -> None:
    value = pad.format(word)
    (item,) = _run(f"{key}: {_quoted(value)}", "SK-FM-006").findings
    assert (item.severity, dict(item.data)["reason"], dict(item.data)["found"]) == (
        "warn",
        "bad_enum",
        f'"{value}"',
    )


@pytest.mark.parametrize("value", [" ", "\t", "\n", ""], ids=["space", "tab", "newline", "empty"])
def test_metadata_of_text_is_not_a_mapping(value: str) -> None:
    result = _run(f"metadata: {_quoted(value)}", "SK-FM-006")
    assert _rows(result) == [
        (
            "SK-FM-006",
            "error",
            f'metadata must be a mapping, found "{value}"',
            KEY_LINE,
            None,
            {
                "reason": "wrong_type",
                "key": "metadata",
                "expected": "a mapping",
                "found": f'"{value}"',
            },
        )
    ]


@pytest.mark.parametrize("key", ["", " ", "\t", "\n"], ids=["empty", "space", "tab", "newline"])
def test_a_metadata_key_of_blanks_is_text_and_names_its_entry_when_the_value_is_not(
    key: str,
) -> None:
    assert _run(f"metadata: {{{_quoted(key)}: {_quoted(' ')}}}", "SK-FM-006").findings == ()
    result = _run(f"metadata: {{{_quoted(key)}: 1}}", "SK-FM-006")
    assert _rows(result) == [
        (
            "SK-FM-006",
            "warn",
            f'metadata value of "{key}" is a number, not text',
            KEY_LINE,
            METADATA_HINT,
            {"reason": "metadata_value_type", "key": "metadata", "entry": key},
        )
    ]


@pytest.mark.parametrize("value", ["", *BLANK_VALUES], ids=["empty", *BLANK_IDS])
def test_a_metadata_value_of_blanks_is_text(value: str) -> None:
    assert _run(f"metadata: {{a: {_quoted(value)}}}", "SK-FM-006").findings == ()


# --- SK-FM-007: compatibility ------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_compatibility_of_one_blank_is_one_character_long(blank: str) -> None:
    result = _run(f"compatibility: {_quoted(blank)}", "SK-FM-007")
    assert result.findings == ()
    assert check_of(result, "SK-FM-007").status == "pass"


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_compatibility_with_a_blank_beside_a_word_passes(blank: str) -> None:
    assert (
        _run(f"compatibility: {_quoted(blank + 'Needs git' + blank)}", "SK-FM-007").findings == ()
    )


@pytest.mark.parametrize(
    "value",
    [
        "c" * 500 + " ",
        " " + "c" * 500,
        "\t" + "c" * 500 + "\n",
        " " * 501,
    ],
    ids=["a trailing blank", "a leading blank", "a tab and a newline", "blanks only"],
)
def test_a_compatibility_of_501_characters_says_so_in_the_message_and_in_the_data(
    value: str,
) -> None:
    assert len(value) in (501, 502)
    (item,) = _run(f"compatibility: {_quoted(value)}", "SK-FM-007").findings
    length = len(value)
    assert shape(item) == (
        "SK-FM-007",
        "error",
        f"compatibility is {length:,} characters long; the limit is 500",
        KEY_LINE,
        1,
        "shorten the text, or remove the key",
        {"reason": "too_long", "length": length, "limit": 500},
    )


def test_only_the_empty_compatibility_is_empty() -> None:
    result = _run('compatibility: ""', "SK-FM-007")
    assert _rows(result) == [
        (
            "SK-FM-007",
            "error",
            "compatibility is empty",
            KEY_LINE,
            "describe the environment the skill needs, or remove the key",
            {"reason": "empty"},
        )
    ]
    assert result.findings[0].blocking is True


@pytest.mark.parametrize("value", ["5", "true", "[a]", "{b: c}", "~"])
def test_a_compatibility_that_is_not_text_is_a_wrong_type_even_when_it_is_blank_looking(
    value: str,
) -> None:
    (item,) = _run(f"compatibility: {value}", "SK-FM-007").findings
    assert dict(item.data)["reason"] == "wrong_type"


# --- SK-HOOK-001: blanks in the hooks ----------------------------------------------------------


def _handler(**extra: object) -> dict[str, object]:
    return {"type": "command", "command": "true", **extra}


def _group(*handlers: dict[str, object], matcher: object = "Bash") -> dict[str, object]:
    return {"matcher": matcher, "hooks": list(handlers)}


def _hook_findings(hooks: object) -> list[Finding]:
    facts = facts_with_frontmatter({"name": "demo", "description": "d", "hooks": hooks})
    return list(hook_001(facts, context(select=("SK-HOOK-001",))))


@pytest.mark.parametrize("value", ["", *BLANK_VALUES], ids=["empty", *BLANK_IDS])
def test_hooks_that_is_a_text_of_blanks_is_not_a_mapping(value: str) -> None:
    result = _run(f"hooks: {_quoted(value)}", "SK-HOOK-001")
    assert _rows(result) == [
        (
            "SK-HOOK-001",
            "error",
            f'hooks must be a mapping of events to handlers, found "{value}"',
            KEY_LINE,
            HOOK_NOT_MAPPING_HINT,
            {"reason": "not_mapping", "found": f'"{value}"'},
        )
    ]


@pytest.mark.parametrize(
    "event",
    [" ", "\t", "\n", " PreToolUse", "PreToolUse ", "PreToolUse\n", "\tPostToolUse"],
)
def test_an_event_name_with_a_blank_in_it_is_no_event_that_reads_an_if(event: str) -> None:
    (item,) = _hook_findings({event: [_group(_handler(**{"if": "a"}))]})
    assert shape(item) == (
        "SK-HOOK-001",
        "error",
        f'the "if" condition is not read for the {event} event',
        2,
        1,
        IF_HINT,
        {"reason": "if_on_unsupported_event", "event": event, "count": 1},
    )


def test_events_that_differ_only_by_a_blank_are_counted_apart() -> None:
    group = _group(_handler(**{"if": "a"}))
    found = _hook_findings(
        {"Stop": [group], "Stop ": [group], " Stop": [group], "Stop\n": [group, group]}
    )
    assert [(dict(item.data)["event"], dict(item.data)["count"]) for item in found] == [
        ("Stop", 1),
        ("Stop ", 1),
        (" Stop", 1),
        ("Stop\n", 2),
    ]


@pytest.mark.parametrize("event", ["PreToolUse", "PostToolUse", "PreSkillShellCommand"])
def test_an_event_name_that_is_one_of_the_six_reads_an_if(event: str) -> None:
    assert _hook_findings({event: [_group(_handler(**{"if": "a"}))]}) == []


@pytest.mark.parametrize("value", ["", " ", "\t", "\n", None, 0, False])
def test_an_if_is_a_condition_by_its_key_whatever_it_holds(value: object) -> None:
    (item,) = _hook_findings({"Stop": [_group(_handler(**{"if": value}))]})
    assert dict(item.data) == {"reason": "if_on_unsupported_event", "event": "Stop", "count": 1}


@pytest.mark.parametrize(
    "hooks",
    [
        {"Stop": " "},
        {"Stop": [" "]},
        {"Stop": [{"matcher": " ", "hooks": " "}]},
        {"Stop": [{"matcher": " ", "hooks": [" "]}]},
        {" ": " "},
        {" ": [{"matcher": "\t", "hooks": [_handler()]}]},
    ],
)
def test_a_shape_of_blanks_further_down_is_counted_as_nothing(hooks: object) -> None:
    assert _hook_findings(hooks) == []
