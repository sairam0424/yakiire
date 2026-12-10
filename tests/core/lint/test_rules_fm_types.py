"""SK-FM-006: the type of every frontmatter value (S01 5.4, oracles 14, 15, 24 and 25).

One finding per violation, anchored at the line of its key. A value of the wrong type is an error
(`wrong_type`); a key or value inside `metadata` that is not text, and a value that is not one of
the words of an enum field, are warnings that never block (`metadata_value_type`, `bad_enum`).
`name` and `description` that hold nothing at all are SK-FM-004's (`null_value`), and `hooks` and
`compatibility` have rules of their own, so none of those is reported twice. Under YAML 1.2 `yes`
loads as the string "yes", which Claude Code reads as true; a boolean-like value is a bool, the
int 0 or 1, or one of yes, no, on, off, true, false, 1 and 0 as a string in any case.
"""

import datetime

import pytest

from tests.core.lint.helpers import (
    check_of,
    context,
    facts_with_frontmatter,
    lint_text,
    shape,
    skill_text,
    verdicts,
)
from yakiire.core.lint.models import LintContext, SkillResult
from yakiire.core.lint.rules.fm_types import RULES, fm_006
from yakiire.core.skillfmt.allowed_tools import split_allowed_tools
from yakiire.core.skillfmt.constants import Tier

NAME = "name: demo"
DESCRIPTION = "description: Use when the user asks for a demo."
FM = f"{NAME}\n{DESCRIPTION}"
SWITCH = "a switch: true, false, yes, no, on, off, 1 or 0"
HINT = "write every key and value of metadata as text, in quotes"


def _run(extra: str, *, tier: Tier = "domain") -> SkillResult:
    return lint_text(skill_text(f"{FM}\n{extra}"), "SK-FM-006", tier=tier)


def _reasons(extra: str) -> list[tuple[str, str]]:
    return [(item.severity, str(item.data["reason"])) for item in _run(extra).findings]


def test_the_rule_is_registered_as_needing_the_frontmatter() -> None:
    assert [(item.spec.id, item.needs, item.check) for item in RULES] == [
        ("SK-FM-006", "fm", fm_006)
    ]


# --- strings ----------------------------------------------------------------------------------


def _block_with(key: str, value: str) -> str:
    """The frontmatter of a demo skill with `key` set to the YAML text `value`."""
    lines = {"name": "demo", "description": "Use when the user asks for a demo."}
    return "\n".join(f"{name}: {text}" for name, text in {**lines, key: value}.items())


@pytest.mark.parametrize("key", ["name", "description", "when_to_use", "license"])
@pytest.mark.parametrize(
    "value, found",
    [
        ("42", "a number"),
        ("1.5", "a number"),
        ("true", "a boolean"),
        ("[a, b]", "a list"),
        ("{a: b}", "a mapping"),
    ],
)
def test_a_string_field_that_holds_another_type_fails_with_what_was_found(
    key: str, value: str, found: str
) -> None:
    (item,) = lint_text(skill_text(_block_with(key, value)), "SK-FM-006").findings
    assert item.rule_id == "SK-FM-006"
    assert (item.severity, item.message, item.hint) == (
        "error",
        f"{key} must be text, found {found}",
        None,
    )
    assert dict(item.data) == {
        "reason": "wrong_type",
        "key": key,
        "expected": "text",
        "found": found,
    }
    assert item.blocking is True


@pytest.mark.parametrize("key", ["name", "description"])
def test_a_name_or_description_with_no_value_is_left_to_the_missing_key_rule(key: str) -> None:
    other = "description: Use when asked." if key == "name" else "name: demo"
    assert lint_text(skill_text(f"{key}:\n{other}"), "SK-FM-006").findings == ()


@pytest.mark.parametrize("key", ["when_to_use", "license"])
def test_another_string_field_with_no_value_is_null_and_fails(key: str) -> None:
    (item,) = _run(f"{key}:").findings
    assert item.message == f"{key} must be text, found null"
    assert dict(item.data)["found"] == "null"


def test_a_value_of_a_kind_the_format_has_no_name_for_is_something_else() -> None:
    facts = facts_with_frontmatter({"license": datetime.date(2026, 1, 1)})
    (item,) = fm_006(facts, _ctx())
    assert item.message == "license must be text, found something else"


def test_text_of_any_kind_is_a_string() -> None:
    result = _run('when_to_use: "Use it when asked"\nlicense: MIT')
    assert result.findings == ()
    assert check_of(result, "SK-FM-006").status == "pass"


# --- strings or lists of strings --------------------------------------------------------------


@pytest.mark.parametrize("key", ["allowed-tools", "arguments", "paths"])
@pytest.mark.parametrize("value", ["Read Grep", "[Read, Grep]", "[]", '"Bash(git status)"'])
def test_a_text_or_a_list_of_text_is_accepted(key: str, value: str) -> None:
    assert _run(f"{key}: {value}").findings == ()


def test_the_allowed_tools_of_oracle_15_are_two_tokens_and_no_finding() -> None:
    value = "Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *) Read"
    assert split_allowed_tools(value) == ("Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *)", "Read")
    assert _run(f"allowed-tools: {value}").findings == ()


@pytest.mark.parametrize("key", ["allowed-tools", "arguments", "paths"])
def test_a_number_or_a_mapping_is_not_text_or_a_list_of_text(key: str) -> None:
    (number,) = _run(f"{key}: 5").findings
    (mapping,) = _run(f"{key}: {{a: b}}").findings
    assert shape(number)[1:3] == ("error", f"{key} must be text or a list of text, found a number")
    assert shape(mapping)[1:3] == (
        "error",
        f"{key} must be text or a list of text, found a mapping",
    )
    assert dict(number.data) == {
        "reason": "wrong_type",
        "key": key,
        "expected": "text or a list of text",
        "found": "a number",
    }


@pytest.mark.parametrize(
    "items, held",
    [
        ("[Read, 1]", "a number"),
        ("[Read, {a: b}]", "a mapping"),
        ("[~]", "null"),
        ("[[a]]", "a list"),
    ],
)
def test_a_list_with_an_item_that_is_not_text_fails_once_naming_the_item_kind(
    items: str, held: str
) -> None:
    (item,) = _run(f"allowed-tools: {items}").findings
    assert item.message == (
        f"allowed-tools must be text or a list of text, found a list that holds {held}"
    )
    assert dict(item.data)["found"] == f"a list that holds {held}"


# --- booleans (oracle 14) ---------------------------------------------------------------------


@pytest.mark.parametrize("key", ["disable-model-invocation", "user-invocable", "background"])
@pytest.mark.parametrize(
    "value",
    [
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "Yes",
        "NO",
        "On",
        "OFF",
        "TRUE",
        "False",
        "1",
        "0",
        '"1"',
        '"0"',
        "'yes'",
    ],  # fmt: skip
)
def test_a_boolean_like_value_is_accepted(key: str, value: str) -> None:
    assert _run(f"{key}: {value}").findings == ()


@pytest.mark.parametrize("key", ["disable-model-invocation", "user-invocable", "background"])
@pytest.mark.parametrize(
    "value, found",
    [
        ("maybe", '"maybe"'),
        ('"y"', '"y"'),
        ("2", "a number"),
        ("-1", "a number"),
        ("1.0", "a number"),
        ("[true]", "a list"),
        ("{a: b}", "a mapping"),
        ("~", "null"),
        ('""', '""'),
    ],
)
def test_a_value_that_is_not_boolean_like_fails(key: str, value: str, found: str) -> None:
    (item,) = _run(f"{key}: {value}").findings
    assert shape(item)[:3] == ("SK-FM-006", "error", f"{key} must be {SWITCH}, found {found}")
    assert dict(item.data) == {
        "reason": "wrong_type",
        "key": key,
        "expected": SWITCH,
        "found": found,
    }


def test_oracle_14_yes_passes_and_maybe_fails() -> None:
    assert _reasons("disable-model-invocation: yes") == []
    assert _reasons("disable-model-invocation: maybe") == [("error", "wrong_type")]


# --- metadata (oracle 25) ---------------------------------------------------------------------


def test_oracle_25_metadata_of_text_passes_a_number_warns_and_a_list_fails() -> None:
    assert _reasons('metadata: {version: "1"}') == []
    assert _reasons("metadata: {version: 1}") == [("warn", "metadata_value_type")]
    assert _reasons("metadata: [a, b]") == [("error", "wrong_type")]


def test_metadata_that_is_not_a_mapping_fails_with_what_was_found() -> None:
    (item,) = _run("metadata: [a, b]").findings
    assert shape(item)[1:] == (
        "error",
        "metadata must be a mapping, found a list",
        4,
        1,
        None,
        {"reason": "wrong_type", "key": "metadata", "expected": "a mapping", "found": "a list"},
    )
    assert [item.message for item in _run("metadata: text").findings] == [
        'metadata must be a mapping, found "text"'
    ]
    assert [item.message for item in _run("metadata:").findings] == [
        "metadata must be a mapping, found null"
    ]


def test_a_metadata_value_that_is_not_text_is_a_warning_naming_its_entry() -> None:
    (item,) = _run("metadata: {version: 1}").findings
    assert shape(item)[1:] == (
        "warn",
        'metadata value of "version" is a number, not text',
        4,
        1,
        HINT,
        {"reason": "metadata_value_type", "key": "metadata", "entry": "version"},
    )


def test_a_metadata_key_that_is_not_text_is_a_warning() -> None:
    (item,) = _run('metadata: {1: "a"}').findings
    assert (item.severity, item.message, item.hint) == (
        "warn",
        "metadata key 1 is not text",
        HINT,
    )
    assert dict(item.data) == {"reason": "metadata_value_type", "key": "metadata", "entry": "1"}


@pytest.mark.parametrize(
    "value, kind",
    [
        ("true", "a boolean"),
        ("~", "null"),
        ("[a]", "a list"),
        ("{b: c}", "a mapping"),
        ("2.5", "a number"),
    ],
)
def test_each_kind_of_value_that_is_not_text_is_named(value: str, kind: str) -> None:
    (item,) = _run(f"metadata: {{k: {value}}}").findings
    assert item.message == f'metadata value of "k" is {kind}, not text'


def test_every_entry_that_is_not_text_has_a_finding_of_its_own_in_order() -> None:
    result = _run('metadata: {a: 1, b: "x", c: true, 4: "y"}')
    assert [dict(item.data)["entry"] for item in result.findings] == ["a", "c", "4"]


def test_empty_metadata_and_metadata_of_text_pass() -> None:
    assert _run("metadata: {}").findings == ()
    assert _run('metadata: {author: "ada", "yakiire.kind": "reference"}').findings == ()


def test_a_metadata_entry_name_is_cut_when_it_is_long() -> None:
    (item,) = _run(f"metadata: {{{'k' * 200}: 1}}").findings
    assert item.message == f'metadata value of "{"k" * 80}..." is a number, not text'
    assert dict(item.data)["entry"] == "k" * 80 + "..."


# --- enums (oracle 24) ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key, good, bad",
    [
        ("effort", "high", "extreme"),
        ("context", "fork", "inline"),
        ("shell", "bash", "zsh"),
    ],
)
def test_oracle_24_a_listed_word_passes_and_another_is_a_warning_that_never_blocks(
    key: str, good: str, bad: str
) -> None:
    assert _reasons(f"{key}: {good}") == []
    assert _reasons(f"{key}: {bad}") == [("warn", "bad_enum")]
    for tier in ("domain", "core", "always-on"):
        (item,) = _run(f"{key}: {bad}", tier=tier).findings
        assert item.blocking is False


@pytest.mark.parametrize("word", ["low", "medium", "high", "xhigh", "max"])
def test_every_effort_word_is_accepted(word: str) -> None:
    assert _run(f"effort: {word}").findings == ()


@pytest.mark.parametrize("word", ["bash", "powershell"])
def test_every_shell_word_is_accepted(word: str) -> None:
    assert _run(f"shell: {word}").findings == ()


def test_an_enum_word_must_match_exactly() -> None:
    assert _reasons("effort: High") == [("warn", "bad_enum")]
    assert _reasons('shell: " bash"') == [("warn", "bad_enum")]
    assert _reasons("context: Fork") == [("warn", "bad_enum")]


def test_a_bad_enum_names_the_words_and_what_was_found() -> None:
    (item,) = _run("effort: extreme").findings
    assert shape(item)[1:] == (
        "warn",
        'effort must be one of low, medium, high, xhigh, max, found "extreme"',
        4,
        1,
        None,
        {
            "reason": "bad_enum",
            "key": "effort",
            "expected": "low, medium, high, xhigh, max",
            "found": '"extreme"',
        },
    )
    (context,) = _run("context: inline").findings
    assert context.message == 'context must be one of fork, found "inline"'
    (shell,) = _run("shell: zsh").findings
    assert shell.message == 'shell must be one of bash, powershell, found "zsh"'


@pytest.mark.parametrize("value, found", [("5", "a number"), ("~", "null"), ("[low]", "a list")])
def test_an_enum_field_with_a_value_that_is_not_text_is_a_bad_enum(value: str, found: str) -> None:
    (item,) = _run(f"effort: {value}").findings
    assert item.message == f"effort must be one of low, medium, high, xhigh, max, found {found}"
    assert dict(item.data)["reason"] == "bad_enum"


# --- what the rule leaves alone ---------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "model: 5",
        "agent: [a]",
        "disallowed-tools: 3",
        "argument-hint: 7",
        "hooks: 5",
        "compatibility: 5",
        "unknown-key: [x]",
    ],
)
def test_a_field_without_a_type_rule_here_is_not_checked(line: str) -> None:
    assert _run(line).findings == ()


def test_every_violation_is_a_finding_of_its_own_at_the_line_of_its_key() -> None:
    result = _run("license: 5\neffort: x\nmetadata: [a]\nbackground: maybe")
    assert [
        (item.line, dict(item.data)["key"], dict(item.data)["reason"]) for item in result.findings
    ] == [
        (4, "license", "wrong_type"),
        (5, "effort", "bad_enum"),
        (6, "metadata", "wrong_type"),
        (7, "background", "wrong_type"),
    ]


def test_a_skill_with_every_field_well_typed_passes() -> None:
    block = (
        "when_to_use: Use it\nlicense: MIT\nallowed-tools: Read\narguments: [a, b]\npaths: src/**\n"
        "disable-model-invocation: true\nuser-invocable: no\nbackground: 0\n"
        'metadata: {a: "b"}\neffort: max\ncontext: fork\nshell: powershell'
    )
    result = _run(block)
    assert result.findings == ()
    assert verdicts(result) == []
    assert check_of(result, "SK-FM-006").status == "pass"


def test_a_block_that_could_not_be_loaded_is_skipped() -> None:
    result = lint_text(skill_text("name: [a"), "SK-FM-006")
    assert check_of(result, "SK-FM-006").status == "skipped"


def test_a_skill_with_only_warnings_of_this_rule_still_fails_the_rule_but_not_the_gate() -> None:
    result = lint_text(skill_text(f"{FM}\neffort: extreme"), "SK-FM-006", tier="always-on")
    assert check_of(result, "SK-FM-006").status == "fail"
    assert result.summary.gate == "pass"


def _ctx() -> LintContext:
    return context(select=("SK-FM-006",))
