"""Every piece of the author's text that a rule of batch 1 shows is cut to 80 characters and ended
with `...` (S01 5.4), in the message and in every field of `data` that carries it.

`fields.shown` is the one helper that cuts. A rule calls it for the name of a link and its target
(SK-LAY-003), a key of the frontmatter (SK-FM-005), the name and the folder (SK-NAME-001 and
SK-NAME-003), a key or an entry of `metadata` (SK-FM-006), an event of the hooks (SK-HOOK-001) and,
through `found_text`, a text that has the wrong type or is not one of the words of a field
(SK-FM-006, SK-HOOK-001). Each call is held here with an input far over the limit and with inputs on
each side of it (80 characters are shown whole, 81 are cut), and the last tests read every finding
of a skill that is long in every field to see that no 81 characters of the author's text get out.
"""

import json
import os
from collections.abc import Callable, Mapping
from itertools import chain
from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    GOOD_SKILL,
    context,
    copy_skill,
    facts_of,
    facts_with_frontmatter,
    lint_folder,
    lint_text,
    skill_text,
)
from yakiire.core.lint.models import Finding, SkillResult
from yakiire.core.lint.rules.fm_types import fm_006
from yakiire.core.lint.rules.hooks import hook_001
from yakiire.core.lint.rules.layout import lay_003
from yakiire.core.skillfmt.tree import LinkStatus, SkillTree, TreeLink

SHOWN = 80
FAR_OVER = 300
BOUNDARY = [SHOWN, SHOWN + 1]
FM = "name: demo\ndescription: Use when the user asks for a demo."
KEY_LINE = 4


def _cut(char: str) -> str:
    """The 80 characters that are shown of a longer text made of `char`, and the ellipsis."""
    return char * SHOWN + "..."


def _shown(char: str, length: int) -> str:
    """What a text of `length` times `char` is shown as: whole up to 80, else cut."""
    return char * length if length <= SHOWN else _cut(char)


def _run(line: str, *select: str) -> SkillResult:
    return lint_text(skill_text(f"{FM}\n{line}"), *select)


def _quoted(value: str) -> str:
    return json.dumps(value)


# --- SK-LAY-003: the name of a link and its target ----------------------------------------------

LINK_MESSAGES: Mapping[LinkStatus, str] = {
    "escapes_root": "the link {name} leads outside the skill folder",
    "dangling": "the link {name} points to nothing",
    "loop": "the link {name} is part of a loop of links",
}


def _link(rel: str, target: str, status: LinkStatus) -> Finding:
    tree = SkillTree(
        files=(), dirs=(), symlinks=(TreeLink(rel, target, status),), special=(), truncated=False
    )
    (found,) = lay_003(facts_of(GOOD_SKILL, tree=tree), context(select=("SK-LAY",)))
    return found


@pytest.mark.parametrize("status", list(LINK_MESSAGES))
def test_a_link_of_300_characters_is_cut_in_the_message_and_its_target_in_the_data(
    status: LinkStatus,
) -> None:
    item = _link("r" * FAR_OVER, "t" * FAR_OVER, status)
    assert item.message == LINK_MESSAGES[status].format(name=_cut("r"))
    assert dict(item.data) == {"reason": status, "target": _cut("t")}
    assert item.file == "r" * FAR_OVER


@pytest.mark.parametrize("status", list(LINK_MESSAGES))
def test_a_long_target_is_cut_whatever_the_link_is_called(status: LinkStatus) -> None:
    item = _link("link", "t" * FAR_OVER, status)
    assert item.message == LINK_MESSAGES[status].format(name="link")
    assert dict(item.data)["target"] == _cut("t")


@pytest.mark.parametrize("status", list(LINK_MESSAGES))
def test_a_long_link_name_is_cut_whatever_the_target_is(status: LinkStatus) -> None:
    item = _link("r" * FAR_OVER, "target", status)
    assert item.message == LINK_MESSAGES[status].format(name=_cut("r"))
    assert dict(item.data)["target"] == "target"


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_link_name_and_a_target_of_80_characters_are_shown_whole_and_of_81_are_cut(
    length: int,
) -> None:
    item = _link("r" * length, "t" * length, "dangling")
    assert item.message == LINK_MESSAGES["dangling"].format(name=_shown("r", length))
    assert dict(item.data)["target"] == _shown("t", length)


def test_a_dangling_link_with_a_target_of_200_characters_on_disk(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    os.symlink("t" * 200, root / "gone.txt")
    (item,) = lint_folder(root, "SK-LAY-003").findings
    assert item.message == "the link gone.txt points to nothing"
    assert dict(item.data) == {"reason": "dangling", "target": _cut("t")}


# --- SK-FM-005: a key that no field has ---------------------------------------------------------


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_an_unknown_key_is_cut_in_the_message_and_in_the_data(length: int) -> None:
    (item,) = _run(f"{'k' * length}: x", "SK-FM-005").findings
    assert item.message == f'unknown frontmatter key "{_shown("k", length)}"'
    assert dict(item.data) == {"reason": "unknown_key", "key": _shown("k", length)}
    assert item.line == KEY_LINE


# --- SK-FM-006: found_text and the entries of metadata ------------------------------------------

SWITCH = "a switch: true, false, yes, no, on, off, 1 or 0"
EFFORT = "low, medium, high, xhigh, max"


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_text_that_is_no_switch_is_cut_in_the_message_and_in_found(length: int) -> None:
    (item,) = _run(f"background: {_quoted('s' * length)}", "SK-FM-006").findings
    found = f'"{_shown("s", length)}"'
    assert item.message == f"background must be {SWITCH}, found {found}"
    assert dict(item.data) == {
        "reason": "wrong_type",
        "key": "background",
        "expected": SWITCH,
        "found": found,
    }


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_word_that_is_not_an_enum_word_is_cut_in_the_message_and_in_found(length: int) -> None:
    (item,) = _run(f"effort: {_quoted('e' * length)}", "SK-FM-006").findings
    found = f'"{_shown("e", length)}"'
    assert item.message == f"effort must be one of {EFFORT}, found {found}"
    assert dict(item.data) == {
        "reason": "bad_enum",
        "key": "effort",
        "expected": EFFORT,
        "found": found,
    }


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_metadata_that_is_a_text_is_cut_in_the_message_and_in_found(length: int) -> None:
    (item,) = _run(f"metadata: {_quoted('m' * length)}", "SK-FM-006").findings
    found = f'"{_shown("m", length)}"'
    assert item.message == f"metadata must be a mapping, found {found}"
    assert dict(item.data) == {
        "reason": "wrong_type",
        "key": "metadata",
        "expected": "a mapping",
        "found": found,
    }


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_text_key_of_metadata_is_cut_in_the_message_and_in_the_entry(length: int) -> None:
    (item,) = _run(f"metadata: {{{'k' * length}: 1}}", "SK-FM-006").findings
    assert item.message == f'metadata value of "{_shown("k", length)}" is a number, not text'
    assert dict(item.data) == {
        "reason": "metadata_value_type",
        "key": "metadata",
        "entry": _shown("k", length),
    }


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_number_key_of_metadata_is_cut_in_the_message_and_in_the_entry(length: int) -> None:
    (item,) = _run(f'metadata: {{{"9" * length}: "a"}}', "SK-FM-006").findings
    shown = _shown("9", length)
    assert item.message == f"metadata key {shown} is not text"
    assert dict(item.data) == {"reason": "metadata_value_type", "key": "metadata", "entry": shown}


def _metadata_findings(entries: dict[object, object]) -> list[Finding]:
    facts = facts_with_frontmatter({"name": "demo", "description": "d", "metadata": entries})
    return list(fm_006(facts, context(select=("SK-FM-006",))))


@pytest.mark.parametrize("length", [FAR_OVER, 5000])
def test_a_key_that_is_a_tuple_is_cut_in_the_message_and_in_the_entry(length: int) -> None:
    key = ("k" * length,)
    (item,) = _metadata_findings({key: "v"})
    shown = "('" + "k" * (SHOWN - 2) + "..."
    assert str(key).startswith(shown[:-3])
    assert item.message == f"metadata key {shown} is not text"
    assert dict(item.data) == {"reason": "metadata_value_type", "key": "metadata", "entry": shown}


def test_a_short_key_that_is_a_tuple_is_shown_whole() -> None:
    (item,) = _metadata_findings({("a", "b"): "v"})
    assert item.message == "metadata key ('a', 'b') is not text"
    assert dict(item.data)["entry"] == "('a', 'b')"


def test_each_entry_of_metadata_that_is_not_text_is_cut_on_its_own() -> None:
    found = _metadata_findings({"k" * FAR_OVER: 1, ("x" * FAR_OVER,): "v"})
    assert [item.message for item in found] == [
        f'metadata value of "{_cut("k")}" is a number, not text',
        f"metadata key ('{'x' * (SHOWN - 2)}... is not text",
    ]
    assert [dict(item.data)["entry"] for item in found] == [
        _cut("k"),
        "('" + "x" * (SHOWN - 2) + "...",
    ]


# --- SK-HOOK-001: the event and a hooks that is a text --------------------------------------------

IF_HINT = (
    'use "if" only under PermissionDenied, PermissionRequest, PostToolUse, '
    "PostToolUseFailure, PreSkillShellCommand, PreToolUse"
)


def _handler(**extra: object) -> dict[str, object]:
    return {"type": "command", "command": "true", **extra}


def _hooks(value: object) -> list[Finding]:
    facts = facts_with_frontmatter({"name": "demo", "description": "d", "hooks": value})
    return list(hook_001(facts, context(select=("SK-HOOK-001",))))


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_an_event_name_is_cut_in_the_message_and_in_the_data(length: int) -> None:
    group = {"matcher": "Bash", "hooks": [_handler(**{"if": "a"}), _handler(**{"if": "b"})]}
    (item,) = _hooks({"E" * length: [group]})
    shown = _shown("E", length)
    assert item.message == f'the "if" condition is not read for the {shown} event'
    assert item.hint == IF_HINT
    assert dict(item.data) == {"reason": "if_on_unsupported_event", "event": shown, "count": 2}


@pytest.mark.parametrize("digits", [SHOWN, SHOWN + 1, FAR_OVER])
def test_an_event_that_is_a_number_is_named_by_its_text_and_cut(digits: int) -> None:
    group = {"matcher": "Bash", "hooks": [_handler(**{"if": "a"})]}
    (item,) = _hooks({int("9" * digits): [group]})
    shown = _shown("9", digits)
    assert item.message == f'the "if" condition is not read for the {shown} event'
    assert dict(item.data)["event"] == shown


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_hooks_that_is_a_text_is_cut_in_the_message_and_in_found(length: int) -> None:
    (item,) = _run(f"hooks: {_quoted('h' * length)}", "SK-HOOK-001").findings
    found = f'"{_shown("h", length)}"'
    assert item.message == f"hooks must be a mapping of events to handlers, found {found}"
    assert dict(item.data) == {"reason": "not_mapping", "found": found}


# --- SK-NAME-001 and SK-NAME-003: the name and the folder ---------------------------------------


def _name(value: str, *select: str, dir_name: str) -> SkillResult:
    text = skill_text(f"name: {_quoted(value)}\ndescription: Use when the user asks for a demo.")
    return lint_text(text, *select, dir_name=dir_name)


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_an_invalid_name_is_cut_in_the_message(length: int) -> None:
    (item,) = _name("N" * length, "SK-NAME-001", dir_name="demo").findings
    assert item.message == (
        f'name "{_shown("N", length)}" is not valid: it has an uppercase letter'
    )
    assert dict(item.data) == {"reason": "uppercase", "reasons": ("uppercase",)}


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_name_that_is_not_the_folder_is_cut_in_the_message_and_in_the_data(
    length: int,
) -> None:
    (item,) = _name("n" * length, "SK-NAME-003", dir_name="demo").findings
    shown = _shown("n", length)
    assert item.message == f'name "{shown}" does not match the folder "demo"'
    assert dict(item.data) == {"reason": "mismatch", "name": shown, "dir": "demo"}


@pytest.mark.parametrize("length", [SHOWN, SHOWN + 1, FAR_OVER])
def test_a_folder_that_is_not_the_name_is_cut_in_the_message_and_in_the_data(
    length: int,
) -> None:
    (item,) = _name("demo", "SK-NAME-003", dir_name="d" * length).findings
    shown = _shown("d", length)
    assert item.message == f'name "demo" does not match the folder "{shown}"'
    assert dict(item.data) == {"reason": "mismatch", "name": "demo", "dir": shown}


def test_a_name_and_a_folder_that_are_both_long_are_each_cut() -> None:
    (item,) = _name("n" * FAR_OVER, "SK-NAME-003", dir_name="d" * FAR_OVER).findings
    assert item.message == f'name "{_cut("n")}" does not match the folder "{_cut("d")}"'
    assert dict(item.data) == {"reason": "mismatch", "name": _cut("n"), "dir": _cut("d")}


# --- no rule of batch 1 lets 81 characters of the author's text out ----------------------------

TEXT = "Q"
KEY_CHARS = 900  # a plain YAML key may not be longer than 1,024 characters

type Build = Callable[[], list[Finding]]


def _hostile_frontmatter() -> list[Finding]:
    long_text = TEXT * 5000
    block = "\n".join(
        [
            f"name: {_quoted(long_text)}",
            f"description: {_quoted(long_text + ' you < >')}",
            f"{TEXT * KEY_CHARS}: x",
            f"when_to_use: {_quoted(long_text)}",
            f"background: {_quoted(long_text)}",
            f"effort: {_quoted(long_text)}",
            f"compatibility: {_quoted(long_text)}",
        ]
    )
    result = lint_text(skill_text(block), "SK-NAME", "SK-DESC", "SK-FM", "SK-BODY", "SK-LAY")
    return list(result.findings)


def _hostile_metadata() -> list[Finding]:
    long_text = TEXT * 5000
    result = _run(f"metadata: {{{TEXT * KEY_CHARS}: 1, 7: 2}}", "SK-FM-006")
    return [
        *result.findings,
        *_run(f"metadata: {_quoted(long_text)}", "SK-FM-006").findings,
        *_metadata_findings({(long_text,): "v", long_text: 3}),
    ]


def _hostile_hooks() -> list[Finding]:
    long_text = TEXT * 5000
    group = {"matcher": long_text, "hooks": [_handler(**{"if": long_text})]}
    return [
        *_hooks({long_text: [group], 123456789: [group]}),
        *_hooks(long_text),
        *_run(f"hooks: {_quoted(long_text)}", "SK-HOOK-001").findings,
    ]


def _hostile_layout() -> list[Finding]:
    long_text = TEXT * 5000
    return [_link(long_text, long_text, status) for status in LINK_MESSAGES]


def _hostile_names() -> list[Finding]:
    long_text = TEXT.lower() * 5000
    return list(
        chain.from_iterable(
            _name(name, "SK-NAME", dir_name=long_text + "x").findings
            for name in (long_text, f"{long_text}-helper-claude-<b>", f"-{long_text}--")
        )
    )


HOSTILE: dict[str, Build] = {
    "frontmatter": _hostile_frontmatter,
    "metadata": _hostile_metadata,
    "hooks": _hostile_hooks,
    "layout": _hostile_layout,
    "names": _hostile_names,
}


def _strings(value: object) -> list[str]:
    """Every text in a finding's data, however deep."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, tuple | list):
        return [text for item in value for text in _strings(item)]
    return []


@pytest.mark.parametrize("scenario", list(HOSTILE))
def test_no_message_hint_or_data_carries_81_characters_of_the_text_of_the_author(
    scenario: str,
) -> None:
    found = HOSTILE[scenario]()
    assert len(found) >= 3
    for item in found:
        texts = [item.message, item.hint or "", *_strings(dict(item.data))]
        assert [text for text in texts if TEXT.lower() * (SHOWN + 1) in text.lower()] == [], item


@pytest.mark.parametrize("scenario", list(HOSTILE))
def test_the_findings_of_a_skill_that_is_long_in_every_field_stay_short(scenario: str) -> None:
    for item in HOSTILE[scenario]():
        assert len(item.message) < 2 * SHOWN + 150, item
        assert all(len(text) <= SHOWN + 3 + 120 for text in _strings(dict(item.data))), item


def test_the_hostile_skills_do_report_the_long_texts_cut() -> None:
    """The invariant above is not vacuous: the long text does get into the findings, cut."""
    cut_seen = [
        item
        for scenario in HOSTILE
        for item in HOSTILE[scenario]()
        if any(
            _cut(TEXT) in text or _cut(TEXT.lower()) in text for text in _strings(dict(item.data))
        )
    ]
    assert len(cut_seen) >= 10


# --- the cut counts blanks like any other character ----------------------------------------------


@pytest.mark.parametrize("blank", [" ", "\t", "\n"], ids=["a space", "a tab", "a newline"])
def test_a_text_of_blanks_is_cut_like_any_other_text(blank: str) -> None:
    item = _link(blank * FAR_OVER, blank * FAR_OVER, "dangling")
    assert item.message == LINK_MESSAGES["dangling"].format(name=_cut(blank))
    assert dict(item.data)["target"] == _cut(blank)
    (key_item,) = _run(f"{_quoted(blank * FAR_OVER)}: x", "SK-FM-005").findings
    assert dict(key_item.data)["key"] == _cut(blank)


# --- what the parser reports reaches the finding as it cut it ------------------------------------

PARSER_KEY_LIMIT = 64


def test_a_duplicate_key_of_the_parser_is_cut_by_the_parser_and_kept_as_it_is() -> None:
    key = "Q" * KEY_CHARS
    (item,) = _run(f"{key}: 1\n{key}: 2", "SK-FM-003").findings
    shown = "Q" * PARSER_KEY_LIMIT
    assert item.message == f'duplicate key "{shown}" in the frontmatter'
    assert dict(item.data) == {"reason": "duplicate_key", "key": shown}
    assert item.line == KEY_LINE + 1
