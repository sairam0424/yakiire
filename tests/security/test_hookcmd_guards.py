"""What the reader of the commands of a hook must NOT read, and where it places what it reads.

Fix round of RULES-1, RULES-2 and DOCS-1: a mutation sweep of `hookcmd` left four mutants alive.
Each test below fails on its mutant (the key `type` dropped from the type test, a key that only
starts with `command`, a manifest key that only reads `hooks` once folded, a column counted from
the text after its byte order mark) and passes on the code as it stands. The reader reads what a
hook runs and nothing near it, so each over-read here would be a false finding in a file that holds
no hook command.
"""

import json
from typing import Final

import pytest

from tests.security.hook_helpers import hook_document
from yakiire.security.hookcmd import hook_commands
from yakiire.security.rules.view import FileView

HOOKS: Final = "hooks/hooks.json"
MANIFEST: Final = ".claude-plugin/plugin.json"
BYTE_ORDER_MARK: Final = "\ufeff"


def read(rel: str, text: str) -> list[tuple[str, int, int]]:
    """The (command, line, column) of each hook command that the file `rel` of `text` holds."""
    return [(each.text, each.line, each.col) for each in hook_commands(FileView.of(rel, text))]


def only(rel: str, text: str) -> list[str]:
    return [command for command, _, _ in read(rel, text)]


def hook_with(hook: dict[str, object]) -> str:
    """A hooks file whose one hook is `hook`."""
    return json.dumps({"hooks": {"S": [{"hooks": [hook]}]}})


# --- the column after a byte order mark -------------------------------------------------------


def test_after_a_byte_order_mark_a_later_line_keeps_the_column_it_has_without_one() -> None:
    """The mark is a character of line 1 only: on any later line the column is that of the quote
    in its own line, the same with the mark and without it."""
    body = json.dumps(hook_document("x"), indent=2)
    lines = body.split("\n")
    line = next(n for n, row in enumerate(lines, 1) if '"command": ' in row)
    column = lines[line - 1].index('"x"') + 1
    assert line > 1
    assert read(HOOKS, BYTE_ORDER_MARK + body) == [("x", line, column)]
    assert read(HOOKS, body) == [("x", line, column)]


def test_after_a_byte_order_mark_a_command_of_the_manifest_keeps_its_column_too() -> None:
    body = json.dumps({"name": "p", "hooks": hook_document("x")["hooks"]}, indent=4)
    lines = body.split("\n")
    line = next(n for n, row in enumerate(lines, 1) if '"command": ' in row)
    assert read(MANIFEST, BYTE_ORDER_MARK + body) == [("x", line, lines[line - 1].index('"x"') + 1)]


# --- only the key `type` makes a hook of the type `command` ---------------------------------------


@pytest.mark.parametrize("key", ["kind", "mode", "Type", "types", "type ", "x-type", "command"])
def test_a_key_other_than_type_that_holds_command_does_not_make_a_hook_of_it(key: str) -> None:
    assert only(HOOKS, hook_with({key: "command", "run": "x"})) == []
    assert only(HOOKS, hook_with({"type": "prompt", key: "command", "command": "x"})) == []


def test_a_hook_that_holds_the_word_command_but_no_type_has_no_command() -> None:
    text = '{"hooks":{"S":[{"hooks":[{"command":"command"}]}]}}'
    assert only(HOOKS, text) == []


# --- only the key `command` holds the command of a hook -------------------------------------------


@pytest.mark.parametrize(
    "key",
    ["commandLine", "command_x", "commands", "Command", "COMMAND", "subcommand", "command ", "cmd"],
)
def test_a_key_that_is_not_command_holds_no_command_even_when_it_starts_like_it(key: str) -> None:
    other = hook_with({"type": "command", key: "other", "command": "x"})
    assert only(HOOKS, other) == ["x"]
    assert only(HOOKS, hook_with({"type": "command", key: "other"})) == []


# --- only the key `hooks` of a manifest holds hooks -----------------------------------------------


@pytest.mark.parametrize("key", ["Hooks", "HOOKS", "hooks ", "hook", "_hooks", "hooksX"])
def test_a_manifest_key_that_is_not_hooks_holds_no_hook_even_in_another_letter_case(
    key: str,
) -> None:
    text = json.dumps({"name": "p", key: hook_document("x")["hooks"]})
    assert only(MANIFEST, text) == []
    assert only(MANIFEST, text.replace(key, "hooks", 1)) == ["x"]
