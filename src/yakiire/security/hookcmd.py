"""The commands of the hooks of a plugin, decoded (review findings RULES-1, RULES-2 and DOCS-1).

A hook is the one component of a plugin that runs with no step of the user, and its command stands
in `hooks/hooks.json` (or in the `hooks` key of the manifest, `plugin.json` or
`.claude-plugin/plugin.json`) as a JSON string. The line rules read that file as text, so a command
was read as the characters of its escape: `\\u007c` for a pipe, `\\t` for a blank, `\\"` for a
quote, and `\\n` for a line break, which JSON cannot hold otherwise, so a command continued over
lines was never joined. `hook_commands` decodes the strings instead: for a view of one of those
files it returns the command of each hook of the type `command`, as the shell reads it, with the
line and the column where its string starts.

What is read, and what is not:

- every `command` whose value is a string and whose object has `"type": "command"` (when the key
  `type` is given twice, one of them being `command` is enough), at any depth. In the manifest only
  what lies below the key `hooks` is read: its other keys hold no hook. A `command` of another
  kind of hook, a `command` that is not a string and a `description` are not commands;
- a key that is given twice is read twice, so a parser that keeps the first and one that keeps the
  last both have their command read;
- a text that is not JSON, or not an object, or nested too deeply for the parser (`RecursionError`),
  gives no command: the caller reads the file as text only, as it always did. An integer of more
  than 4,300 digits does not turn the reader off (`parse_int`): a JavaScript parser reads it, so a
  file that holds one still runs.

The place of a string is found without a parser of its own: the strings of the file, keys and
values in the order of the text, are the `"..."` runs of the text, and the walk of the decoded
document counts the strings it passes in the same order, so the n-th string of the walk starts at
the n-th run. The runs are found by quote, skipping a quote that a backslash escapes (a text that
parsed holds nothing else), with no regular expression, and only as far as the last command. The
walk keeps a stack of its own (no recursion, so no depth of document makes it fail), so both cost
the length of the text. A command is decoded once and never longer than the file, which the caller
has already held to its limit.
Standard library only.
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from yakiire.security.rules.view import FileView
from yakiire.security.text import LineIndex

HOOK_COMMAND_NOTE: Final = "hook command"

_HOOKS_FILE: Final = ("hooks", "hooks.json")
_MANIFESTS: Final = (("plugin.json",), (".claude-plugin", "plugin.json"))
_MANIFEST_HOOKS_KEY: Final = "hooks"
_TYPE_KEY: Final = "type"
_COMMAND_KEY: Final = "command"
_COMMAND_TYPE: Final = "command"
_BYTE_ORDER_MARK: Final = "\ufeff"
_QUOTE: Final = '"'
_BACKSLASH: Final = "\\"

# what the walk visits: a node, whether commands are read below it, whether it is such a command
type _Item = tuple[object, bool, bool]


class _Object(tuple[tuple[str, object], ...]):
    """A JSON object as its pairs in the order of the text, a key given twice kept twice."""

    __slots__ = ()


@dataclass(frozen=True, slots=True)
class HookCommand:
    """The decoded command of a hook, and the line and column (from 1) of its opening quote."""

    text: str
    line: int
    col: int


@dataclass(frozen=True, slots=True)
class _Scope:
    """Where the commands of a file are read: below its key `only`, or anywhere in it (None)."""

    only: str | None


def hook_commands(view: FileView) -> tuple[HookCommand, ...]:
    """The commands of the hooks that the file of `view` holds, in the order of the file; none
    when the file is no hooks file or manifest, or its text cannot be read as such a document."""
    scope = _scope_of(view.rel)
    if scope is None:
        return ()
    body = view.text.removeprefix(_BYTE_ORDER_MARK)
    document = _parse(body)
    if not isinstance(document, _Object):
        return ()
    found = _command_strings(document, scope)
    if not found:
        return ()
    starts = _starts_of(body, {number for number, _ in found})
    shift = len(view.text) - len(body)
    index = LineIndex(view.text)
    return tuple(_place(index, starts[number] + shift, text) for number, text in found)


def _place(index: LineIndex, offset: int, text: str) -> HookCommand:
    line, col = index.locate(offset)
    return HookCommand(text, line, col)


def _scope_of(rel: str) -> _Scope | None:
    """Where commands are read in the file `rel` (any letter case), or None for any other file:
    the whole of `hooks/hooks.json`, the `hooks` key of a manifest at the root of the plugin."""
    folded = tuple(part.casefold() for part in rel.split("/"))
    if folded == _HOOKS_FILE:
        return _Scope(None)
    return _Scope(_MANIFEST_HOOKS_KEY) if folded in _MANIFESTS else None


def _parse(text: str) -> object:
    """The document of `text` with its objects as `_Object`, or None when it cannot be read."""
    try:
        return json.loads(text, object_pairs_hook=_Object, parse_int=_ignored_integer)
    except (ValueError, RecursionError):
        return None


def _ignored_integer(_: str) -> int:
    """The value of an integer, which nothing here needs: Python refuses one of more than 4,300
    digits while a JavaScript parser reads it, and a file must not hide a hook that way."""
    return 0


def _starts_of(text: str, numbers: set[int]) -> dict[int, int]:
    """The offset of the opening quote of each string of `text` that stands at one of `numbers`
    among all its strings (from 0), looking no further than the last of them."""
    last = max(numbers)
    starts: dict[int, int] = {}
    for number, offset in enumerate(_string_starts(text)):
        if number in numbers:
            starts[number] = offset
        if number >= last:
            break
    return starts


def _string_starts(text: str) -> Iterator[int]:
    """The offset of the opening quote of each string of the JSON text `text`, in order."""
    quote = text.find(_QUOTE)
    while quote != -1:
        yield quote
        quote = text.find(_QUOTE, _closing_quote(text, quote) + 1)


def _closing_quote(text: str, opening: int) -> int:
    """The offset of the quote that closes the string opened at `opening`: the first quote that
    an even number of backslashes (none, or pairs) stands before. A text that parsed has one."""
    end = text.find(_QUOTE, opening + 1)
    while _backslashes_before(text, end) % 2 == 1:
        end = text.find(_QUOTE, end + 1)
    return end


def _backslashes_before(text: str, end: int) -> int:
    start = end
    while text[start - 1] == _BACKSLASH:
        start -= 1
    return end - start


def _command_strings(root: _Object, scope: _Scope) -> list[tuple[int, str]]:
    """The commands of the document `root` as (the number of the string among all the strings of
    the text, the decoded command), in the order of the text."""
    found: list[tuple[int, str]] = []
    seen = 0
    stack = [_members(root, scope.only is None, scope.only)]
    while stack:
        item = next(stack[-1], None)
        if item is None:
            stack.pop()
            continue
        node, reading, is_command = item
        if isinstance(node, str):
            if is_command:
                found.append((seen, node))
            seen += 1
        elif isinstance(node, list):
            stack.append((child, reading, False) for child in node)
        elif isinstance(node, _Object):
            stack.append(_members(node, reading, None))
    return found


def _members(obj: _Object, reading: bool, only: str | None) -> Iterator[_Item]:
    """The keys and values of `obj` in the order of the text, each with whether commands are read
    below it and, for a value, whether it is the command of a hook of the type `command`. With
    `only`, they are read below that key alone."""
    runs = reading and _is_command_hook(obj)
    for key, value in obj:
        yield key, False, False
        inside = reading if only is None else key == only
        yield value, inside, runs and key == _COMMAND_KEY


def _is_command_hook(obj: _Object) -> bool:
    return any(key == _TYPE_KEY and value == _COMMAND_TYPE for key, value in obj)
