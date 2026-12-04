"""The scanner's reader of a SKILL.md frontmatter block (S12 5.2 step 3).

Not a YAML parser. It rests on the one shared splitter, `core.skillfmt.split`, so it reports the
same lines as the linter, and on the shared `allowed-tools` tokeniser, and it does only what the
scan needs: find the top-level keys (with their lines) and read three values, `name`,
`description` and `allowed-tools`, in the spellings people write: a plain, quoted or block scalar,
a comma or space separated list, a flow list `[a, b]` or a block list of `- item` lines (also when
the dashes sit at column zero, which YAML allows). A value may start on the line below its key, as
a quoted scalar, a flow list or a block scalar header does. Anything that is not a string reads
as None.

A top-level key is a line that starts in the key column with a word of letters, digits, `_` and
`-` (optionally in quotes), then a colon followed by a blank or the end of the line. Anchors and
tags (`&a`, `!!seq`) in front of a key or of a value belong to the node and are skipped:
`&a hooks: {}` is the key `hooks` and `allowed-tools: &a [Bash]` is the list `[Bash]`. The key
column is the number of leading spaces of the first line that is neither blank nor a comment, as
in YAML, which accepts a block mapping indented as a whole: `  name: x` and `  hooks:` on lines
of their own are keys, and a line at any other column (deeper, or shallower) is not. Only spaces
indent: a tab does not, as in YAML. A carriage return that no line feed follows ends a line, as in
YAML (the splitter turns only CRLF into LF), so `name: x\\rhooks: {}` holds two keys. Line numbers
are always the lines of the file, which ends them at line feeds only: both keys are on one line.
The block is `ok` when the splitter found an opening and a closing line; a block that is only too
long is still read, so padding it past the linter's size limit cannot hide a key. When the block
is broken, Claude loads no fields, so nothing is read and the PERM rules have nothing to say.

Known gaps, because this is not YAML. Four show no key here: a frontmatter written as one flow
mapping (`{a: 1}`), a key spelled with an escape (`"ho\\u006fks"`), a key in the explicit form
(`? hooks` on one line and `: {}` on the next) and a line of node properties (`&anchor` or
`!!map`) on a line of its own above a mapping that is indented, because that line is the first one
with content and sets the column. Three more need the anchors of the whole block, which only a
parser keeps: an alias for a value (`x: &a Bash` and `allowed-tools: *a` read the token `*a`, not
`Bash`), an alias used as a key (`*h : {}`) and a merge key (`<<: *base` or `<<: {hooks: {}}`,
whose keys come from another mapping and are not seen). The linter, which parses real YAML, sees
all seven. Each is pinned by a `test_known_gap_*` test. Standard library only (the three base
leaves of `core.skillfmt` at most).
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from yakiire.core.skillfmt.allowed_tools import split_allowed_tools
from yakiire.core.skillfmt.split import FM_FIRST_LINE, Status, split_frontmatter

_READABLE: Final = frozenset({"ok", "too_large"})
_NULLS: Final = frozenset({"~", "null", "Null", "NULL"})

# An anchor (`&a`) or a tag (`!!seq`), which YAML allows in front of any node.
_PROPERTY: Final = r"[&!][^\s,\[\]{}]*"
_KEY_RE: Final = re.compile(
    rf"""(?:{_PROPERTY}[ \t]+)*"""
    r"""(?:"([A-Za-z0-9_-]+)"|'([A-Za-z0-9_-]+)'|([A-Za-z0-9_-]+))[ \t]*:(?=[ \t]|$)"""
)
_PROPERTIES_RE: Final = re.compile(rf"(?:[ \t]*{_PROPERTY})+")
_BLOCK_HEADER_RE: Final = re.compile(r"[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#.*)?")
_COMMENT_RE: Final = re.compile(r"(?:^|[ \t])#")
_MAPPING_RE: Final = re.compile(r"[^#].*?:(?:[ \t]|$)")
_ESCAPED_RE: Final = re.compile(r'\\(["\\])')
_LIST_ITEM_RE: Final = re.compile(r"-(?:[ \t]|$)")

_DOUBLE: Final = '"'
_SINGLE: Final = "'"
_FOLDED: Final = ">"
_FLOW_OPEN: Final = "["
_FLOW_CLOSE: Final = "]"
_SPACE: Final = " "
_BLANKS: Final = " \t"
_CARRIAGE_RETURN: Final = "\r"


@dataclass(frozen=True, slots=True, eq=False)
class _Block:
    """The lines of a block, the column its top-level keys start in, and where each key is: the
    index of its first line in `lines` and the offset in that line where its value starts."""

    lines: Sequence[str]
    column: int
    found: Mapping[str, tuple[int, int]]


@dataclass(frozen=True, slots=True, eq=False)
class Frontmatter:
    """What the scan reads of a frontmatter block.

    `keys` maps each top-level key to the line of its first occurrence (1-based, the lines of the
    file); `status` is the splitter's verdict on the block; `body_first_line` is where the body
    starts (None for a broken block).
    """

    ok: bool
    keys: Mapping[str, int]
    name: str | None
    description: str | None
    allowed_tools: tuple[str, ...]
    body_first_line: int | None
    status: Status


def read_frontmatter(text: str) -> Frontmatter:
    """Read the frontmatter of the SKILL.md `text`. Never raises, whatever the text holds."""
    split = split_frontmatter(text)
    if split.status not in _READABLE:
        return Frontmatter(False, MappingProxyType({}), None, None, (), None, split.status)
    lines, file_lines = _yaml_lines(split.fm_text)
    column = _key_column(lines)
    block = _Block(lines, column, _find_keys(lines, column))
    return Frontmatter(
        ok=True,
        keys=MappingProxyType(
            {key: FM_FIRST_LINE + file_lines[index] for key, (index, _) in block.found.items()}
        ),
        name=_read_scalar(block, "name"),
        description=_read_scalar(block, "description"),
        allowed_tools=_read_tools(block),
        body_first_line=split.body_first_line,
        status=split.status,
    )


def _yaml_lines(fm_text: str) -> tuple[list[str], list[int]]:
    """The lines of the block as YAML counts them, and for each the number of the line of the file
    (0-based, from the first line of the block) that it stands on.

    A carriage return that no line feed follows ends a YAML line, but not a line of the file (the
    splitter turned CRLF into LF already), so one line of the file can hold several of them.
    """
    lines: list[str] = []
    file_lines: list[int] = []
    for number, file_line in enumerate(fm_text.split("\n")[:-1]):  # each line ends in a newline
        for line in file_line.split(_CARRIAGE_RETURN):
            lines.append(line)
            file_lines.append(number)
    return lines, file_lines


def _leading(line: str, characters: str) -> int:
    """How many of `characters` (a set of blanks) the line starts with."""
    return len(line) - len(line.lstrip(characters))


def _key_column(lines: Sequence[str]) -> int:
    """The column of the top-level keys: the leading spaces of the first line that is neither
    blank nor a comment (0 when there is none). A tab is no indent, so it ends the count."""
    for line in lines:
        if _is_content(line):
            return _leading(line, _SPACE)
    return 0


def _find_keys(lines: Sequence[str], column: int) -> dict[str, tuple[int, int]]:
    """Each top-level key to (index of its first line in `lines`, where its value starts): the
    lines that have exactly `column` spaces in front of a key word."""
    found: dict[str, tuple[int, int]] = {}
    indent = _SPACE * column
    for index, line in enumerate(lines):
        if not line.startswith(indent):
            continue
        match = _KEY_RE.match(line, column)
        if match is not None:
            key = match.group(1) or match.group(2) or match.group(3)
            found.setdefault(key, (index, match.end()))
    return found


def _value_of(block: _Block, key: str) -> tuple[str, list[str]] | None:
    """The text after `key:` on its line and the lines below that belong to its value."""
    position = block.found.get(key)
    if position is None:
        return None
    index, end = position
    inline = _without_properties(block.lines[index][end:])
    empty = _strip_comment(inline.strip()) == ""
    continuation = _continuation(block, index, allow_list_items=empty)
    return _starting_below(inline, continuation) if empty else (inline, continuation)


def _without_properties(text: str) -> str:
    """`text` without the anchors and tags in front of a value: `&a [Bash]` and `!!seq [Bash]` are
    the list `[Bash]`, and `&a` with the dashes of a list below it is that list."""
    match = _PROPERTIES_RE.match(text)
    return text if match is None else text[match.end() :]


def _is_content(line: str) -> bool:
    """Whether the line holds anything but blanks and a comment."""
    text = line.strip()
    return bool(text) and not text.startswith("#")


def _starting_below(inline: str, continuation: list[str]) -> tuple[str, list[str]]:
    """The text after the colon and the lines below it, for a key with nothing after its colon.

    The value then starts on the first line below that has content (`allowed-tools:` and `[Bash]`
    on the next line is the list `[Bash]`), so that line, without its properties, is read as the
    text after the colon and the lines under it as the rest. A block list or a mapping starts
    below the key as well, and so does a plain scalar that has a dash line further down: those are
    left as they are, because the readers of lists and of plain scalars take them from there.
    """
    start = next((number for number, line in enumerate(continuation) if _is_content(line)), None)
    if start is None:
        return inline, continuation
    text = _without_properties(continuation[start]).strip()
    rest = continuation[start + 1 :]
    if not text:  # only properties are on that line: the value starts further down
        return _starting_below(inline, rest)
    is_block = _LIST_ITEM_RE.match(text) or _MAPPING_RE.match(text)
    if is_block or any(_LIST_ITEM_RE.match(line.strip()) for line in continuation):
        return inline, continuation
    return text, rest


def _continuation(block: _Block, index: int, *, allow_list_items: bool) -> list[str]:
    """The lines under the key on line `index`: blank ones and the ones indented deeper than the
    keys, and (for a key with no inline value) dashes in the key column. A comment line at or
    above the key column is stepped over; anything else ends it."""
    belonging: list[str] = []
    for line in block.lines[index + 1 :]:
        indent = _leading(line, _BLANKS)
        is_item = (
            allow_list_items
            and indent == block.column
            and _LIST_ITEM_RE.match(line, indent) is not None
        )
        if not line.strip() or indent > block.column or is_item:
            belonging.append(line)
        elif not line.lstrip(_BLANKS).startswith("#"):
            break
    return belonging


# --- scalars --------------------------------------------------------------------------------------


def _read_scalar(block: _Block, key: str) -> str | None:
    value = _value_of(block, key)
    return None if value is None else _scalar(*value)


def _scalar(inline: str, continuation: Sequence[str]) -> str | None:
    """The string value, or None for a null, a mapping, a list or an empty value."""
    text = inline.strip()
    if _BLOCK_HEADER_RE.fullmatch(text):
        return _block_scalar(text, continuation)
    if text.startswith((_DOUBLE, _SINGLE)):
        return _quoted(text, continuation)
    text = _strip_comment(text)
    if not text:
        return _below(continuation)
    if text.startswith(("[", "{")):
        return None
    joined = " ".join([text, *_stripped(continuation)])
    return None if joined in _NULLS else joined


def _strip_comment(text: str) -> str:
    match = _COMMENT_RE.search(text)
    return text if match is None else text[: match.start()].strip()


def _stripped(lines: Sequence[str]) -> list[str]:
    """The non-blank lines, trimmed, without the ones that are only a comment."""
    return [line.strip() for line in lines if _is_content(line)]


def _below(continuation: Sequence[str]) -> str | None:
    """A value that starts on the next lines: a plain scalar, or None for a mapping or list."""
    lines = _stripped(continuation)
    if not lines or _LIST_ITEM_RE.match(lines[0]) or _MAPPING_RE.match(lines[0]):
        return None
    return " ".join(lines)


def _block_scalar(header: str, continuation: Sequence[str]) -> str:
    """A `|` or `>` scalar: the lines below, with their common indent removed, joined by line
    feeds (`|`) or spaces (`>`) and trimmed."""
    indent = min((_leading(line, _BLANKS) for line in continuation if line.strip()), default=0)
    dedented = [line[indent:].rstrip() for line in continuation]
    if header.startswith(_FOLDED):
        return " ".join(line for line in dedented if line).strip()
    return "\n".join(dedented).strip()


def _quoted(text: str, continuation: Sequence[str]) -> str | None:
    """A single- or double-quoted scalar, which may go on over the lines below."""
    quote = text[0]
    joined = " ".join([text[1:], *_stripped(continuation)])
    end = _closing_quote(joined, quote)
    if end is None:
        return None
    content = joined[:end]
    if quote == _SINGLE:
        return content.replace("''", "'")
    return _ESCAPED_RE.sub(r"\1", content)


def _closing_quote(text: str, quote: str) -> int | None:
    """The index of the quote that closes `text` (which starts after the opening one)."""
    index = 0
    while index < len(text):
        char = text[index]
        skips_next = (quote == _DOUBLE and char == "\\") or (
            quote == _SINGLE and char == quote and text[index + 1 : index + 2] == _SINGLE
        )
        if skips_next:  # a backslash escape, or a doubled single quote
            index += 2
        elif char == quote:
            return index
        else:
            index += 1
    return None


# --- allowed-tools --------------------------------------------------------------------------------


def _read_tools(block: _Block) -> tuple[str, ...]:
    """The tokens of `allowed-tools`, in whatever spelling it is written."""
    value = _value_of(block, "allowed-tools")
    if value is None:
        return ()
    inline, continuation = value
    text = inline.strip()
    if text.startswith(_FLOW_OPEN):
        return _flow_list(text, continuation)
    if not _strip_comment(text) and any(_LIST_ITEM_RE.match(line.strip()) for line in continuation):
        return split_allowed_tools(_list_items(continuation))
    scalar = _scalar(inline, continuation)
    return () if scalar is None else split_allowed_tools(scalar)


def _flow_list(text: str, continuation: Sequence[str]) -> tuple[str, ...]:
    """`[a, "b"]`, which may go on over the lines below; an unclosed list is read to its end."""
    joined = " ".join([text, *_stripped(continuation)])
    inner = joined[1 : joined.rfind(_FLOW_CLOSE)] if _FLOW_CLOSE in joined else joined[1:]
    return tuple(token for raw in split_allowed_tools(inner) if (token := _unquote(raw)))


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] in (_DOUBLE, _SINGLE) and token[-1] == token[0]:
        return token[1:-1]
    return token


def _list_items(continuation: Sequence[str]) -> list[str]:
    """The string items of a block list. An item that is itself a mapping is not a tool."""
    items: list[str] = []
    for raw in _stripped(continuation):
        if not _LIST_ITEM_RE.match(raw):
            continue
        entry = raw.removeprefix("-").strip()
        if _MAPPING_RE.match(entry):
            continue
        item = _scalar(entry, [])
        if item:
            items.append(item)
    return items
