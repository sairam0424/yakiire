"""The frontmatter block of a SKILL.md, loaded as strict YAML 1.2 without trusting it (S01 5.2).

The block is hostile input, so nothing reaches the YAML library until two cheap checks on the text
alone have passed (D-S01-13). A line indented by more than 64 spaces, or a running depth of `[` and
`{` above 32, ends the load as SK-FM-003 `indent_too_deep` or `nesting_too_deep`. The scan is
literal: it counts every bracket, quoted or not, because a quote-aware scan can be fooled by one
apostrophe, and it never counts below zero. That makes a few unbalanced brackets in prose a false
alarm, which is the price of not letting a 64 KiB `[[[[` payload reach a loader that needed 2.8 s
and then ran out of stack on 2,000 levels.

Lines are the library's: LF, CRLF and a lone CR each end one, and a position is counted by them.
The library's scanner also reads NEL, LS and PS as line breaks without restarting its column, so
the indent scan counts the spaces after one of those too. It cannot see a chain of keys joined by
them with no space at all (`k:` NEL `k:` NEL ...), which nests one block per key: a text scan
cannot tell such a break between two tokens from one inside a scalar. That block is size-capped
and ends as the `recursion` diagnostic in about a second (0.6 to 1.1 s measured at the cap), so it
is a known limit, not a hang.

Then the library's parse step runs alone. It yields events and expands nothing, so an alias (the
only way to build a billion-string bomb) is found there and refused before `load`; an anchor that
nothing refers to is harmless and passes. The same pass records where each top-level key starts and
the text it was written as, so a finding can point at its line. Only then does `load` run, with the
safe loader: no tag builds an object, a duplicate key is an error, `yes` and `on` stay strings. A
key the loader reads as a value (`true`, `null`, `0x10`) is named by that written text in the
mapping and in the positions alike, never by the Python object. Whatever the library raises (it
raises `ValueError`, `KeyError` and `TypeError` as well as its own errors, and `RecursionError`
under stack pressure) comes back as a diagnostic, never as an exception.

A message never carries the library's own text (it quotes the source line); it carries the one
short `problem` phrase. That phrase, a key and a value quoted from the source are redacted first
and then cut to a fixed length. Marks are 0-based in the library and 1-based here:
file line = `fm_first_line` plus the mark's line, column = the mark's column plus one. An empty or
comment-only block is an empty mapping (SK-FM-004 then reports the missing keys); a root that is
not a mapping is `not_mapping`. ruamel.yaml and the redactor are imported inside the functions
that use them, so importing this module costs nothing until a block has to be loaded.
"""

import re
import warnings
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal, Protocol

from yakiire.core.skillfmt.constants import BOOLEAN_STRINGS, MAX_FLOW_DEPTH, MAX_INDENT
from yakiire.core.skillfmt.models import Diagnostic, KeyPos, deep_freeze
from yakiire.core.skillfmt.split import FM_FIRST_LINE

if TYPE_CHECKING:
    from ruamel.yaml.constructor import ConstructorError
    from ruamel.yaml.error import MarkedYAMLError
    from ruamel.yaml.events import Event
    from ruamel.yaml.reader import ReaderError

RULE_ID: Final = "SK-FM-003"

MAX_PROBLEM_CHARS: Final = 120  # the library's one-line problem text, cut to this
MAX_KEY_CHARS: Final = 64  # a duplicate key named in a diagnostic, cut to this
MAX_HINT_VALUE_CHARS: Final = 80  # the value shown in the quoting hint, cut to this

_OPENERS: Final = frozenset("[{")
_CLOSERS: Final = frozenset("]}")
_BRACKETS: Final = _OPENERS | _CLOSERS
_TRUE_STRINGS: Final = frozenset({"yes", "on", "true", "1"})
_ELLIPSIS: Final = "..."
_SYNTAX_PREFIX: Final = "YAML 1.2 parse error"
_UNQUOTED_COLON_PROBLEM: Final = "mapping values are not allowed here"
_UNKNOWN_TAG_PROBLEM: Final = "could not determine a constructor for the tag"
_PLAIN_KEY_RE: Final = re.compile(r"[\w.-]+")
_MERGE_KEY: Final = "<<"  # the one key the library reads as "merge these keys in"
_LINE_BREAK_RE: Final = re.compile(r"\r\n|[\r\n]")  # what the library numbers lines and columns by
_SCANNER_BREAK_RE: Final = re.compile(r"[\x85\u2028\u2029]")  # more breaks, for its scanner only

type RootKind = Literal["mapping", "sequence", "scalar"]


class _Mark(Protocol):
    """The part of a library position mark this module reads: 0-based line and column."""

    line: int
    column: int


@dataclass(frozen=True, slots=True, eq=False)
class FrontmatterLoad:
    """What `load_frontmatter` found.

    `mapping` is the loaded frontmatter, read-only all the way down, an empty mapping for an empty
    block and None when nothing could be loaded (then `diagnostics` says why). A key that is not
    text (`true: x`, `0x10: x`) is kept under the text it was written as (`true`, `0x10`), and
    `key_pos` holds the file position of each top-level key under that same text, so every key of
    `key_pos` is a key of `mapping`. A key that is itself a collection (`? [a, b]`) is kept under
    the text of what the library built (`('a', 'b')`) and has no position. A `<<` merge adds,
    drops and moves keys, so then each key is named by its loaded value (`True` for `true`) and
    only a key of that name keeps its position; one the merge brought in has none. A rule that
    anchors on `key_pos` falls back to the start of the block for a key it lacks.
    """

    mapping: Mapping[str, object] | None
    key_pos: Mapping[str, KeyPos]
    diagnostics: tuple[Diagnostic, ...]

    def __post_init__(self) -> None:
        if self.mapping is not None:
            frozen = {key: deep_freeze(value) for key, value in self.mapping.items()}
            object.__setattr__(self, "mapping", MappingProxyType(frozen))
        object.__setattr__(self, "key_pos", MappingProxyType(dict(self.key_pos)))


@dataclass(frozen=True, slots=True)
class _TopKey:
    """A top-level key as the parse step showed it: the text it was written as (None when the key
    is itself a collection) and where it starts."""

    text: str | None
    pos: KeyPos


@dataclass(frozen=True, slots=True, eq=False)
class _EventScan:
    """What the parse step showed: the first alias, the kind of the root and the top-level keys."""

    alias: KeyPos | None
    root: RootKind | None
    root_pos: KeyPos
    keys: tuple[_TopKey, ...]


def as_boolean(value: object) -> bool | None:
    """The truth value Claude Code reads from `value`, or None when it is not boolean-like.

    A boolean-like value is a bool, the integer 0 or 1, or one of yes, no, on, off, true, false, 1
    and 0 as a string in any case (the YAML 1.2 loader leaves `yes` a string, and Claude Code
    accepts it). Anything else, a float or a list or `maybe`, is None.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str) and value.lower() in BOOLEAN_STRINGS:
        return value.lower() in _TRUE_STRINGS
    return None


def prescan_guards(block: str, fm_first_line: int = FM_FIRST_LINE) -> Diagnostic | None:
    """SK-FM-003 `indent_too_deep` or `nesting_too_deep` for the first line that breaks a limit.

    Pure text work: no YAML object is built. Returns None for a block within both limits.
    """
    depth = 0
    for offset, line in enumerate(_lines(block)):
        line_number = fm_first_line + offset
        indent = _line_indent(line)
        if indent > MAX_INDENT:
            return _indent_diagnostic(line_number, indent)
        crossed_at, depth = _flow_depth(line, depth)
        if crossed_at is not None:
            return _nesting_diagnostic(line_number, crossed_at + 1)
    return None


def load_frontmatter(block: str, fm_first_line: int) -> FrontmatterLoad:
    """Load `block` (the lines between the `---` delimiters; the first is file line
    `fm_first_line`). Never raises on content: every failure is one SK-FM-003 diagnostic."""
    guard = prescan_guards(block, fm_first_line)
    if guard is not None:
        return _refused(guard)
    events = _parse_events(block, fm_first_line)
    if isinstance(events, Diagnostic):
        return _refused(events)
    scan = _scan_events(events, fm_first_line)
    if scan.alias is not None:
        return _refused(_alias_diagnostic(scan.alias))
    if scan.root is None:
        return FrontmatterLoad({}, {}, ())
    if scan.root != "mapping":
        return _refused(_not_mapping_diagnostic(scan))
    loaded = _load_value(block, fm_first_line)
    if isinstance(loaded, Diagnostic):
        return _refused(loaded)
    if not isinstance(loaded, Mapping):
        return _refused(_not_mapping_diagnostic(scan))
    mapping, key_pos = _name_keys(loaded, scan.keys)
    return FrontmatterLoad(mapping, key_pos, ())


def _refused(diagnostic: Diagnostic) -> FrontmatterLoad:
    return FrontmatterLoad(None, {}, (diagnostic,))


def _name_keys(
    loaded: Mapping[object, object], keys: Sequence[_TopKey]
) -> tuple[dict[str, object], dict[str, KeyPos]]:
    """The loaded mapping and the key positions, both under one text per key.

    Each loaded key is named by the text its key event was written as, so `true: x` is `true` in
    both and a position is found by the same name the mapping holds. When a merge has reshaped the
    mapping the two cannot be matched up, and a key is named by its loaded value instead.
    """
    if _in_step(loaded, keys):
        names = [_written_as(key, top) for key, top in zip(loaded, keys, strict=True)]
    else:
        names = [_as_text(key) for key in loaded]
    return dict(zip(names, loaded.values(), strict=True)), _positions(names, keys)


def _in_step(loaded: Mapping[object, object], keys: Sequence[_TopKey]) -> bool:
    """Whether the loaded keys are the key events, one for one and in the same order.

    They are unless the library merged a mapping in (`<<`), which adds, drops and moves keys. That
    is checked three ways: the counts, the merge key itself, and every text key against its event.
    """
    if len(loaded) != len(keys) or any(top.text == _MERGE_KEY for top in keys):
        return False
    return all(
        top.text is None or not isinstance(key, str) or key == top.text
        for key, top in zip(loaded, keys, strict=True)
    )


def _written_as(key: object, top: _TopKey) -> str:
    return _as_text(key) if top.text is None else top.text


def _as_text(key: object) -> str:
    return key if isinstance(key, str) else str(key)


def _positions(names: Sequence[str], keys: Sequence[_TopKey]) -> dict[str, KeyPos]:
    """The position of the first key written under each name that the mapping holds."""
    named = frozenset(names)
    positions: dict[str, KeyPos] = {}
    for top in keys:
        if top.text is not None and top.text in named:
            positions.setdefault(top.text, top.pos)
    return positions


# --- the two guards ---------------------------------------------------------------------------


def _lines(block: str) -> list[str]:
    """`block` split into the lines the library numbers: LF, CRLF and a lone CR each end one.

    The marks the library reports, and so every position this module returns, count these and
    nothing else; indexing the text by a mark's line only works when split the same way.
    """
    return _LINE_BREAK_RE.split(block)


def _line_indent(line: str) -> int:
    """The most spaces that open `line`, or open any part of it after a NEL, LS or PS.

    The library's scanner reads those three as line breaks too (a block can start after one) but
    its column does not restart there. Counting the spaces after each of them as an indent is
    literal and cannot fire on prose: a break far along a line adds nothing, only the spaces after
    it do.
    """
    return max(len(part) - len(part.lstrip(" ")) for part in _SCANNER_BREAK_RE.split(line))


def _flow_depth(line: str, depth: int) -> tuple[int | None, int]:
    """The 0-based column of the bracket that took the running depth past the limit (or None) and
    the depth at the end of `line`. A closing bracket never takes the depth below zero."""
    if _BRACKETS.isdisjoint(line):
        return None, depth
    for column, char in enumerate(line):
        if char in _OPENERS:
            depth += 1
            if depth > MAX_FLOW_DEPTH:
                return column, depth
        elif char in _CLOSERS:
            depth = max(0, depth - 1)
    return None, depth


def _indent_diagnostic(line: int, indent: int) -> Diagnostic:
    return Diagnostic(
        RULE_ID,
        "indent_too_deep",
        f"a line is indented by more than {MAX_INDENT} spaces",
        line,
        1,
        data={"limit": MAX_INDENT, "indent": indent},
    )


def _nesting_diagnostic(line: int, col: int) -> Diagnostic:
    return Diagnostic(
        RULE_ID,
        "nesting_too_deep",
        f"flow collections are nested more than {MAX_FLOW_DEPTH} levels deep",
        line,
        col,
        data={"limit": MAX_FLOW_DEPTH},
    )


# --- the parse step and the load --------------------------------------------------------------


@contextmanager
def _library_silenced() -> Iterator[None]:
    """Drop the warnings the library prints while it works.

    It warns, quoting the source text (control characters and all), when an anchor is defined
    twice. Aliases are refused here, so a repeated anchor changes nothing and is not worth a line
    on the terminal.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        yield


def _parse_events(block: str, fm_first_line: int) -> "list[Event] | Diagnostic":
    from ruamel.yaml import YAML

    try:
        with _library_silenced():
            return list(YAML(typ="safe", pure=True).parse(block))
    except Exception as error:  # a third-party parser on hostile text: reported, never raised
        return _diagnose(error, block, fm_first_line)


def _load_value(block: str, fm_first_line: int) -> object | Diagnostic:
    from ruamel.yaml import YAML

    try:
        with _library_silenced():
            loaded: object = YAML(typ="safe", pure=True).load(block)
    except Exception as error:  # a third-party loader on hostile text: reported, never raised
        return _diagnose(error, block, fm_first_line)
    return loaded


def _scan_events(events: "Sequence[Event]", fm_first_line: int) -> _EventScan:
    """Read the events of the first document: the first alias, the root and the top-level keys."""
    from ruamel.yaml.events import (
        AliasEvent,
        DocumentEndEvent,
        MappingEndEvent,
        MappingStartEvent,
        ScalarEvent,
        SequenceEndEvent,
        SequenceStartEvent,
    )

    root: RootKind | None = None
    root_pos = KeyPos(fm_first_line, 1)
    keys: list[_TopKey] = []
    depth = 0
    expecting_key = True
    for event in events:
        if isinstance(event, AliasEvent):
            return _EventScan(_event_pos(event, fm_first_line), root, root_pos, tuple(keys))
        if isinstance(event, DocumentEndEvent):
            break
        if isinstance(event, MappingEndEvent | SequenceEndEvent):
            depth -= 1
            continue
        if not isinstance(event, ScalarEvent | MappingStartEvent | SequenceStartEvent):
            continue
        if depth == 0 and root is None:
            root = _root_kind(event)
            root_pos = _event_pos(event, fm_first_line)
        if depth == 1 and root == "mapping":
            if expecting_key:
                text = str(event.value) if isinstance(event, ScalarEvent) else None
                keys.append(_TopKey(text, _event_pos(event, fm_first_line)))
            expecting_key = not expecting_key
        if isinstance(event, MappingStartEvent | SequenceStartEvent):
            depth += 1
    return _EventScan(None, root, root_pos, tuple(keys))


def _root_kind(event: "Event") -> RootKind:
    from ruamel.yaml.events import MappingStartEvent, SequenceStartEvent

    if isinstance(event, MappingStartEvent):
        return "mapping"
    return "sequence" if isinstance(event, SequenceStartEvent) else "scalar"


def _event_pos(event: "Event", fm_first_line: int) -> KeyPos:
    return _mark_pos(event.start_mark, fm_first_line)


def _mark_pos(mark: _Mark | None, fm_first_line: int) -> KeyPos:
    """The 1-based file position of a 0-based library mark (the block start if it has none)."""
    if mark is None:
        return KeyPos(fm_first_line, 1)
    return KeyPos(fm_first_line + mark.line, mark.column + 1)


# --- turning what went wrong into one diagnostic ----------------------------------------------


def _alias_diagnostic(pos: KeyPos) -> Diagnostic:
    return Diagnostic(
        RULE_ID, "alias", "YAML aliases are not allowed in the frontmatter", pos.line, pos.col
    )


def _not_mapping_diagnostic(scan: _EventScan) -> Diagnostic:
    return Diagnostic(
        RULE_ID,
        "not_mapping",
        "the frontmatter must be a mapping of keys to values",
        scan.root_pos.line,
        scan.root_pos.col,
        data={"root": scan.root or "scalar"},
    )


def _diagnose(error: Exception, block: str, fm_first_line: int) -> Diagnostic:
    """The diagnostic for an exception the library raised, by the class of the exception."""
    from ruamel.yaml.constructor import ConstructorError, DuplicateKeyError
    from ruamel.yaml.error import MarkedYAMLError
    from ruamel.yaml.reader import ReaderError

    start = KeyPos(fm_first_line, 1)
    if isinstance(error, RecursionError):
        return _plain("recursion", "the frontmatter is nested too deeply to be loaded", start)
    if isinstance(error, DuplicateKeyError):
        return _duplicate_key(error, block, fm_first_line)
    if isinstance(error, ConstructorError) and _is_unknown_tag(error):
        pos = _mark_pos(error.problem_mark, fm_first_line)
        return _plain("custom_tag", "custom YAML tags are not allowed in the frontmatter", pos)
    if isinstance(error, MarkedYAMLError):
        return _marked_syntax(error, block, fm_first_line)
    if isinstance(error, ReaderError):
        return _plain(
            "yaml_syntax", _syntax_message(error.reason), _offset_pos(error, block, start)
        )
    kind = type(error).__name__
    return _plain("yaml_syntax", _syntax_message(f"the value could not be built ({kind})"), start)


def _plain(reason: str, message: str, pos: KeyPos) -> Diagnostic:
    return Diagnostic(RULE_ID, reason, message, pos.line, pos.col)


def _syntax_message(problem: str | None) -> str:
    if not problem:
        return _SYNTAX_PREFIX
    return f"{_SYNTAX_PREFIX}: {_cut(problem, MAX_PROBLEM_CHARS)}"


def _redacted(text: str) -> str:
    """`text` with its secrets redacted. It is done before any cut: the redactor knows a secret
    by its whole shape."""
    from yakiire.core.redact_quoted import redact_quoted

    return redact_quoted(text)


def _cut(text: str, limit: int) -> str:
    """`text`, redacted and then cut to `limit` characters, with an ellipsis when still longer."""
    clean = _redacted(text)
    return clean if len(clean) <= limit else clean[:limit] + _ELLIPSIS


def _is_unknown_tag(error: "ConstructorError") -> bool:
    return str(error.problem or "").startswith(_UNKNOWN_TAG_PROBLEM)


def _marked_syntax(error: "MarkedYAMLError", block: str, fm_first_line: int) -> Diagnostic:
    pos = _mark_pos(error.problem_mark, fm_first_line)
    hint = _quote_hint(block, error) if error.problem == _UNQUOTED_COLON_PROBLEM else None
    return Diagnostic(
        RULE_ID, "yaml_syntax", _syntax_message(error.problem), pos.line, pos.col, hint=hint
    )


def _duplicate_key(error: "MarkedYAMLError", block: str, fm_first_line: int) -> Diagnostic:
    pos = _mark_pos(error.problem_mark, fm_first_line)
    key = _key_at(block, error.problem_mark)
    message = (
        f'duplicate key "{key}" in the frontmatter' if key else "duplicate key in the frontmatter"
    )
    data = {"key": key} if key else {}
    return Diagnostic(RULE_ID, "duplicate_key", message, pos.line, pos.col, data=data)


def _key_at(block: str, mark: _Mark | None) -> str:
    """The key that starts at `mark`, as the source spells it, redacted and then cut to
    `MAX_KEY_CHARS`."""
    lines = _lines(block)
    if mark is None or mark.line >= len(lines):
        return ""
    head = lines[mark.line][mark.column :].partition(":")[0]
    return _redacted(head.strip().strip("'\""))[:MAX_KEY_CHARS]


def _offset_pos(error: "ReaderError", block: str, fallback: KeyPos) -> KeyPos:
    """The file position of a reader error, which the library gives as an offset into the text."""
    offset = error.position
    if not isinstance(offset, int) or offset < 0:
        return fallback
    breaks = list(_LINE_BREAK_RE.finditer(block[:offset]))
    line_start = breaks[-1].end() if breaks else 0
    return KeyPos(fallback.line + len(breaks), offset - line_start + 1)


def _quote_hint(block: str, error: "MarkedYAMLError") -> str | None:
    """`quote the value, e.g. key: "value"` for the commonest YAML mistake, built from the line.

    Only when the failing colon is a later one than the key's own, so the value is what holds the
    colon (`description: Use this skill when: the user asks`); a mistake of layout gets no hint.
    """
    lines = _lines(block)
    mark = error.problem_mark
    if mark is None or mark.line >= len(lines):
        return None
    head, colon, tail = lines[mark.line].partition(":")
    key = head.strip()
    value = tail.strip()
    if not colon or len(head) >= mark.column or not value or not _PLAIN_KEY_RE.fullmatch(key):
        return None
    shown = _cut(value, MAX_HINT_VALUE_CHARS).replace("\\", "\\\\").replace('"', '\\"')
    return f'quote the value, e.g. {key}: "{shown}"'
