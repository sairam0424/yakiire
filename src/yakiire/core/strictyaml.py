"""A YAML mapping read from a file nobody has vetted, without trusting it (D-S01-13, OD12).

This is the neutral leaf under the `config.yaml` loader. It holds the same guards as the skill
frontmatter loader, copied here on purpose so that nothing which reads a configuration has to
import the skill format (and through it the YAML library) from a layer that must stay clear of it.

The text is hostile, so nothing reaches the YAML library until two cheap checks on the text alone
have passed. A line indented by more than 64 spaces, or a running depth of `[` and `{` above 32,
is refused as `indent_too_deep` or `nesting_too_deep`. The scan is literal: it counts every
bracket, quoted or not, because a quote-aware scan can be fooled by one apostrophe, and it never
counts below zero. A few unbalanced brackets in prose are a false alarm, which is the price of not
letting a 64 KiB `[[[[` payload reach a loader that needed 2.8 s and then ran out of stack.

Lines are the library's: LF, CRLF and a lone CR each end one, and a position is counted by them.
The library's scanner also reads NEL, LS and PS as line breaks without restarting its column, so
the indent scan counts the spaces after one of those too. A chain of keys joined by them with no
space at all cannot be seen by a text scan; it is size-capped by the caller and ends as the
`recursion` problem in about a second, a known limit and not a hang.

Then the library's parse step runs alone. It yields events and expands nothing, so an alias (the
only way to build a billion-string bomb) is found there and refused before `load`, and so is a
merge key (`<<`, which silently adds, drops and moves keys). An anchor that nothing refers to is
harmless and passes. Only then does `load` run, with the safe loader: no tag builds an object, a
duplicate key is an error, `yes` and `on` stay strings. Every top-level key must be text (`true:`,
`1:` and `? [a, b]` are refused); keys deeper down are left as the library read them, and the
schema that sits on this reader checks the ones it knows.

Whatever the library raises (it raises `ValueError`, `KeyError` and `TypeError` as well as its own
errors, and `RecursionError` under stack pressure) comes back as a problem, never as an exception.
A problem carries a short reason code, a 1-based line and column of the text, and one fixed
message per reason: never the library's own text and never a piece of the source, which the
library quotes. An empty or comment-only text is an empty mapping; a root that is not a mapping is
`not_mapping`. The caller caps the size of the text. ruamel.yaml is imported inside the functions
that use it, so importing this module costs nothing until a text has to be parsed.
"""

import re
import warnings
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal, Protocol

if TYPE_CHECKING:
    from ruamel.yaml.constructor import ConstructorError
    from ruamel.yaml.events import Event
    from ruamel.yaml.reader import ReaderError

MAX_INDENT: Final = 64  # D-S01-13: a line indented by more spaces than this is refused
MAX_FLOW_DEPTH: Final = 32  # D-S01-13: `[` and `{` nested deeper than this are refused

type Reason = Literal[
    "indent_too_deep",
    "nesting_too_deep",
    "alias",
    "merge_key",
    "custom_tag",
    "duplicate_key",
    "not_mapping",
    "non_text_key",
    "yaml_syntax",
    "recursion",
]
type RootKind = Literal["mapping", "sequence", "scalar"]

_MESSAGES: Final[Mapping[Reason, str]] = MappingProxyType(
    {
        "indent_too_deep": f"a line is indented by more than {MAX_INDENT} spaces",
        "nesting_too_deep": f"flow collections are nested more than {MAX_FLOW_DEPTH} levels deep",
        "alias": "YAML aliases are not allowed",
        "merge_key": "YAML merge keys are not allowed",
        "custom_tag": "custom YAML tags are not allowed",
        "duplicate_key": "a key appears twice in one mapping",
        "not_mapping": "the file must be a mapping of keys to values",
        "non_text_key": "a top-level key must be text",
        "yaml_syntax": "YAML syntax error",
        "recursion": "the YAML is nested too deeply to be loaded",
    }
)

_OPENERS: Final = frozenset("[{")
_CLOSERS: Final = frozenset("]}")
_BRACKETS: Final = _OPENERS | _CLOSERS
_UNKNOWN_TAG_PROBLEM: Final = "could not determine a constructor for the tag"
_MERGE_KEY: Final = "<<"  # the one plain key the library reads as "merge these keys in"
_MERGE_TAG: Final = "tag:yaml.org,2002:merge"
_LINE_BREAKS: Final = re.compile(r"\r\n|[\r\n]")  # what the library numbers lines and columns by
_SCANNER_BREAKS: Final = re.compile(r"[\x85\u2028\u2029]")  # more breaks, for its scanner only


class _Mark(Protocol):
    """The part of a library position mark this module reads: 0-based line and column."""

    line: int
    column: int


@dataclass(frozen=True, slots=True)
class Problem:
    """Why a text was refused: a `Reason`, the fixed message of that reason, and where.

    `line` and `col` are 1-based positions in the text (1:1 when the library gave none).
    """

    reason: Reason
    message: str
    line: int
    col: int


@dataclass(frozen=True, slots=True, eq=False)
class MappingLoad:
    """What `load_mapping` found: the mapping or the problem, never both and never neither.

    `mapping` is read-only all the way down (an empty mapping for an empty text); it is None when
    `problem` says why nothing could be loaded. A mapping given to the constructor is copied and
    frozen, so a caller that keeps its own dict cannot change a load afterwards.
    """

    mapping: Mapping[str, object] | None
    problem: Problem | None

    def __post_init__(self) -> None:
        if self.mapping is not None:
            object.__setattr__(self, "mapping", freeze_mapping(self.mapping))


@dataclass(frozen=True, slots=True)
class _Pos:
    line: int
    col: int


@dataclass(frozen=True, slots=True)
class _EventScan:
    """What the parse step showed: the first alias, the first merge key, the kind of the root and
    where each top-level key starts (in document order)."""

    alias: _Pos | None
    merge: _Pos | None
    root: RootKind | None
    root_pos: _Pos
    keys: tuple[_Pos, ...]


def load_mapping(text: str) -> MappingLoad:
    """Load `text` as a YAML mapping. Never raises on content: every refusal is one `Problem`."""
    guard = _prescan(text)
    if guard is not None:
        return _refused(guard)
    events = _parse_events(text)
    if isinstance(events, Problem):
        return _refused(events)
    scan = _scan_events(events)
    refusal = _refusal_before_load(scan)
    if refusal is not None:
        return _refused(refusal)
    if scan.root is None:
        return MappingLoad({}, None)
    loaded = _load_value(text)
    if isinstance(loaded, Problem):
        return _refused(loaded)
    return _with_text_keys(loaded, scan)


def _refused(problem: Problem) -> MappingLoad:
    return MappingLoad(None, problem)


def _problem(reason: Reason, pos: _Pos) -> Problem:
    return Problem(reason, _MESSAGES[reason], pos.line, pos.col)


def _refusal_before_load(scan: _EventScan) -> Problem | None:
    """What the events alone settle: an alias first (it is the one that can blow up a load), then a
    root that is not a mapping, then a merge key."""
    if scan.alias is not None:
        return _problem("alias", scan.alias)
    if scan.root is not None and scan.root != "mapping":
        return _problem("not_mapping", scan.root_pos)
    if scan.merge is not None:
        return _problem("merge_key", scan.merge)
    return None


def _with_text_keys(loaded: object, scan: _EventScan) -> MappingLoad:
    """The loaded mapping, once every top-level key is known to be text."""
    # A root such as `!!set {a}` reads as a mapping to the parser and is a set once loaded.
    if not isinstance(loaded, Mapping):
        return _refused(_problem("not_mapping", scan.root_pos))
    mapping: dict[str, object] = {}
    for index, (key, value) in enumerate(loaded.items()):
        if not isinstance(key, str):
            return _refused(_problem("non_text_key", _key_pos(scan, index)))
        mapping[key] = value
    return MappingLoad(mapping, None)


def _key_pos(scan: _EventScan, index: int) -> _Pos:
    """Where the `index`-th top-level key starts (the root's start should the counts differ)."""
    return scan.keys[index] if index < len(scan.keys) else scan.root_pos


def freeze_mapping(mapping: Mapping[str, object]) -> Mapping[str, object]:
    """A read-only copy of `mapping`, frozen all the way down (see `_freeze`).

    What a `MappingLoad` and the settings schema freeze their mappings with, so that a mapping
    handed over by a caller who keeps their own dict cannot be changed through it afterwards.
    """
    return MappingProxyType({key: _freeze(value) for key, value in mapping.items()})


def _freeze(value: object) -> object:
    """A read-only copy of `value`: mappings as `MappingProxyType`, lists and tuples as tuples,
    sets as frozensets, anything else (strings, numbers, dates, bytes) as it is. The input cannot
    refer to itself: aliases are refused before anything is loaded."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, set | frozenset):
        return frozenset(_freeze(item) for item in value)
    return value


# --- the two guards ---------------------------------------------------------------------------


def _prescan(text: str) -> Problem | None:
    """`indent_too_deep` or `nesting_too_deep` for the first line that breaks a limit.

    Pure text work: no YAML object is built. Returns None for a text within both limits.
    """
    depth = 0
    for number, line in enumerate(_lines(text), start=1):
        if _line_indent(line) > MAX_INDENT:
            return _problem("indent_too_deep", _Pos(number, 1))
        crossed_at, depth = _flow_depth(line, depth)
        if crossed_at is not None:
            return _problem("nesting_too_deep", _Pos(number, crossed_at + 1))
    return None


def _lines(text: str) -> list[str]:
    """`text` split into the lines the library numbers: LF, CRLF and a lone CR each end one.

    The marks the library reports, and so every position this module returns, count these and
    nothing else.
    """
    return _LINE_BREAKS.split(text)


def _line_indent(line: str) -> int:
    """The most spaces that open `line`, or open any part of it after a NEL, LS or PS.

    The library's scanner reads those three as line breaks too (a block can start after one) but
    its column does not restart there. Counting the spaces after each of them as an indent is
    literal and cannot fire on prose: a break far along a line adds nothing, only the spaces after
    it do.
    """
    return max(len(part) - len(part.lstrip(" ")) for part in _SCANNER_BREAKS.split(line))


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


def _parse_events(text: str) -> "list[Event] | Problem":
    from ruamel.yaml import YAML

    try:
        with _library_silenced():
            return list(YAML(typ="safe", pure=True).parse(text))
    except Exception as error:  # a third-party parser on hostile text: reported, never raised
        return _diagnose(error, text)


def _load_value(text: str) -> object | Problem:
    from ruamel.yaml import YAML

    try:
        with _library_silenced():
            loaded: object = YAML(typ="safe", pure=True).load(text)
    except Exception as error:  # a third-party loader on hostile text: reported, never raised
        return _diagnose(error, text)
    return loaded


def _scan_events(events: "Sequence[Event]") -> _EventScan:
    """Read the events: the first alias, the first merge key, the root and the top-level keys.

    `frames` holds one entry per open collection: None for a list, else whether the next node of
    that mapping is a key (a mapping alternates key and value, and a nested collection counts as
    one node).
    """
    from ruamel.yaml.events import (
        AliasEvent,
        MappingEndEvent,
        MappingStartEvent,
        ScalarEvent,
        SequenceEndEvent,
        SequenceStartEvent,
    )

    root: RootKind | None = None
    root_pos = _Pos(1, 1)
    merge: _Pos | None = None
    keys: list[_Pos] = []
    frames: list[bool | None] = []
    for event in events:
        if isinstance(event, AliasEvent):
            return _EventScan(_event_pos(event), merge, root, root_pos, tuple(keys))
        if isinstance(event, MappingEndEvent | SequenceEndEvent):
            frames.pop()
            continue
        if not isinstance(event, ScalarEvent | MappingStartEvent | SequenceStartEvent):
            continue
        pos = _event_pos(event)
        if not frames and root is None:
            root, root_pos = _root_kind(event), pos
        if frames and frames[-1] is True:
            if len(frames) == 1:
                keys.append(pos)
            if merge is None and _is_merge_key(event):
                merge = pos
        if frames and frames[-1] is not None:
            frames[-1] = not frames[-1]
        if isinstance(event, MappingStartEvent):
            frames.append(True)
        elif isinstance(event, SequenceStartEvent):
            frames.append(None)
    return _EventScan(None, merge, root, root_pos, tuple(keys))


def _root_kind(event: "Event") -> RootKind:
    from ruamel.yaml.events import MappingStartEvent, SequenceStartEvent

    if isinstance(event, MappingStartEvent):
        return "mapping"
    return "sequence" if isinstance(event, SequenceStartEvent) else "scalar"


def _is_merge_key(event: "Event") -> bool:
    """Whether the key `event` is the library's merge key: a plain `<<`, or any text under the
    merge tag. A quoted `"<<"` is an ordinary text key."""
    from ruamel.yaml.events import ScalarEvent

    if not isinstance(event, ScalarEvent):
        return False
    return event.tag == _MERGE_TAG or (event.style is None and event.value == _MERGE_KEY)


def _event_pos(event: "Event") -> _Pos:
    return _mark_pos(event.start_mark)


def _mark_pos(mark: _Mark | None) -> _Pos:
    """The 1-based position of a 0-based library mark (the start of the text if it has none)."""
    if mark is None:
        return _Pos(1, 1)
    return _Pos(1 + mark.line, mark.column + 1)


# --- turning what went wrong into one problem -------------------------------------------------


def _diagnose(error: Exception, text: str) -> Problem:
    """The problem for an exception the library raised, by the class of the exception."""
    from ruamel.yaml.constructor import ConstructorError, DuplicateKeyError
    from ruamel.yaml.error import MarkedYAMLError
    from ruamel.yaml.reader import ReaderError

    if isinstance(error, RecursionError):
        return _problem("recursion", _Pos(1, 1))
    if isinstance(error, DuplicateKeyError):
        return _problem("duplicate_key", _mark_pos(error.problem_mark))
    if isinstance(error, ConstructorError) and _is_unknown_tag(error):
        return _problem("custom_tag", _mark_pos(error.problem_mark))
    if isinstance(error, MarkedYAMLError):
        return _problem("yaml_syntax", _mark_pos(error.problem_mark))
    if isinstance(error, ReaderError):
        return _problem("yaml_syntax", _offset_pos(error, text))
    return _problem("yaml_syntax", _Pos(1, 1))


def _is_unknown_tag(error: "ConstructorError") -> bool:
    return str(error.problem or "").startswith(_UNKNOWN_TAG_PROBLEM)


def _offset_pos(error: "ReaderError", text: str) -> _Pos:
    """The position of a reader error, which the library gives as an offset into the text."""
    offset = error.position
    if not isinstance(offset, int) or offset < 0:
        return _Pos(1, 1)
    breaks = list(_LINE_BREAKS.finditer(text[:offset]))
    line_start = breaks[-1].end() if breaks else 0
    return _Pos(1 + len(breaks), offset - line_start + 1)
