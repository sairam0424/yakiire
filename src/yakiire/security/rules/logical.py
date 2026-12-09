"""Logical lines: the physical lines that the shell reads as one command (B1 step 13).

The line engine reads one physical line at a time, so a download that is continued over several
lines (`curl URL \\` then `| bash`) is not seen whole. A rule that sets `LineRule.logical` reads
the logical lines of a view instead. `logical_lines` makes them from the lines of the view by
three rules, each decided between two neighbouring physical lines (the shell grammar is the
source: POSIX 2.2.1 removes a backslash and line feed before the input is cut into tokens, and
2.9.2 lets a line feed follow a `|`):

- J1: a line that ends in an odd number of backslashes joins the next line, the last backslash
  and the line feed removed; on every surface.
- J2: a line whose last non-blank character is a single `|` (not `||`) joins the next line with
  one space, on the code surface, and on any other surface only when the next line starts with
  a launcher or a runner word (`sudo`, `env`, a shell, `python`, `node`, `perl`, `ruby`, `php`;
  with a path in front, in any letter case).
- J3: a line whose first non-blank character is a single `|` joins the previous physical line
  with one space, unless that line is blank, starts with `#` or starts with `|` too, or the line
  itself also ends with `|`: a Markdown table row never joins. A leading-pipe line with no such
  predecessor stands alone.

A join stops once the lines taken span `JOIN_CAP` characters (their line feeds counted), so that
no logical line holds more than 80,000 characters of the file plus the one line that crosses the
cap, however a hostile file is built, and the work is the length of the file. A line is in exactly
one logical line; a blank or comment line after a trailing pipe ends the join (the grammar would
read on).

Blanks are the space and the tab, as in the regexes of `rules.patterns`. The text of a logical
line is what the shell would tokenise; `starts` gives the offset in it at which each physical
line begins, so a match is placed at the physical line and column where it starts. The module is
pure and standard library only; importing it compiles nothing (the two patterns are built
on first use); the words of J2 are the runner and launcher names of
`rules.patterns` (EXEC_001), kept here so that the patterns stay as the spec has them.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from typing import Final

from yakiire.security.models import LINE_WINDOW
from yakiire.security.rules.view import FileView

JOIN_CAP: Final = 4 * LINE_WINDOW  # characters of the file that one logical line may span

_CODE_SURFACE: Final = "code"
_BLANKS: Final = " \t"
_BACKSLASH: Final = "\\"
_PIPE: Final = "|"
_OR: Final = "||"
_COMMENT: Final = "#"
_SEPARATOR: Final = " "
# the first character of a predecessor that a leading pipe never joins: none (a blank line), the
# start of a comment, the start of another table row
_NO_PREDECESSOR: Final = frozenset({"", _COMMENT, _PIPE})

_LEADING_PIPE: Final = r"[ \t]*+\|(?!\|)"
_RUNNER_START: Final = (
    r"[ \t]*+(?:[\w.~${}-]*+/)*+"
    r"(?:sudo|env|(?:ba|z|da|k)?sh|python[0-9]*|node|perl|ruby|php)(?![\w-])"
)


@dataclass(frozen=True, slots=True)
class LogicalLine:
    """One or more physical lines read as one. `first` and `last` are their line numbers (from 1),
    `text` is the joined text and `starts[i]` is the offset in `text` at which physical line
    `first + i` begins."""

    first: int
    last: int
    text: str
    starts: tuple[int, ...]


def logical_lines(view: FileView) -> Iterator[LogicalLine]:
    """The logical lines of `view`, in order; every physical line is in exactly one of them."""
    lines = view.lines
    code = view.surface == _CODE_SURFACE
    index = 0
    while index < len(lines):
        unit = _take(lines, index, code)
        yield unit
        index = unit.last


def _take(lines: tuple[str, ...], start: int, code: bool) -> LogicalLine:
    """The logical line that begins at `lines[start]`, as far as the rules join."""
    pieces: list[str] = []
    starts: list[int] = []
    length = 0  # characters of the joined text so far
    spanned = 0  # characters of the file taken so far, line feeds included
    index = start
    while True:
        line = lines[index]
        spanned += len(line) + 1
        starts.append(length)
        may_join = spanned < JOIN_CAP and index + 1 < len(lines)
        head = _head(line, lines[index + 1], code) if may_join else None
        if head is None:
            pieces.append(line)
            return LogicalLine(start + 1, index + 1, "".join(pieces), tuple(starts))
        pieces.append(head)
        length += len(head)
        index += 1


@cache
def _leading_pipe() -> re.Pattern[str]:
    return re.compile(_LEADING_PIPE)


@cache
def _runner_start() -> re.Pattern[str]:
    return re.compile(_RUNNER_START, re.IGNORECASE)


def _head(line: str, following: str, code: bool) -> str | None:
    """What `line` gives to its logical line when `following` is joined to it, or None when it is
    not: the line without its last backslash (J1), or the line and one space (J2 and J3)."""
    if _ends_in_odd_backslashes(line):
        return line[:-1]
    if _pipe_after(line, following, code) or _pipe_before(line, following):
        return line + _SEPARATOR
    return None


def _ends_in_odd_backslashes(line: str) -> bool:
    if not line.endswith(_BACKSLASH):
        return False
    return (len(line) - len(line.rstrip(_BACKSLASH))) % 2 == 1


def _pipe_after(line: str, following: str, code: bool) -> bool:
    """J2: `line` ends in a single pipe and `following` may be what it pipes into."""
    body = line.rstrip(_BLANKS)
    if not body.endswith(_PIPE) or body.endswith(_OR):
        return False
    return code or _runner_start().match(following) is not None


def _pipe_before(line: str, following: str) -> bool:
    """J3: `following` starts with a single pipe, `line` is a line it may continue and it is not
    a table row."""
    if _leading_pipe().match(following) is None:
        return False
    if _first_char(line) in _NO_PREDECESSOR:
        return False
    return not following.rstrip(_BLANKS).endswith(_PIPE)


def _first_char(line: str) -> str:
    """The first character of `line` that is not a blank; empty for a blank line."""
    return line.lstrip(_BLANKS)[:1]
