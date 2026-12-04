"""The files a Markdown text names (S01 5.4, SK-REF-001 and SK-REF-002).

A text names a file in two ways. The first is anything `PATH_REF_RE` matches, line by line and
wherever it stands, code included (a command that runs `scripts/check.py` names that file). The
second is the target of a Markdown link, an image or a link definition, outside code. A target that
has a URL scheme or is an absolute path is not a file of the skill and is left out; a fragment and a
query are cut off and the rest is percent-decoded, so `%2e%2e` cannot hide a `..`.

Links are found by a scan of each line, not by a Markdown parser: markdown-it-py needs 10 to 40
seconds for a megabyte of hostile text (measured on `[` repeated, links, tables, emphasis), and a
rule that must finish inside the run budget cannot afford that. The scan takes only the plain
shapes (`](target)`, `](<target>)`, an optional quoted title) and gives up at the first bracket,
parenthesis or space it cannot take, so a line costs a fixed amount however it is fed. It is
conservative where a miss is cheaper than a false error: a link whose text runs over several lines
is not found by it, and a path in it is still found by the first way.

A path the first way finds that goes on as a percent escape (`scripts/a%20b.py`) is the start of a
percent-encoded link target, and the link finds it whole, so the first way leaves it alone. When
both ways find the same place the link wins, because it knows where the path ends. Each reference
has its real line and column, and has been normalised (see `rules.paths`) from the folder of the
file that holds the text.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final
from urllib.parse import unquote

from yakiire.core.lint.rules.common import BodyLine, body_lines, fence_line_ranges
from yakiire.core.lint.rules.paths import Resolved, resolve
from yakiire.core.lint.suppress import _code_spans
from yakiire.core.skillfmt.constants import PATH_REF_RE

_BACKTICK: Final = "`"
_OPENING_BRACKET: Final = "["
_ESCAPED_END: Final = r"(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'))?[ \t]*\)"
# `](target)`: the target is `<...>` or a run of anything but blanks, brackets, angle brackets and
# unbalanced parentheses (one level of balanced parentheses is part of it), then an optional title.
_LINK_RE: Final = re.compile(
    r"(?<!\\)\]\([ \t]*(?:<(?P<angle>[^<>\n]*)>"
    r"|(?P<plain>(?:[^\s()<>\[\]]|\([^\s()<>\[\]]*\))+))" + _ESCAPED_END
)
# `[label]: target`, at most three spaces in.
_DEFINITION_RE: Final = re.compile(
    r"^ {0,3}\[(?:[^\]\\]|\\.)+\]:[ \t]*(?:<(?P<angle>[^<>\n]*)>|(?P<plain>\S+))"
)
_SCHEME_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")
_PERCENT_ESCAPE_RE: Final = re.compile(r"%[0-9A-Fa-f]{2}")
_FRAGMENT_OR_QUERY_RE: Final = re.compile(r"[#?]")
_ABSOLUTE: Final = "/"


@dataclass(frozen=True, slots=True)
class Reference:
    """A file named by a text: where (`line`, `col`, both 1-based), the path as it is written
    (`written`, a link target decoded) and where it leads (`resolved`)."""

    line: int
    col: int
    written: str
    resolved: Resolved


def references(text: str, first_line: int, *, base: str = "") -> Iterator[Reference]:
    """The files `text` names, in the order of the text; its first line is line `first_line` of
    the file. `base` is the folder of the file that holds the text, below the skill folder: a link
    is taken from it, a path found by `PATH_REF_RE` from the skill folder."""
    fenced = {
        number
        for start, end in fence_line_ranges(text, first_line)
        for number in range(start, end + 1)
    }
    for line in body_lines(text, first_line):
        yield from _of_line(line, base, in_fence=line.line in fenced)


def _of_line(line: BodyLine, base: str, *, in_fence: bool) -> list[Reference]:
    found = list(_paths(line))
    if not in_fence:
        found.extend(_links(line, base))
    if len(found) < 2:
        return found
    by_column = {item.col: item for item in found}  # a link, which comes later, wins its place
    return [by_column[col] for col in sorted(by_column)]


# --- the two ways ----------------------------------------------------------------------------


def _paths(line: BodyLine) -> Iterator[Reference]:
    for match in PATH_REF_RE.finditer(line.text):
        if _PERCENT_ESCAPE_RE.match(line.text, match.end()) is not None:
            continue
        written = match.group()
        yield Reference(line.line, match.start() + 1, written, resolve(written))


def _links(line: BodyLine, base: str) -> Iterator[Reference]:
    text = line.text
    spans = _code_spans(text) if _BACKTICK in text else []
    for match in _LINK_RE.finditer(text):
        if _is_link(text, match.start(), spans):
            yield from _reference(line, match, base)
    definition = _DEFINITION_RE.match(text)
    if definition is not None:
        yield from _reference(line, definition, base)


def _is_link(text: str, start: int, spans: list[tuple[int, int]]) -> bool:
    """Whether the `](` at `start` closes a link text opened earlier on the line, outside code."""
    if text.find(_OPENING_BRACKET, 0, start) == -1:
        return False
    return not any(begin <= start < end for begin, end in spans)


def _reference(line: BodyLine, match: re.Match[str], base: str) -> Iterator[Reference]:
    group = "angle" if match.group("angle") is not None else "plain"
    target = _file_of(match.group(group))
    if target is not None:
        yield Reference(line.line, match.start(group) + 1, target, resolve(target, base))


def _file_of(target: str) -> str | None:
    """The file a link target names, decoded, or None when it names no file of the skill."""
    if target.startswith(_ABSOLUTE) or _SCHEME_RE.match(target) is not None:
        return None
    path = unquote(_FRAGMENT_OR_QUERY_RE.split(target, maxsplit=1)[0])
    return path if path.strip() else None
