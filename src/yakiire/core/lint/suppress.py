"""Suppression comments (S01 4.2, 5.5 step 10, D-S01-12): finding them and applying them.

`<!-- yakiire:ignore SK-WF-002 reason="..." -->` silences one rule on one `warn` finding. The body
is read line by line, outside fenced code and inline code, and a line over the regex limit is not
read. A line that holds the marker `yakiire:ignore` without being a comment of the grammar
(`IGNORE_RE`) is malformed; SK-CFG-001 reports it and it suppresses nothing.

Where the comment must sit depends on the finding. A finding with a `span` (a step) is suppressed by
a comment inside those lines; any other finding in the body by a comment on its own line. A finding
that no body comment can sit next to is file-scoped, and any comment of its rule in the body
suppresses it: one in the frontmatter (a comment cannot sit inside the YAML block) or at 1:1 (an
absence finding), one in another file, and every SK-WF-003 finding. An error is never suppressed,
an info needs none, and at tier always-on nothing is suppressed.
"""

import dataclasses
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.lint.models import Finding
from yakiire.core.lint.rules.common import body_lines, fence_line_ranges
from yakiire.core.skillfmt.constants import IGNORE_RE, Tier

MARKER: Final = "yakiire:ignore"
FILE_SCOPED_RULES: Final = frozenset({"SK-WF-003"})
_BACKTICK_RUN: Final = re.compile(r"`+")

type Span = tuple[int, int]


@dataclass(frozen=True, slots=True)
class IgnoreComment:
    """A comment of the grammar: the rule it silences, its reason and where it starts."""

    rule_id: str
    reason: str
    line: int
    col: int


@dataclass(frozen=True, slots=True)
class MalformedIgnore:
    """A `yakiire:ignore` marker that is not part of a comment of the grammar."""

    line: int
    col: int


# --- finding the comments ----------------------------------------------------------------------


def find_ignores(
    body: str, first_line: int
) -> tuple[tuple[IgnoreComment, ...], tuple[MalformedIgnore, ...]]:
    """The comments and the malformed markers of `body`, whose first line is `first_line`."""
    fenced = {
        number
        for start, end in fence_line_ranges(body, first_line)
        for number in range(start, end + 1)
    }
    comments: list[IgnoreComment] = []
    malformed: list[MalformedIgnore] = []
    for item in body_lines(body, first_line):
        if item.line in fenced or MARKER not in item.text:
            continue
        found, broken = _scan_line(item.text, item.line)
        comments.extend(found)
        malformed.extend(broken)
    return tuple(comments), tuple(malformed)


def _scan_line(text: str, line: int) -> tuple[list[IgnoreComment], list[MalformedIgnore]]:
    code = _code_spans(text)
    matches = [match for match in IGNORE_RE.finditer(text) if not _inside(match.start(), code)]
    comments = [
        IgnoreComment(match.group(1), match.group(2), line, match.start() + 1) for match in matches
    ]
    covered = [match.span() for match in matches]
    broken = [
        MalformedIgnore(line, position + 1)
        for position in _marker_positions(text)
        if not _inside(position, code) and not _inside(position, covered)
    ]
    return comments, broken


def _marker_positions(text: str) -> Iterable[int]:
    position = text.find(MARKER)
    while position != -1:
        yield position
        position = text.find(MARKER, position + len(MARKER))


def _inside(position: int, spans: Sequence[Span]) -> bool:
    return any(start <= position < end for start, end in spans)


def _code_spans(text: str) -> list[Span]:
    """The inline code spans of one line: a run of n backticks closes at the next run of exactly
    n; a run with no such partner is plain text."""
    runs = [match.span() for match in _BACKTICK_RUN.finditer(text)]
    partner = _next_run_of_same_width(runs)
    spans: list[Span] = []
    index = 0
    while index < len(runs):
        closing = partner[index]
        if closing is None:
            index += 1
            continue
        spans.append((runs[index][0], runs[closing][1]))
        index = closing + 1
    return spans


def _next_run_of_same_width(runs: Sequence[Span]) -> list[int | None]:
    partner: list[int | None] = [None] * len(runs)
    latest: dict[int, int] = {}
    for index in range(len(runs) - 1, -1, -1):
        width = runs[index][1] - runs[index][0]
        partner[index] = latest.get(width)
        latest[width] = index
    return partner


# --- applying them -----------------------------------------------------------------------------


def apply_suppression(
    findings: Sequence[Finding],
    ignores: Sequence[IgnoreComment],
    *,
    tier: Tier,
    fm_last_line: int | None,
    skill_file: str,
) -> tuple[Finding, ...]:
    """`findings` with `suppressed` set on the warn findings a comment covers.

    `fm_last_line` is the last line of the frontmatter block (None without one) and `skill_file`
    the name of the file the comments were read from. A finding that stays is the same object.
    """
    if tier == "always-on" or not ignores:
        return tuple(findings)
    lines_by_rule: dict[str, list[int]] = {}
    for comment in ignores:
        lines_by_rule.setdefault(comment.rule_id, []).append(comment.line)
    return tuple(
        _applied(item, lines_by_rule.get(item.rule_id, []), fm_last_line, skill_file)
        for item in findings
    )


def _applied(
    item: Finding, comment_lines: list[int], fm_last_line: int | None, skill_file: str
) -> Finding:
    if item.severity != "warn" or not comment_lines:
        return item
    if _is_file_scoped(item, fm_last_line, skill_file) or _is_covered(item, comment_lines):
        return dataclasses.replace(item, suppressed=True)
    return item


def _is_file_scoped(item: Finding, fm_last_line: int | None, skill_file: str) -> bool:
    if item.file != skill_file or item.rule_id in FILE_SCOPED_RULES:
        return True
    if item.line == 1 and item.col == 1:
        return True
    return fm_last_line is not None and item.line <= fm_last_line


def _is_covered(item: Finding, comment_lines: list[int]) -> bool:
    if item.span is None:
        return item.line in comment_lines
    start, end = item.span
    return any(start <= line <= end for line in comment_lines)
