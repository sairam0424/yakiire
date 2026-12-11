"""The engine every line rule runs on (S12 5.2 steps 3 and 4).

A `LineRule` says which constant of `rules.patterns` a rule reads, what a hit is worth and, for
the injection rules, whether the NFKC shadow copy of each line is read as well. `line_hits` runs
it over a view and returns one finding per line that holds a hit, at the column of the earliest
match, so a line with several matches is reported once and the merge of equal keys has nothing
to merge.

A line of at most `LINE_WINDOW` characters is read whole. A longer one is read in windows that
overlap by `WINDOW_OVERLAP` characters, each as `pattern.search(line, start, end)` so that `^` and
a lookbehind still see the real line and every offset is absolute. A match of 512 characters or
fewer lies whole in one window; a longer one that straddles a window edge and starts before the
next window does is missed (a known gap, which the bounds of the spec's constants keep out of
reach for all but runs of whitespace). The scan of a line stops at the first window whose hit
starts before the next window does, because nothing later can start earlier.

Two constants have no bound on what they match (`WS_PAD_H` and `B64_BLOB`: a run of blanks and a
run of base64 characters), so a window would cut a run of more than about 19,000 characters into
pieces that no longer match. They run on the whole line instead; each is linear (a possessive
quantifier or a plain character class), so the cost is the length of the line. The deadline is
asked before each regex call: once per line, and once per window of a long line.

A rule with `logical` set reads logical lines (`rules.logical`: a command continued with a
backslash or a pipe is one line) instead of physical ones. Everything above then holds for the
joined text (a logical line of more than `LINE_WINDOW` characters is read in windows), the digest
and the excerpt of a finding of that read are those of the joined text, and it is placed at the
physical line and column where its match starts. A line that nothing joins reads exactly as it did
without the flag, which is off by default. A join may only add findings: a logical line of two
physical lines or more is read whole and then each of its physical lines alone, with the same
patterns, windows and deadline. A physical line that holds a hit gives one finding, at the earlier
column of its hit in the joined read (the one at which the match of the joined text starts on that
line) and of its hit alone: the joined hit keeps the line when both start at the same column, so
its digest is the joined text, and a hit of the line alone that starts earlier takes the line, with
a digest of its own line as before the join existed. The joined text drops a trailing backslash with
nothing in its place, so it can glue the last word of a line to the first word of the next and lose
a boundary that a pattern needs, as in a comment or a line of prose that ends in a backslash: the
joined read then skips the first match of that line, or all of them, and the read of the line alone
finds what wave A found.

A rule with `extra_patterns` reads more than one constant: the patterns of all of them are read in
one pass, so the match that starts first places the finding and a line, or a logical line, that
holds a match of each is one finding. Two rules merged by line would give two findings for a
logical line whose matches start on two of its physical lines, with one fingerprint (the digest is
that of the joined text).

Standard library only.
"""

import re
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.security.models import (
    LINE_WINDOW,
    MAX_FINDINGS,
    WINDOW_OVERLAP,
    RawFinding,
    Severity,
)
from yakiire.security.rules.logical import logical_lines
from yakiire.security.rules.patterns import compiled
from yakiire.security.rules.view import FileView, ScanContext, excerpt_at, make_finding
from yakiire.security.text import iter_windows, shadow_line

WHOLE_LINE_PATTERNS: Final = frozenset({"WS_PAD_H", "B64_BLOB"})
_ONE_LINE: Final = (0,)  # a physical line begins at offset 0 of its own text


@dataclass(frozen=True, slots=True)
class LineRule:
    """A rule that reads one constant of `rules.patterns` line by line.

    `pattern` is the constant's name, `note` is added to each finding (it is part of the merge key
    and of the fingerprint), `shadow` makes the rule read the NFKC shadow copy of a line when the
    line itself holds no match, `logical` makes it read logical lines instead of physical ones,
    `extra_patterns` names further constants that the rule reads in the same pass.
    """

    rule_id: str
    pattern: str
    severity: Severity
    confidence: float
    note: str = ""
    shadow: bool = False
    logical: bool = False
    extra_patterns: tuple[str, ...] = ()


def earliest_match(
    ctx: ScanContext, line: str, patterns: Sequence[re.Pattern[str]], *, whole: bool
) -> re.Match[str] | None:
    """The match of any of `patterns` that starts first in `line`, or None.

    A line of `LINE_WINDOW` characters or fewer, or one read `whole`, is one regex call and one
    deadline check; a longer line is read in windows, a check before each. Raises DeadlineExpired.
    """
    if whole or len(line) <= LINE_WINDOW:
        ctx.deadline.check()
        return _leftmost(patterns, line, 0, len(line))
    best: re.Match[str] | None = None
    for start, end in iter_windows(line):
        ctx.deadline.check()
        found = _leftmost(patterns, line, start, end)
        if found is not None and (best is None or found.start() < best.start()):
            best = found
        if best is not None and best.start() < end - WINDOW_OVERLAP:
            return best  # the next window starts at end - WINDOW_OVERLAP: nothing there is earlier
    return best


def _leftmost(
    patterns: Sequence[re.Pattern[str]], line: str, start: int, end: int
) -> re.Match[str] | None:
    best: re.Match[str] | None = None
    for pattern in patterns:
        found = pattern.search(line, start, end)
        if found is not None and (best is None or found.start() < best.start()):
            best = found
    return best


def line_hits(view: FileView, ctx: ScanContext, rule: LineRule) -> tuple[RawFinding, ...]:
    """One finding for each line of `view` that holds a hit of `rule`, at most `MAX_FINDINGS`; for
    a `logical` rule, each physical line that holds a hit of the joined text or of itself.

    Raises DeadlineExpired when the budget of `ctx` is spent.
    """
    patterns = tuple(
        pattern for name in (rule.pattern, *rule.extra_patterns) for pattern in compiled(name)
    )
    whole = rule.pattern in WHOLE_LINE_PATTERNS
    found: list[RawFinding] = []
    for unit in _units(view, logical=rule.logical):
        for hit in _unit_hits(ctx, unit, patterns, whole=whole, shadow=rule.shadow):
            found.append(
                make_finding(
                    view,
                    rule.rule_id,
                    rule.severity,
                    rule.confidence,
                    line=hit.line,
                    col=hit.col,
                    digest_of=hit.digest_of,
                    excerpt=hit.excerpt,
                    note=rule.note,
                )
            )
            if len(found) >= MAX_FINDINGS:
                return tuple(found)
    return tuple(found)


@dataclass(frozen=True, slots=True)
class _Unit:
    """What a rule reads at once: the number of its first physical line, its text, the offsets at
    which its physical lines begin in the text and, when it joins two physical lines or more, those
    lines (a unit of one line has no other way to be read)."""

    first: int
    text: str
    starts: Sequence[int]
    parts: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Hit:
    """A hit placed at a physical line and column (both from 1), with the text whose digest stands
    for it and its excerpt."""

    line: int
    col: int
    digest_of: str
    excerpt: str


def _units(view: FileView, *, logical: bool) -> Iterator[_Unit]:
    """What a rule reads, in order. A physical line is a unit of its own, unless `logical` joins
    it to the lines after it; a joined unit holds its physical lines as well."""
    if logical:
        for unit in logical_lines(view):
            parts = view.lines[unit.first - 1 : unit.last] if unit.last > unit.first else ()
            yield _Unit(unit.first, unit.text, unit.starts, parts)
        return
    for number, line in enumerate(view.lines, start=1):
        yield _Unit(number, line, _ONE_LINE)


def _unit_hits(
    ctx: ScanContext,
    unit: _Unit,
    patterns: Sequence[re.Pattern[str]],
    *,
    whole: bool,
    shadow: bool,
) -> list[_Hit]:
    """The hits of `unit` in the order of the file, one for each physical line at most. A join may
    only add findings: the text of the unit is read first, then each of its physical lines alone
    (the join can glue the word before a line to the first word of that line, and so destroy the
    boundary that a pattern asks for). A line that both reads have a hit on keeps the earlier of the
    two (by column), and the joined one when they start at the same column, which keeps the digest
    that the joined read has always given. The read of the joined text hits the line where its
    match starts: when the glue hides the first match of that line, the read of the line alone
    starts earlier and is the hit that wave A reported."""
    hits: dict[int, _Hit] = {}
    joined = _first_hit(ctx, unit.text, patterns, whole=whole, shadow=shadow)
    if joined is not None:
        number, col = _locate(unit.first, unit.starts, joined[0])
        hits[number] = _Hit(number, col, unit.text, joined[1])
    for index, line in enumerate(unit.parts):
        number = unit.first + index
        alone = _first_hit(ctx, line, patterns, whole=whole, shadow=shadow)
        if alone is None:
            continue
        kept = hits.get(number)
        if kept is None or alone[0] + 1 < kept.col:
            hits[number] = _Hit(number, alone[0] + 1, line, alone[1])
    return [hits[number] for number in sorted(hits)]


def _locate(first: int, starts: Sequence[int], offset: int) -> tuple[int, int]:
    """The physical line (from 1) and the column (from 1) of `offset` in the text of a unit."""
    index = bisect_right(starts, offset) - 1
    return first + index, offset - starts[index] + 1


def _first_hit(
    ctx: ScanContext,
    line: str,
    patterns: Sequence[re.Pattern[str]],
    *,
    whole: bool,
    shadow: bool,
) -> tuple[int, str] | None:
    """(offset, excerpt) of the hit on `line`, or None. The line itself comes first; the shadow
    copy is read only when it differs from the line, its offsets are those of the folded text, so
    its offset is approximate and is kept inside the line."""
    found = earliest_match(ctx, line, patterns, whole=whole)
    if found is not None:
        return found.start(), excerpt_at(line, found.start())
    if not shadow:
        return None
    folded = shadow_line(line)
    if folded == line:
        return None
    found = earliest_match(ctx, folded, patterns, whole=whole)
    if found is None:
        return None
    return min(found.start(), len(line) - 1), excerpt_at(folded, found.start())
