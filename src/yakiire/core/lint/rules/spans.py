"""The inline code of one line, as CommonMark reads it (S01 4.2).

A run of n backticks opens a code span that the next run of exactly n backticks closes; the span
runs from the start of the first run to the end of the second. A run with no partner of its width is
plain text, and a run of another width inside a span is part of it. The runs are paired in one pass
from the right, so a line of nothing but backticks costs no more than any other.

`lint.suppress` reads the same spans to find a suppression comment that sits in code. It cannot be
imported here: it imports `rules.common`, which loads this package, so a rule module that
imported it would fail when `suppress` is the first module loaded. A test compares the two on
random lines, so they cannot drift apart.
"""

import re
from collections.abc import Sequence
from typing import Final

_BACKTICK_RUN: Final = re.compile(r"`+")

type Span = tuple[int, int]


def code_spans(text: str) -> list[Span]:
    """The `(start, end)` of each inline code span of `text`, backticks included."""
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


def inside_code(spans: Sequence[Span], position: int) -> bool:
    """Whether the character at `position` is part of one of `spans` (a span includes the
    backticks that open and close it)."""
    return any(start <= position < end for start, end in spans)


def _next_run_of_same_width(runs: Sequence[Span]) -> list[int | None]:
    partner: list[int | None] = [None] * len(runs)
    latest: dict[int, int] = {}
    for index in range(len(runs) - 1, -1, -1):
        width = runs[index][1] - runs[index][0]
        partner[index] = latest.get(width)
        latest[width] = index
    return partner
