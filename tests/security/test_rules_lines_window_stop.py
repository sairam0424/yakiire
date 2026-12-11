"""Where `earliest_match` stops reading a long line (the deadline is asked once for each window).

A line of more than `LINE_WINDOW` characters is read in windows, and the scan stops at the first
window whose hit starts before the next window does (`end - WINDOW_OVERLAP`), because nothing
there can start earlier. A hit that starts exactly where the next window starts does not stop it:
that window is read as well, so the line costs two checks of the deadline and not one.
"""

import re
from typing import Final

from tests.security.rule_helpers import StepClock, make_ctx
from yakiire.security.models import LINE_WINDOW, WINDOW_OVERLAP
from yakiire.security.rules.lines import earliest_match

CLOCK_READS_AT_START: Final = 1  # the deadline reads the clock once when it is made
NEXT_WINDOW_AT: Final = (
    LINE_WINDOW - WINDOW_OVERLAP
)  # where the second window of a long line starts
TAIL: Final = WINDOW_OVERLAP + 300  # characters after the hit, so that the line needs two windows
HIT: Final = re.compile("x")


def hit_at(offset: int) -> tuple[int | None, int]:
    """(start of the match, checks of the deadline) of a read of a line of two windows that holds
    one `x`, at `offset`."""
    line = "." * offset + "x" + "." * (NEXT_WINDOW_AT + TAIL - offset)
    clock = StepClock(0.0)
    found = earliest_match(make_ctx(clock=clock), line, (HIT,), whole=False)
    return (None if found is None else found.start()), clock.reads - CLOCK_READS_AT_START


def test_the_line_of_the_cases_has_two_windows() -> None:
    line = "." * (NEXT_WINDOW_AT + 1 + TAIL)
    assert len(line) > LINE_WINDOW
    assert len(line) - NEXT_WINDOW_AT <= LINE_WINDOW  # the second window reaches the end of it


def test_a_hit_that_starts_where_the_next_window_starts_does_not_end_the_scan() -> None:
    assert hit_at(NEXT_WINDOW_AT) == (NEXT_WINDOW_AT, 2)


def test_a_hit_that_starts_before_where_the_next_window_starts_ends_the_scan() -> None:
    assert hit_at(NEXT_WINDOW_AT - 1) == (NEXT_WINDOW_AT - 1, 1)


def test_a_hit_that_starts_after_where_the_next_window_starts_reads_the_next_window() -> None:
    assert hit_at(NEXT_WINDOW_AT + 1) == (NEXT_WINDOW_AT + 1, 2)
