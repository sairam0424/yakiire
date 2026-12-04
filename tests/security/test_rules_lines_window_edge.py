"""How `earliest_match` combines the windows of a long line when a later window finds nothing.

A line of more than `LINE_WINDOW` characters is read in windows that overlap by `WINDOW_OVERLAP`.
A match that starts in the overlap of the first window does not end the scan, because a later
window might hold an earlier one; if that window finds nothing, the match of the window before is
the answer. A pattern that ends in `$` makes the case: the first window ends where the line is cut,
so `x$` matches the last `x` it holds (which starts in the overlap), and the second window, which
sees the characters after it, does not. The window that finds nothing must keep the earlier match,
not fail on it.
"""

import re

from tests.security.rule_helpers import make_ctx
from yakiire.security.models import LINE_WINDOW, WINDOW_OVERLAP
from yakiire.security.rules.lines import earliest_match

TAIL = 300  # characters after the cut, so the line needs a second window that ends at its end


def test_a_window_that_finds_nothing_keeps_the_match_of_the_window_before() -> None:
    line = "." * (LINE_WINDOW - 1) + "x" + "." * TAIL
    found = earliest_match(make_ctx(), line, (re.compile(r"x$"),), whole=False)
    assert found is not None
    assert found.start() == LINE_WINDOW - 1
    assert found.start() >= LINE_WINDOW - WINDOW_OVERLAP  # in the overlap: the scan went on
