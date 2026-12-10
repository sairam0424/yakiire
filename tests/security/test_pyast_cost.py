"""What the Python rule does for a line that holds thousands of flagged calls, counted not timed.

The rule keeps one finding of each kind on a line. A finding is costly to make: its digest is the
sha256 of the whole line and its column is found by encoding the whole row of the file, so a rule
that made a finding for each call and dropped the extra ones afterwards took time that grows with
the square of the line (a line of 256 KiB of `eval(x);` took tens of seconds). The tests here count
how often the line is hashed and how often a position is looked up, which is the same on any
machine; a timing would pass on a quiet one and fail on a busy one.
"""

import dataclasses
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType
from typing import Final

from tests.security.code_helpers import code_view
from tests.security.rule_helpers import make_ctx
from yakiire.security.models import RawFinding
from yakiire.security.rules.pyast import scan_python

EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"
CALLS_ON_A_LINE: Final = 2_000
LITERAL_CHARS: Final = 200
LOCATE: Final = "_Positions.locate"  # the lookup of a node in the lines of the view


class HashedLine(str):
    """A line that records its length each time it is stripped, as `line_digest` does before it
    hashes it. Nothing else about it differs from a plain string."""

    tally: list[int]

    def strip(self, chars: str | None = None, /) -> str:
        self.tally.append(len(self))
        return super().strip(chars)


@contextmanager
def counting_calls_of(qualified_name: str) -> Iterator[list[int]]:
    """A list that gets one entry for each call, while the block runs, of the function whose
    qualified name is `qualified_name`. It only watches: the function runs as it always does."""
    calls: list[int] = []

    def watch(frame: FrameType, event: str, arg: object) -> None:
        if event == "call" and frame.f_code.co_qualname == qualified_name:
            calls.append(1)

    before = sys.getprofile()
    sys.setprofile(watch)
    try:
        yield calls
    finally:
        sys.setprofile(before)


@dataclasses.dataclass(frozen=True, slots=True)
class Counted:
    """What scanning a source gave, and how many times it hashed the line it was asked to count and
    looked up a position."""

    findings: tuple[RawFinding, ...]
    hashed: int
    located: int


def scan_counting(source: str, line: int) -> Counted:
    """Scan `source` as a Python file, counting how often its line number `line` (from 1) is
    hashed and how often a position is looked up."""
    view = code_view(source)
    tally: list[int] = []
    counted = HashedLine(view.lines[line - 1])
    counted.tally = tally
    lines = (*view.lines[: line - 1], counted, *view.lines[line:])
    with counting_calls_of(LOCATE) as lookups:
        found = scan_python(dataclasses.replace(view, lines=lines), make_ctx()).findings
    return Counted(found, len(tally), len(lookups))


type Spot = tuple[str, int, int, str]  # rule, line, column, note


def spots(found: tuple[RawFinding, ...]) -> list[Spot]:
    return [(each.rule_id, each.line, each.col, each.note) for each in found]


def test_the_lookup_is_counted_where_the_rule_makes_its_findings() -> None:
    """A guard on the counter itself: a rename of the lookup must not leave the other tests
    counting nothing."""
    result = scan_counting("eval(a)\nexec(b)\n", 1)
    assert result.located == 2
    assert result.hashed == 1


def test_a_line_of_thousands_of_calls_of_one_kind_is_made_into_one_finding() -> None:
    result = scan_counting("eval(x);" * CALLS_ON_A_LINE, 1)
    assert spots(result.findings) == [(EXEC_002, 1, 1, "eval")]
    assert (result.hashed, result.located) == (1, 1)


def test_a_line_of_calls_of_three_kinds_is_made_into_three_findings() -> None:
    source = "import os\n" + "eval(x);os.system(y);exec(z);" * CALLS_ON_A_LINE
    result = scan_counting(source, 2)
    assert spots(result.findings) == [
        (EXEC_002, 2, 1, "eval"),
        (EXEC_002, 2, 9, "os.system"),
        (EXEC_002, 2, 22, "exec"),
    ]
    assert (result.hashed, result.located) == (3, 3)


def test_a_line_of_thousands_of_long_literals_is_made_into_one_finding() -> None:
    items = ", ".join([repr("A" * LITERAL_CHARS)] * 300)
    result = scan_counting(f"values = [{items}]", 1)
    assert spots(result.findings) == [(EXEC_003, 1, 11, "")]
    assert (result.hashed, result.located) == (1, 1)


def test_the_first_call_of_a_kind_on_a_line_is_the_one_reported() -> None:
    source = "x = 1; " + "eval(a);" * CALLS_ON_A_LINE
    result = scan_counting(source, 1)
    assert spots(result.findings) == [(EXEC_002, 1, source.index("eval") + 1, "eval")]
    assert (result.hashed, result.located) == (1, 1)


def test_the_first_call_is_found_by_characters_when_the_line_holds_wider_ones() -> None:
    source = "é=1;" + "eval(a);" * CALLS_ON_A_LINE
    result = scan_counting(source, 1)
    assert spots(result.findings) == [(EXEC_002, 1, source.index("eval") + 1, "eval")]
    assert (result.hashed, result.located) == (1, 1)


def test_a_call_that_comes_later_in_the_walk_but_earlier_on_the_line_is_the_one_reported() -> None:
    """The walk is breadth first: the call nested in an argument is reached after the one that
    holds it, yet it can stand to the left of a call of the same kind that comes first."""
    source = "f(eval(a)); eval(b)"
    result = scan_counting(source, 1)
    assert spots(result.findings) == [(EXEC_002, 1, source.index("eval") + 1, "eval")]


def test_calls_that_the_tree_puts_on_lines_of_their_own_are_one_line_of_the_view() -> None:
    """A lone carriage return is a line end for the tree and none for the view, so three rows of
    the tree are one line of the view; the call that comes first in the file is the one kept."""
    source = "pad = 1\reval(a)\rx = 2; eval(b)\reval(c)"
    assert len(code_view(source).lines) == 1
    result = scan_counting(source, 1)
    assert spots(result.findings) == [(EXEC_002, 1, source.index("eval") + 1, "eval")]


def test_a_call_and_a_literal_on_one_line_are_each_made_once() -> None:
    source = ("eval(x);" + f"y = {'A' * LITERAL_CHARS!r};") * 50
    result = scan_counting(source, 1)
    assert spots(result.findings) == [
        (EXEC_002, 1, 1, "eval"),
        (EXEC_003, 1, source.index("'A") + 1, ""),
    ]
    assert (result.hashed, result.located) == (2, 2)


def test_each_row_of_the_tree_is_looked_up_for_each_kind_it_holds() -> None:
    """Rows are the unit of the choice, so thousands of rows are thousands of lookups and no more;
    the lines of the view each keep one."""
    source = "eval(a); eval(b)\n" * 400
    view = code_view(source)
    with counting_calls_of(LOCATE) as lookups:
        found = scan_python(view, make_ctx()).findings
    assert len(found) == 400
    assert len(lookups) == 400
