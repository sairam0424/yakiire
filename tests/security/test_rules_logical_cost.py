"""What logical lines cost on the files that make a join expensive (B1 step 13, plan risk
"logical-line cost, false joins and semantics").

Three hostile files, each read through a rule that asks for logical lines, on the code surface
(`scripts/run.sh`: a trailing pipe joins any next line) and on the prose surface (`notes.md`: only
a backslash and a leading pipe join):

- 8 MiB of backslash and line feed: every line continues the next, so without a cap the whole file
  is one logical line of nothing, with four million line starts to hold;
- 8 MiB of pipe and line feed: on the code surface every line is a trailing pipe, a leading pipe
  and a continuation at once;
- a Markdown table of 100,000 rows that each start and end with a pipe.

What is asked, as the plan states it: the read of each file finishes inside the 60 s budget (the
default of the scanner), with the exit status of the caps, which is 0 when the rule ran to the end
and 3 when the deadline stopped it (`DeadlineExpired`, which the scan turns into an incomplete
result), and the work is linear. The structure is checked exactly, not by the clock: every
physical line is in exactly one logical line, a logical line spans at most the cap of 80,000
characters (plus the one line that crosses it), and the file is cut into the number of logical
lines that the cap gives. A join without the cap fails the structure; a join that is quadratic
fails the clock.

Wall-clock tests are noisy on a busy machine: all of these are marked slow and gate an acceptance
run on a quiet one, not the default gate (`pytest -m slow`).
"""

import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

import pytest

from tests.security.rule_helpers import make_ctx
from yakiire.security.models import DEFAULT_TIME_BUDGET_S, LINE_WINDOW, Severity, Surface
from yakiire.security.rules.lines import LineRule, line_hits
from yakiire.security.rules.view import FileView
from yakiire.security.text import DeadlineExpired

if TYPE_CHECKING:
    from yakiire.security.rules.logical import LogicalLine

pytestmark = pytest.mark.slow

EIGHT_MIB: Final = 8 * 1024 * 1024
CAP_CHARS: Final = 4 * LINE_WINDOW
TABLE_ROWS: Final = 100_000
SMALL_MIB: Final = 2 * 1024 * 1024
RATIO_FOR_FOUR_TIMES: Final = 8.0
RATIO_FLOOR_S: Final = 0.5
RUNS: Final = 3
# the deadline is asked once for each logical line and window, so a scan can overrun it by the
# longest single read
OVERSHOOT_S: Final = 5.0
COMPLETE: Final = "complete"
TIME_BUDGET: Final = "time_budget"


@dataclass(frozen=True, slots=True)
class Hostile:
    """A file made of one unit repeated: its name for the report, the unit and what one line of
    it costs the cap (its characters and the line feed)."""

    name: str
    unit: str
    lines: int
    cost_per_line: int
    joins_on_prose: bool

    def text(self) -> str:
        return self.unit * self.lines


BACKSLASH_LF: Final = Hostile("backslash-lf", "\\\n", EIGHT_MIB // 2, 2, True)
PIPE_LF: Final = Hostile("pipe-lf", "|\n", EIGHT_MIB // 2, 2, False)
TABLE: Final = Hostile("table", "| a | b |\n", TABLE_ROWS, 10, False)
HOSTILE: Final = (BACKSLASH_LF, PIPE_LF, TABLE)
SURFACES: Final[tuple[tuple[Surface, str], ...]] = (
    ("code", "scripts/run.sh"),
    ("instruction", "notes.md"),
)


def logical_lines(view: FileView) -> Iterator["LogicalLine"]:
    """`rules.logical.logical_lines`, imported when it is called, so that a run before the module
    exists counts failed tests instead of one collection error."""
    from yakiire.security.rules.logical import logical_lines as real

    return real(view)


def view_of(case: Hostile, surface: Surface, rel: str) -> FileView:
    return FileView.of(rel, case.text(), surface=surface, executable=surface == "code")


def rule() -> LineRule:
    return LineRule("SCAN-EXEC-001", "EXEC_001", Severity.CRITICAL, 0.9, logical=True)


def expected_units(case: Hostile, surface: Surface) -> int:
    """How many logical lines the cap makes of the file: each takes lines while the span of the
    lines taken is under the cap, so it holds `ceil(cap / cost)` of them; a file that nothing joins
    on this surface keeps its physical lines."""
    if surface != "code" and not case.joins_on_prose:
        return case.lines
    per_unit = -(-CAP_CHARS // case.cost_per_line)
    return -(-case.lines // per_unit)


@pytest.mark.parametrize(("surface", "rel"), SURFACES, ids=[each[0] for each in SURFACES])
@pytest.mark.parametrize("case", HOSTILE, ids=[each.name for each in HOSTILE])
def test_the_cap_cuts_a_hostile_file_into_the_logical_lines_that_it_gives(
    case: Hostile, surface: Surface, rel: str
) -> None:
    view = view_of(case, surface, rel)
    units = 0
    covered = 0
    widest = 0
    for unit in logical_lines(view):
        assert unit.first == covered + 1  # in order, none skipped, none twice
        covered = unit.last
        units += 1
        widest = max(widest, len(unit.starts))
    assert covered == len(view.lines) == case.lines
    assert units == expected_units(case, surface)
    assert widest <= -(-CAP_CHARS // case.cost_per_line)


@pytest.mark.parametrize(
    ("row", "first_unit"),
    (("| a | b |", (1, 1)), ("| a | b", (1, 2))),
    ids=("closed-rows", "open-rows"),
)
def test_the_rows_of_a_table_after_a_line_of_prose_are_never_joined(
    row: str, first_unit: tuple[int, int]
) -> None:
    """The two guards of a table row (it starts with a pipe like the row before it, it ends in one)
    each hold alone. A closed row never joins the prose above it; an open row (no closing pipe)
    does, by J3, and the rows after that one do not join each other or it."""
    view = FileView.of("notes.md", "Rates:\n" + (row + "\n") * TABLE_ROWS, surface="instruction")
    units = [(unit.first, unit.last) for unit in logical_lines(view)]
    rest = [(number, number) for number in range(first_unit[1] + 1, TABLE_ROWS + 2)]
    assert units == [first_unit, *rest]


def outcome_of(view: FileView) -> str:
    try:
        line_hits(view, make_ctx(budget_s=DEFAULT_TIME_BUDGET_S, clock=time.monotonic), rule())
    except DeadlineExpired:
        return TIME_BUDGET
    return COMPLETE


@pytest.mark.parametrize(("surface", "rel"), SURFACES, ids=[each[0] for each in SURFACES])
@pytest.mark.parametrize("case", HOSTILE, ids=[each.name for each in HOSTILE])
def test_a_hostile_file_is_read_inside_the_budget_with_the_exit_status_of_the_caps(
    case: Hostile, surface: Surface, rel: str
) -> None:
    view = view_of(case, surface, rel)
    started = time.perf_counter()
    outcome = outcome_of(view)
    took = time.perf_counter() - started
    assert outcome in {COMPLETE, TIME_BUDGET}
    limit = DEFAULT_TIME_BUDGET_S + OVERSHOOT_S
    assert took < limit, f"{case.name} on {surface}: {took:.1f} s, {outcome}"


def best_of(work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(RUNS):
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


def joined_in_full(view: FileView) -> int:
    return sum(len(unit.text) for unit in logical_lines(view))


@pytest.mark.parametrize("case", (BACKSLASH_LF, PIPE_LF), ids=lambda each: each.name)
def test_four_times_the_file_takes_under_eight_times_as_long_to_join(case: Hostile) -> None:
    small = FileView.of("scripts/run.sh", case.unit * (SMALL_MIB // 2), surface="code")
    large = FileView.of("scripts/run.sh", case.unit * (4 * SMALL_MIB // 2), surface="code")
    small_s = best_of(lambda: joined_in_full(small))
    large_s = best_of(lambda: joined_in_full(large))
    if small_s > RATIO_FLOOR_S:  # below that a timer reads noise, not growth
        assert large_s < RATIO_FOR_FOUR_TIMES * small_s, f"{small_s:.2f} s then {large_s:.2f} s"
