"""A rule that reads logical lines is measured on a file of continued lines (IC-16, B1 step 17).

`test_ratio_tripwire` pins each regex constant to the way the source calls it (a `search` of a
window, say). A rule that asks for logical lines (`LineRule.logical`) calls the same constants the
same way, but on the joined text of up to `JOIN_CAP` characters, cut into windows, and not on one
physical line, so a change from physical to logical lines is a new way of being read that the
table of that file cannot see. This file is its tripwire and its measure:

- the line rules that read logical lines are exactly the ones named in `READERS`. A rule that gains
  the flag trips the first test, and its author adds a row to `READERS`, which puts the rule
  through the two measures below;
- for each of them, on files that are nothing but continued lines (the shapes of `SHAPES`), the
  number of regex calls (the deadline is asked before each one, so a clock that counts its reads
  counts them) is the number of windows of the logical lines plus the number of windows of the
  physical lines of each logical line that joins two lines or more (a join may only add findings,
  so such a line is read whole and then line by line: finding ENGINE-1), and grows with the file
  and not faster: four times the file, at most four times the calls (it times nothing);
- four times such a file takes under eight times as long, for each rule and shape (slow: it times
  the whole rule, and gates an acceptance run on a quiet machine, `pytest -m slow`).
"""

import importlib
import pkgutil
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

import pytest

import yakiire.security.rules as rules_package
from tests.security.rule_helpers import StepClock, make_ctx
from yakiire.security.models import DEFAULT_TIME_BUDGET_S, LINE_WINDOW, Surface
from yakiire.security.rules.code import exec_001, exec_006, net_001, net_003
from yakiire.security.rules.lines import LineRule
from yakiire.security.rules.logical import JOIN_CAP, logical_lines
from yakiire.security.rules.view import FileView, RuleFn
from yakiire.security.text import iter_windows

BS: Final = "\\"
PIPE: Final = "|"
SMALL_BYTES: Final = 256 * 1024
FOUR_TIMES: Final = 4
SLOW_SMALL_BYTES: Final = 1024 * 1024
RATIO_LIMIT: Final = 8.0
RATIO_FLOOR_S: Final = 0.1  # below this a timer reads noise, not growth
SMALL_RUNS: Final = 3
LARGE_RUNS: Final = 2
CLOCK_READS_AT_START: Final = 1  # the deadline reads the clock once when it is made
# a file does not end on a window: the last logical line may add its windows to four times the
# calls of the smaller file
END_OF_FILE_SLACK: Final = JOIN_CAP // LINE_WINDOW + 2

# (rule id, constant) of each line rule that reads logical lines, and the function that runs it
READERS: Final[Mapping[tuple[str, str], RuleFn]] = {
    ("SCAN-EXEC-001", "EXEC_001"): exec_001,
    ("SCAN-NET-001", "NET_001"): net_001,
    ("SCAN-EXEC-006", "DESTRUCTIVE_HOME"): exec_006,
    ("SCAN-NET-003", "REVERSE_SHELL"): net_003,
}


@dataclass(frozen=True, slots=True)
class Shape:
    """A file made of one line repeated, and the surface it is read on: every line continues the
    next, so the logical lines are as long as the cap lets them be."""

    name: str
    unit: str
    surface: Surface
    rel: str

    def view(self, size: int) -> FileView:
        text = self.unit * (size // len(self.unit))
        return FileView.of(self.rel, text, surface=self.surface, executable=self.surface == "code")


SHAPES: Final[tuple[Shape, ...]] = (
    # a downloader word that starts a search every few characters, a backslash at every line end
    Shape("backslash-dense", "curl " * 9 + BS + "\n", "instruction", "notes.md"),
    Shape("backslash-flags", f"curl {'-H x ' * 8}{BS}\n", "instruction", "notes.md"),
    # a pipe at every line end, so on a script every line joins the next
    Shape("trailing-pipe", f"curl -s {PIPE}\n", "code", "scripts/run.sh"),
    Shape("pipe-and-backslash", f"curl -s {PIPE} {BS}\n", "instruction", "notes.md"),
)


def line_rules() -> Iterator[LineRule]:
    """Every `LineRule` held by a module of `yakiire.security.rules`, in a name, a tuple or a
    mapping."""
    for info in pkgutil.iter_modules(rules_package.__path__):
        module = importlib.import_module(f"{rules_package.__name__}.{info.name}")
        for value in vars(module).values():
            yield from _line_rules_in(value)


def _line_rules_in(value: object) -> Iterator[LineRule]:
    if isinstance(value, LineRule):
        yield value
    elif isinstance(value, tuple | list):
        for item in value:
            yield from _line_rules_in(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _line_rules_in(item)


def test_the_line_rules_that_read_logical_lines_are_the_ones_measured_below() -> None:
    reading = {(rule.rule_id, rule.pattern) for rule in line_rules() if rule.logical}
    assert reading == set(READERS), (
        "a rule that reads logical lines needs a row in READERS, so that a file of continued "
        "lines is counted and timed for it"
    )


def regex_calls(reader: RuleFn, view: FileView) -> int:
    """How many times `reader` asked the deadline about `view`, which it does before each regex
    call: one for a logical line of `LINE_WINDOW` characters or fewer, one for each window of a
    longer one."""
    clock = StepClock(0.0)
    reader(view, make_ctx(clock=clock))
    return clock.reads - CLOCK_READS_AT_START


def windows_of(text: str) -> int:
    return 1 if len(text) <= LINE_WINDOW else len(list(iter_windows(text)))


def logical_windows(view: FileView) -> int:
    """The calls that a read of the joined text of each logical line of `view` makes."""
    return sum(windows_of(unit.text) for unit in logical_lines(view))


def physical_windows(view: FileView) -> int:
    """The calls that a read of each physical line alone makes, for the logical lines of `view`
    that join two physical lines or more (a line that nothing joins is read once, whole)."""
    total = 0
    for unit in logical_lines(view):
        if unit.last > unit.first:
            total += sum(windows_of(line) for line in view.lines[unit.first - 1 : unit.last])
    return total


def windows_read(view: FileView) -> int:
    """The calls that a read without a hit makes: the joined text and, where lines were joined,
    each of their physical lines."""
    return logical_windows(view) + physical_windows(view)


READER_IDS: Final = [f"{rule}-{constant}" for rule, constant in READERS]
SHAPE_IDS: Final = [shape.name for shape in SHAPES]


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize("reader", READERS.values(), ids=READER_IDS)
def test_the_regex_calls_for_a_file_of_continued_lines_are_the_windows_of_its_logical_lines(
    reader: RuleFn, shape: Shape
) -> None:
    view = shape.view(SMALL_BYTES)
    calls = regex_calls(reader, view)
    assert calls == windows_read(view)
    assert logical_windows(view) < len(view.lines), "the join must make fewer reads than lines"
    assert physical_windows(view) > 0, "every shape joins lines, so each is read alone as well"


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize("reader", READERS.values(), ids=READER_IDS)
def test_four_times_the_continued_lines_make_at_most_four_times_the_regex_calls(
    reader: RuleFn, shape: Shape
) -> None:
    small = regex_calls(reader, shape.view(SMALL_BYTES))
    large = regex_calls(reader, shape.view(FOUR_TIMES * SMALL_BYTES))
    assert small > 0
    assert large <= FOUR_TIMES * small + END_OF_FILE_SLACK, f"{small} calls, then {large}"


def best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


@pytest.mark.slow
@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize("reader", READERS.values(), ids=READER_IDS)
def test_four_times_a_file_of_continued_lines_takes_under_eight_times_as_long(
    reader: RuleFn, shape: Shape
) -> None:
    small = shape.view(SLOW_SMALL_BYTES)
    large = shape.view(FOUR_TIMES * SLOW_SMALL_BYTES)

    def run(view: FileView) -> Callable[[], object]:
        return lambda: reader(view, make_ctx(budget_s=DEFAULT_TIME_BUDGET_S, clock=time.monotonic))

    small_s = best_of(SMALL_RUNS, run(small))
    large_s = best_of(LARGE_RUNS, run(large))
    if small_s > RATIO_FLOOR_S:
        assert large_s < RATIO_LIMIT * small_s, f"{small_s:.2f} s, then {large_s:.2f} s"
