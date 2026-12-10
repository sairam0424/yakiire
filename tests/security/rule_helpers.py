"""Shared builders of the rule tests: a view of some text, a scan context and two fake clocks.

Not a test module (pytest collects only `test_*.py`). A fake clock makes every deadline test exact:
nothing sleeps and nothing depends on how fast the machine is.
"""

from collections.abc import Callable, Iterable
from typing import Final

from yakiire.security.models import RawFinding, ScanOptions, Surface, TargetKind
from yakiire.security.rules.view import FileView, ScanContext

BUDGET_S: Final = 60.0


class FakeClock:
    """A clock that only moves when the test says so."""

    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class StepClock:
    """A clock that moves forward by `step` seconds each time it is read, so a deadline of
    `budget_s` expires at the read that passes it: with a step of 1.0 and a budget of 2.5, the
    first two checks pass and the third raises."""

    def __init__(self, step: float, now: float = 100.0) -> None:
        self.step = step
        self.now = now
        self.reads = 0

    def __call__(self) -> float:
        value = self.now
        self.now += self.step
        self.reads += 1
        return value


def make_ctx(
    *,
    kind: TargetKind = "skill",
    clock: Callable[[], float] | None = None,
    budget_s: float = BUDGET_S,
) -> ScanContext:
    """A context with a budget that nothing in a small test comes near."""
    options = ScanOptions(time_budget_s=budget_s, clock=clock or FakeClock())
    return ScanContext.start(options, kind)


def make_view(
    text: str,
    rel: str = "notes.md",
    *,
    surface: Surface = "instruction",
    executable: bool = False,
    note: str = "",
) -> FileView:
    return FileView.of(rel, text, surface=surface, executable=executable, note=note)


def places(findings: Iterable[RawFinding]) -> list[tuple[str, int, int]]:
    """(rule id, line, column) of each finding, in the order given."""
    return [(finding.rule_id, finding.line, finding.col) for finding in findings]
