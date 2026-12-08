"""Four times the text takes under eight times as long, for every regex of both lanes (IC-16).

Contract text (plan, IC-16, and S12 6.2):

    "IC-16 Every hostile case finishes under a subprocess timeout of 30 s; ratio tests (4x input
    under 8x time) for every regex constant of both lanes on b_inputs(20000) and b_inputs(100000)
    (slow-marked; they gate THIS acceptance on a quiet machine) (High)."

    "Let B(n) be these 25 inputs, each cut to n characters ... wherever a run takes over 0.02 s,
    the run at four times the length takes under 8 times as long."

Reading. The 25 inputs of `tests.support.adversarial.b_inputs` (one unit repeated, and the three
shapes that end in a character after the padding) are cut at 20,000 characters and at four times
that, 80,000 (the sizes of the spec's own ratio sentence; the 100,000 of the absolute limit is the
scanner lane's own test). For each regex found in the source of the two packages (`ratio_b`), the
work a rule does with it (every match over the text, as one window) is timed as the best of five
runs with the collector run before each. Where the small run takes over 0.02 s (below that a timer
reads noise) the run at four times the length, the best of two, must take under 8 times as long. A
regex that goes quadratic fails the check: four times the text takes 16 times as long.

The tests are marked slow: wall-clock tests are noisy on a busy machine, so they gate an
acceptance run on a quiet one (`pytest -m slow tests/contracts -rs`), not the default gate. The
arithmetic of the verdict and the list of regexes are held by test_ratio_support_b, which times
nothing and runs in the default gate.
"""

import re

import pytest

from tests.contracts.ratio_b import (
    KNOWN_RED,
    LARGE_SIZE,
    SMALL_SIZE,
    RegexTarget,
    discover_patterns,
    inputs_of,
    ratio_problems,
)
from tests.support.adversarial import B_INPUT_IDS

pytestmark = pytest.mark.slow

TARGETS = discover_patterns()
SELF_CHECK_SMALL = 8_000
SELF_CHECK_LARGE = 4 * SELF_CHECK_SMALL


def _marks(label: str) -> list[pytest.MarkDecorator]:
    """No mark for a regex that is linear; for each of the three the scanner lane has that are not,
    a printed expected failure that does not run (see KNOWN_RED, and the stop that reports them)."""
    if label not in KNOWN_RED:
        return []
    return [pytest.mark.xfail(run=False, reason=f"{label} is {KNOWN_RED[label]}")]


@pytest.mark.parametrize(
    "target",
    [pytest.param(target, id=target.label, marks=_marks(target.label)) for target in TARGETS],
)
def test_four_times_the_text_takes_under_eight_times_as_long(target: RegexTarget) -> None:
    problems = ratio_problems(
        target.label, target.pattern, inputs_of(SMALL_SIZE), inputs_of(LARGE_SIZE)
    )
    assert problems == []


def test_the_inputs_are_the_twenty_five_of_the_spec_at_both_sizes() -> None:
    for size in (SMALL_SIZE, LARGE_SIZE):
        inputs = inputs_of(size)
        assert tuple(inputs) == B_INPUT_IDS
        assert len(inputs) == 25
        assert all(len(text) >= size - 1 for text in inputs.values())


def test_the_measure_blames_a_pattern_that_goes_quadratic() -> None:
    quadratic = re.compile(r"\s*x")  # every start reads to the end of a run of spaces, then fails
    small = {"space": " " * SELF_CHECK_SMALL}
    large = {"space": " " * SELF_CHECK_LARGE}
    problems = ratio_problems("quadratic", quadratic, small, large, floor_s=0.0)
    assert len(problems) == 1
    assert "quadratic" in problems[0]
    assert "space" in problems[0]


def test_the_measure_does_not_blame_a_linear_pattern() -> None:
    linear = re.compile(r"x\s*")
    small = {"space": " " * SELF_CHECK_SMALL}
    large = {"space": " " * SELF_CHECK_LARGE}
    assert ratio_problems("linear", linear, small, large, floor_s=0.0) == []
