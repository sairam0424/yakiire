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
work the source does with it is timed: every way the source calls it (`lane_usage`, an AST scan of
the source: one anchored `match` at one fixed position is not one `finditer` over every start),
each as the best of five runs with the collector run before each. A regex the source never calls by
name is timed with `finditer`, the conservative way, and is listed in test_ratio_tripwire. Where the
small run takes over 0.02 s (below that a timer reads noise) the run at four times the length, the
best of two, must take under 8 times as long. A regex that goes quadratic the way it is called
fails the check: four times the text takes 16 times as long. Every regex is in the one matrix:
there is no expected failure and no skip.

Plan defect (recorded for the docs wave). The text of IC-16 says "every regex constant" and says
nothing of how it is called. The first harness timed every constant with `finditer`, which no line
of the source does for six of them (`ignore_grammar.IGNORE_TAIL_RE`, `links._SCHEME_RE`,
`workflow_steps._FIRST_WORD_RE` and `frontmatter._KEY_RE`, `_MAPPING_RE`, `_PROPERTIES_RE`: each
is called with one anchored `match`), and blamed them for a quadratic growth the lanes do not have.
The lead's decision reads the contract as: timed the way production uses it.

The tests are marked slow: wall-clock tests are noisy on a busy machine, so they gate an
acceptance run on a quiet one (`pytest -m slow tests/contracts -rs`), not the default gate. What
does not need a clock runs in the default gate: the arithmetic of the verdict and the list of
regexes (test_ratio_support_b), the work of each way of calling (test_ratio_work), the reading of a
call site (test_ratio_usage_derivation) and the table that trips when a constant is called a new
way (test_ratio_tripwire).
"""

import re

import pytest

from tests.contracts.ratio_b import (
    LARGE_RUNS,
    LARGE_SIZE,
    SMALL_RUNS,
    SMALL_SIZE,
    RegexTarget,
    best_of,
    discover_patterns,
    inputs_of,
    lane_usage,
    ratio_problems,
    work_of,
)
from tests.support.adversarial import B_INPUT_IDS

pytestmark = pytest.mark.slow

TARGETS = discover_patterns()
SELF_CHECK_SMALL = 8_000
SELF_CHECK_LARGE = 4 * SELF_CHECK_SMALL
WAY_SMALL = 4_000
WAY_LARGE = 4 * WAY_SMALL
MATCH_ADVANTAGE = 50  # a scan from every start costs this many times one anchored match, or more


@pytest.mark.parametrize("target", [pytest.param(t, id=t.label) for t in TARGETS])
def test_four_times_the_text_takes_under_eight_times_as_long(target: RegexTarget) -> None:
    problems = ratio_problems(
        target.label,
        target.pattern,
        inputs_of(SMALL_SIZE),
        inputs_of(LARGE_SIZE),
        usage=lane_usage()[target.label],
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


def test_the_measure_blames_a_pattern_that_goes_quadratic_the_way_it_is_called() -> None:
    quadratic = re.compile(r"\s*x")
    small = {"space": " " * WAY_SMALL}
    large = {"space": " " * WAY_LARGE}
    for key in ("search", "findall", "indirect"):
        problems = ratio_problems("quadratic", quadratic, small, large, floor_s=0.0, usage=(key,))
        assert len(problems) == 1, key
        assert f"[{key}]" in problems[0]


def test_one_anchored_match_costs_far_less_than_a_scan_from_every_start() -> None:
    """The decision of the lead: `\\s*x` is quadratic scanned for from every start and linear when
    asked once at one position, so what the source does with a constant is what is timed."""
    pattern = re.compile(r"\s*x")
    text = " " * SELF_CHECK_SMALL
    anchored = best_of(SMALL_RUNS, work_of(pattern, "match"), text)
    scanned = best_of(LARGE_RUNS, work_of(pattern, "finditer"), text)
    assert scanned > MATCH_ADVANTAGE * anchored


def test_a_constant_called_in_two_ways_is_blamed_for_the_way_that_goes_quadratic() -> None:
    pattern = re.compile(r"\s*x")
    small = {"space": " " * WAY_SMALL}
    large = {"space": " " * WAY_LARGE}
    problems = ratio_problems("both", pattern, small, large, floor_s=0.0, usage=("match", "search"))
    assert len(problems) == 1
    assert "[search]" in problems[0]
