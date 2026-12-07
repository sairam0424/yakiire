"""What the regexes of the scanner cost on the inputs that make a bad regex slow (S12 6.2, IC-16).

Every regular expression of S12 5.3, the two scans that are not regexes (`html_comment_spans` and
`fence_command_spans`) and `WS_PAD_V`, which reads a whole file, are run over the 25 inputs of
`b_inputs(n)`: one unit repeated (`ignore `, spaces, line breaks, `curl `, `https://a`, `<!--`, a
fence ...) and the three shapes that end in a character after the padding. Each is timed at
n = 20,000, 80,000 and 100,000, best of five runs with the collector run before each:

- under 0.25 s at 20,000 and under 1.0 s at 80,000 and at 100,000;
- four times the length takes under eight times the time, where the small run is over 0.02 s
  (below that a timer reads noise, not growth);
- the three whole-text scans take under 5 s on 8 MiB of each input.

A real deadline closes the list: a scan of an 8 MiB file with a budget of 2 s returns, in under 4 s,
an incomplete result that says `time_budget` (the scan can overrun a deadline by the longest single
call, so the bound is the spec's 3 s with a second of margin, as the plan says).

Wall-clock tests are noisy on a busy machine: all of these are marked slow and gate an acceptance
run on a quiet one, not the default gate.
"""

import gc
import re
import time
from collections.abc import Callable, Mapping
from functools import cache
from pathlib import Path
from typing import Final

import pytest

from tests.security.fixtures import skill
from tests.support.adversarial import B_INPUT_IDS, b_inputs
from tests.support.trees import write_tree
from yakiire.security.models import ScanOptions
from yakiire.security.rules.patterns import (
    PATTERN_NAMES,
    compiled,
    fence_command_spans,
    html_comment_spans,
)
from yakiire.security.scanner import scan_skill

pytestmark = pytest.mark.slow

SMALL: Final = 20_000
FOUR_TIMES: Final = 80_000
LARGE: Final = 100_000
SIZES: Final = (SMALL, FOUR_TIMES, LARGE)
LIMIT_S: Final = {SMALL: 0.25, FOUR_TIMES: 1.0, LARGE: 1.0}
EIGHT_MIB: Final = 8 * 1024 * 1024
EIGHT_MIB_LIMIT_S: Final = 5.0
RUNS: Final = 5
EIGHT_MIB_RUNS: Final = 3
RATIO_FOR_FOUR_TIMES: Final = 8.0
RATIO_FLOOR_S: Final = 0.02
DEADLINE_BUDGET_S: Final = 2.0
DEADLINE_LIMIT_S: Final = 4.0

type Work = Callable[[str], object]


@cache
def inputs_of(size: int) -> Mapping[str, str]:
    """The 25 inputs of `b_inputs(size)` by id."""
    return dict(zip(B_INPUT_IDS, b_inputs(size), strict=True))


def best_of(runs: int, work: Callable[[], object]) -> float:
    """The shortest of `runs` timings of `work`, the collector run before each so that a pause of
    it does not land in one."""
    best = float("inf")
    for _ in range(runs):
        gc.collect()
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


def every_match(pattern: re.Pattern[str]) -> Work:
    """The work a rule does with a pattern: all its matches over a text, as one window."""

    def work(text: str) -> object:
        return sum(1 for _ in pattern.finditer(text, 0, len(text)))

    return work


def spans(scan: Callable[[str], list[tuple[int, str]]]) -> Work:
    def work(text: str) -> object:
        return len(scan(text))

    return work


def problems_of(label: str, input_id: str, times: Mapping[int, float]) -> list[str]:
    problems = [
        f"{label} on {input_id}: {times[size]:.3f} s at {size} (limit {LIMIT_S[size]} s)"
        for size in SIZES
        if times[size] >= LIMIT_S[size]
    ]
    if times[SMALL] > RATIO_FLOOR_S and times[FOUR_TIMES] >= RATIO_FOR_FOUR_TIMES * times[SMALL]:
        problems.append(
            f"{label} on {input_id}: {times[SMALL]:.3f} s at {SMALL} and "
            f"{times[FOUR_TIMES]:.3f} s at {FOUR_TIMES} (four times the length took "
            f"{times[FOUR_TIMES] / times[SMALL]:.1f} times as long)"
        )
    return problems


def timed_at(size: int, input_id: str, work: Work) -> float:
    text = inputs_of(size)[input_id]
    return best_of(RUNS, lambda: work(text))


def cost_problems(label: str, work: Work) -> list[str]:
    problems: list[str] = []
    for input_id in B_INPUT_IDS:
        times = {size: timed_at(size, input_id, work) for size in SIZES}
        problems.extend(problems_of(label, input_id, times))
    return problems


# --- the regexes ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", PATTERN_NAMES)
def test_a_regex_constant_is_fast_and_linear_on_the_cost_inputs(name: str) -> None:
    problems: list[str] = []
    for index, pattern in enumerate(compiled(name)):
        problems.extend(cost_problems(f"{name}[{index}]", every_match(pattern)))
    assert problems == []


@pytest.mark.parametrize(
    ("name", "scan"),
    [("html_comment_spans", html_comment_spans), ("fence_command_spans", fence_command_spans)],
)
def test_a_multi_line_scan_is_fast_and_linear_on_the_cost_inputs(
    name: str, scan: Callable[[str], list[tuple[int, str]]]
) -> None:
    assert cost_problems(name, spans(scan)) == []


def test_the_cost_inputs_are_the_twenty_five_of_the_spec_at_each_size() -> None:
    assert len(B_INPUT_IDS) == 25
    for size in SIZES:
        inputs = inputs_of(size)
        assert list(inputs) == list(B_INPUT_IDS)
        assert all(len(text) >= size - 1 for text in inputs.values())


# --- the whole-text scans on a whole file ---------------------------------------------------------

WHOLE_TEXT: Final[Mapping[str, Work]] = {
    "WS_PAD_V": every_match(compiled("WS_PAD_V")[0]),
    "html_comment_spans": spans(html_comment_spans),
    "fence_command_spans": spans(fence_command_spans),
}


@pytest.mark.parametrize("scan", list(WHOLE_TEXT))
@pytest.mark.parametrize("input_id", B_INPUT_IDS)
def test_a_scan_of_a_whole_file_takes_seconds_at_most_on_8_mib(scan: str, input_id: str) -> None:
    text = b_inputs(EIGHT_MIB)[B_INPUT_IDS.index(input_id)]
    assert len(text) >= EIGHT_MIB
    took = best_of(EIGHT_MIB_RUNS, lambda: WHOLE_TEXT[scan](text))
    assert took < EIGHT_MIB_LIMIT_S, f"{scan} on {input_id}: {took:.2f} s"


# --- the deadline, on the real clock --------------------------------------------------------------

# What an 8 MiB file is made of: a unit and how many times it is repeated.
HOSTILE_UNITS: Final[Mapping[str, tuple[bytes, int]]] = {
    "newlines": (b"\n", EIGHT_MIB),
    "space-newline": (b" \n", EIGHT_MIB // 2),
    "curl-line": (b"curl ", EIGHT_MIB // 5),
    "spaces": (b" ", EIGHT_MIB),
    "https-a": (b"https://a", EIGHT_MIB // 9),
    "html-open": (b"<!--", EIGHT_MIB // 4),
    "fence": (b"```!\n", EIGHT_MIB // 5),
}
HOSTILE_NAMES: Final = ("a.md", "scripts/run.sh")


def hostile_file(shape: str) -> bytes:
    unit, count = HOSTILE_UNITS[shape]
    return unit * count


@pytest.mark.parametrize("name", HOSTILE_NAMES)
@pytest.mark.parametrize("shape", list(HOSTILE_UNITS))
def test_a_scan_of_a_file_of_8_mib_with_a_budget_of_2_s_returns_in_under_4_s(
    shape: str, name: str, tmp_path: Path
) -> None:
    root = write_tree(
        tmp_path / "skill", {"SKILL.md": skill("# Demo\n"), name: hostile_file(shape)}
    )
    started = time.perf_counter()
    result = scan_skill(root, ScanOptions(time_budget_s=DEADLINE_BUDGET_S))
    took = time.perf_counter() - started
    assert took < DEADLINE_LIMIT_S
    assert result.completeness.reasons == ("time_budget",)
    assert not result.completeness.is_complete
    assert result.risk.scan_status == "fail"
    gaps = [(each.file, each.note) for each in result.findings if each.rule_id == "SCAN-AST-004"]
    assert gaps == [(name, "time_budget")]


def test_a_skill_md_of_8_mib_under_the_cap_is_stopped_by_the_deadline_too(tmp_path: Path) -> None:
    head = skill("# Demo\n")
    body = b"\n" * (EIGHT_MIB - len(head))
    root = write_tree(tmp_path / "skill", {"SKILL.md": head + body})
    started = time.perf_counter()
    result = scan_skill(root, ScanOptions(time_budget_s=DEADLINE_BUDGET_S))
    assert time.perf_counter() - started < DEADLINE_LIMIT_S
    assert result.completeness.reasons == ("time_budget",)
