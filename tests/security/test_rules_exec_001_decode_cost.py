"""What the three patterns of `EXEC_001_DECODE` cost on the lines that make them work hardest.

The ReDoS contract (IC-16, `tests/contracts/test_ratio_slow.py`) times every constant of the
catalogue on the 25 inputs of `b_inputs`, none of which repeats a decoder, so the patterns that
step 18 adds are also timed here on the units that make each of them retry: a decoder with no pipe
after it, a decoder with a pipe and no program, a decoder with a flag far off, an opener of a
command or process substitution with no decoder in it, and the words that the patterns start with.

What is asked is the sentence of the spec (S12 6.2) and of IC-16: a run of one pattern on 20,000
characters ends under a quarter of a second, and four times the text takes under eight times as
long, wherever the run takes over a fiftieth of a second (below that a timer reads noise).
Wall-clock tests are noisy on a busy machine: all of these are marked slow and gate an acceptance
run on a quiet one (`pytest -m slow`), not the default gate.
"""

import time
from collections.abc import Callable
from typing import Final

import pytest

from yakiire.security.rules import patterns

pytestmark = pytest.mark.slow

CONSTANT: Final = "EXEC_001_DECODE"
SMALL_SIZE: Final = 20_000
LARGE_SIZE: Final = 4 * SMALL_SIZE
SPEC_LIMIT_S: Final = 0.25
FLOOR_S: Final = 0.02
RATIO_LIMIT: Final = 8.0
SMALL_RUNS: Final = 5
LARGE_RUNS: Final = 2
PATTERN_COUNT: Final = 3

UNITS: Final[dict[str, str]] = {
    "a decoder and nothing after it": "base64 -d ",
    "a decoder and a pipe": "base64 -d | ",
    "a decoder through a tee": "base64 -d | tee a | ",
    "a name and no flag": "base64 ",
    "a decoder with a flag far off": "base64 " + "a" * 30 + " -d ",
    "xxd with its flag": "xxd -r ",
    "openssl with its flag": "openssl enc -d ",
    "eval and an opener": 'eval "$(',
    "a shell, an option and an opener": 'bash -c "$(',
    "eval and an opener with a decoder name": 'eval "$(base64 ',
    "a shell and a process opener": "bash <(",
    "a dot and a process opener": ". <(",
    "a pipe and a blank": "| ",
    "a dollar and a parenthesis": "$(",
    "blanks": " ",
    "dashes": "-",
}


def repeated(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


def best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


@pytest.mark.parametrize("index", range(PATTERN_COUNT))
@pytest.mark.parametrize("unit", UNITS.values(), ids=UNITS.keys())
def test_four_times_the_text_takes_under_eight_times_as_long(unit: str, index: int) -> None:
    pattern = patterns.compiled(CONSTANT)[index]
    small = repeated(unit, SMALL_SIZE)
    large = repeated(unit, LARGE_SIZE)
    small_s = best_of(SMALL_RUNS, lambda: sum(1 for _ in pattern.finditer(small)))
    large_s = best_of(LARGE_RUNS, lambda: sum(1 for _ in pattern.finditer(large)))
    assert small_s < SPEC_LIMIT_S, f"{small_s:.3f} s on {SMALL_SIZE} characters"
    assert large_s < RATIO_LIMIT * max(small_s, FLOOR_S), f"{small_s:.3f} s then {large_s:.3f} s"
