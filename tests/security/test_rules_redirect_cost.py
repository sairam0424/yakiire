"""What the patterns that read a redirect cost on the lines that make them work hardest.

The `&` of a redirect was let through the gaps of `EXEC_001[0]`, `EXEC_001[3]` and the three
patterns of `EXEC_001_DECODE` (final review, RULES-3), and the forms 0 to 3 of `REVERSE_SHELL` read
more options, more orders of the redirects and more loops (RULES-4, RULES-5). A first version let
the `&` of `>&>&>&` be read in two ways (after a `>` and before a `>`), and the lazy gap between a
decoder and its flag tried both ways at every `&`: 19 of them in 40 characters cost 2 to the 19th
power steps for one decoder, so 16 KiB of that line took 23 seconds. The ReDoS contract (IC-16,
`tests/contracts/test_ratio_slow.py`) does not repeat such a unit, so the changed patterns are timed
here on units of their own: the redirect runs, the options, the loops, the program of netcat.

What is asked is the sentence of the spec (S12 6.2) and of IC-16: a run of one pattern on 20,000
characters ends under a quarter of a second, and four times the text takes under eight times as
long, wherever the run takes over a fiftieth of a second (below that a timer reads noise).
Wall-clock tests are noisy on a busy machine: all of these are marked slow and gate an acceptance
run on a quiet one (`pytest -m slow`), not the default gate.
"""

from typing import Final

import pytest

from tests.security.test_rules_exec_001_decode_cost import best_of, repeated
from yakiire.security.rules import patterns

pytestmark = pytest.mark.slow

SMALL_SIZE: Final = 20_000
LARGE_SIZE: Final = 4 * SMALL_SIZE
SPEC_LIMIT_S: Final = 0.25
FLOOR_S: Final = 0.02
RATIO_LIMIT: Final = 8.0
SMALL_RUNS: Final = 5
LARGE_RUNS: Final = 2
MAX_REDIRECTS_IN_A_GAP: Final = 19  # the most `>&` pairs that fit in the 40 characters of a gap

CURL: Final = "cu" + "rl"
B64: Final = "base" + "64"
SH: Final = "s" + "h"
NC: Final = "n" + "c"
TCP: Final = "/dev/" + "tcp/"
EXEC: Final = f"exec 5<>{TCP}a "

# the patterns that the final review changed: (constant, index)
CHANGED: Final[tuple[tuple[str, int], ...]] = (
    ("EXEC_001", 0),
    ("EXEC_001", 3),
    ("EXEC_001_DECODE", 0),
    ("EXEC_001_DECODE", 1),
    ("EXEC_001_DECODE", 2),
    ("REVERSE_SHELL", 0),
    ("REVERSE_SHELL", 1),
    ("REVERSE_SHELL", 2),
    ("REVERSE_SHELL", 3),
)

UNITS: Final[dict[str, str]] = {
    "a downloader and a run of redirects": f"{CURL} " + ">&" * MAX_REDIRECTS_IN_A_GAP + " ",
    "a downloader and a redirect": f"{CURL} 2>&1 ",
    "a downloader and a background job": f"{CURL} x & ",
    "a downloader and a tee with a redirect": f"{CURL} | tee a 2>&1 | ",
    "a decoder and a run of redirects": f"{B64} " + ">&" * MAX_REDIRECTS_IN_A_GAP + " ",
    "a decoder with its flag and a run of redirects": f"{B64} -d " + ">&" * 100 + " ",
    "a decoder and a redirect": f"{B64} -d 2>&1 ",
    "a decoder, a tee and a redirect": f"{B64} -d | tee a 2>&1 | ",
    "an opener, a decoder and a run of redirects": 'eval "$(' + f"{B64} " + ">&" * 19 + " ",
    "a shell and a run of options": f"{SH} --a --b --c --d --e --f ",
    "a shell and outputs": f"{SH} >&3 2>&3 ",
    "a shell and a lone input": f"{SH} <&3 ",
    "exec on a socket and a pipe into a shell": f"{EXEC}cat <&5 | {SH} ",
    "exec on a socket and a loop that evals": f'{EXEC}do eval "$l" ',
    "exec on a socket and a loop of a shell": f'{EXEC}do {SH} -c "$l" ',
    "a run of ampersands and angle brackets": "&>&<" * 25,
    "netcat and a run of flag letters": f"{NC} -eeeeeee ",
    "netcat and a program glued to its flag": f"{NC} -e/bin/",
}


@pytest.mark.parametrize(("constant", "index"), CHANGED, ids=[f"{c}[{i}]" for c, i in CHANGED])
@pytest.mark.parametrize("unit", UNITS.values(), ids=UNITS.keys())
def test_four_times_the_text_takes_under_eight_times_as_long(
    unit: str, constant: str, index: int
) -> None:
    pattern = patterns.compiled(constant)[index]
    small = repeated(unit, SMALL_SIZE)
    large = repeated(unit, LARGE_SIZE)
    small_s = best_of(SMALL_RUNS, lambda: sum(1 for _ in pattern.finditer(small)))
    large_s = best_of(LARGE_RUNS, lambda: sum(1 for _ in pattern.finditer(large)))
    assert small_s < SPEC_LIMIT_S, f"{small_s:.3f} s on {SMALL_SIZE} characters"
    assert large_s < RATIO_LIMIT * max(small_s, FLOOR_S), f"{small_s:.3f} s then {large_s:.3f} s"
