"""Linear-time guard (S05 5.7): no input of one mebibyte may make a rule or the whole layer slow.

The first draft of rule R4 was quadratic (minutes at 1 MiB). Bounds are the spec's own: under
0.5 s for any single rule and under 1 s for `redact_text`, best of three runs on a busy laptop.
"""

import time
from collections.abc import Callable

import pytest

from yakiire.core.redact import MAX_INPUT_CHARS, RULES, Rule, redact_text

RULE_LIMIT_SECONDS = 0.5
WHOLE_LIMIT_SECONDS = 1.0
RUNS = 3

ZERO_WIDTH_SPACE = chr(0x200B)

UNITS = {
    "a-": "a-",
    "a.": "a.",
    "a": "a",
    "space": " ",
    "scheme-colon": "x://a:",
    "api_key=": "api_key=",
    "bearer": "bearer ",
    "cookie": "cookie: ",
    "jwt-start": "ey" + "A" * 17 + ".",
    "pem-header": "-----BEGIN ",
    "pem-header-run": "-----BEGIN " + "A" * 40 + " ",
    "r4-worst-case": "a." * 16 + "://" + "u" * 256 + ":" + "p" * 1024 + " ",
    "a=": "a=",
    "token=$": "token=$ ",
    "name-at-cap": "a" * 58 + "token" + " ",
    "--token": "--token ",
    "r7-spaces": "token" + " " * 8 + "=" + " " * 8 + "abc ",
    "non-ascii-accent": "é-",
    "zero-width": "a" + ZERO_WIDTH_SPACE,
    "full-width": "ｋ＝",
}


def expand(unit: str) -> str:
    return (unit * (MAX_INPUT_CHARS // len(unit) + 1))[:MAX_INPUT_CHARS]


def best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


@pytest.mark.slow
@pytest.mark.parametrize("unit_name", sorted(UNITS))
def test_whole_redaction_is_fast_on_a_mebibyte(unit_name: str) -> None:
    text = expand(UNITS[unit_name])
    assert len(text) == MAX_INPUT_CHARS
    assert best_of(RUNS, lambda: redact_text(text)) < WHOLE_LIMIT_SECONDS


@pytest.mark.slow
@pytest.mark.parametrize("unit_name", sorted(UNITS))
@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.name)
def test_every_rule_alone_is_fast_on_a_mebibyte(unit_name: str, rule: Rule) -> None:
    text = expand(UNITS[unit_name])
    assert best_of(RUNS, lambda: list(rule.find(text))) < RULE_LIMIT_SECONDS
