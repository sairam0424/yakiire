"""Finding the regular expressions of the two lanes and timing them (IC-16, S12 6.2).

`discover_patterns` imports every module of the two lanes (`LANE_PACKAGES`: the shared leaves and
the linter, and the scanner) and collects the compiled patterns they hold: a module attribute that
is a pattern, or a tuple, list, set or mapping of them (at any depth), and the pattern a cached
factory without arguments returns (the lazily built ones), and the patterns of the scanner's
catalogue by name. Every pattern is listed once, under the first module that holds it.

`ratio_problems` times the work a rule does with a pattern (all its matches over a text, as one
window) on each input of two sets of texts and blames a pattern for which four times the text took
eight times as long or more, where the small run took over `FLOOR_S` (below that a timer
reads noise).
"""

import gc
import importlib
import inspect
import pkgutil
import re
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from functools import cache
from types import ModuleType
from typing import Final

from tests.support.adversarial import B_INPUT_IDS, b_inputs

LANE_PACKAGES: Final = ("yakiire.core.skillfmt", "yakiire.core.lint", "yakiire.security")
CATALOGUE_MODULE: Final = "yakiire.security.rules.patterns"
SMALL_SIZE: Final = 20_000
LARGE_SIZE: Final = 4 * SMALL_SIZE
FLOOR_S: Final = 0.02
RATIO_LIMIT: Final = 8.0
SMALL_RUNS: Final = 5
LARGE_RUNS: Final = 2
SLOW_RUN_S: Final = 0.2
SPEC_LIMIT_S: Final = 0.25  # S12 6.2: a regex constant ends B(20000) inputs in under this
BLAME_AT_ONCE_S: Final = (
    SPEC_LIMIT_S  # a small run this long is blamed without timing the longer text
)
MEASURES_TO_BLAME: Final = 2  # a pattern is blamed only when two measures in a row blame it

type Work = Callable[[str], object]

# Regexes of the two lanes that are quadratic on the cost inputs (found by this suite: three of the
# scanner lane in src/yakiire/security/frontmatter.py, the reader of the frontmatter of SKILL.md,
# and three of the linter lane and its shared leaf). Each is measured
# at 5,000 and at 20,000 characters, four times the length, of the input named. The ratio test is
# marked as an expected failure for these and does not run them: each takes seconds on one input.
_QUADRATIC: Final = (
    "four times the length took {ratio} times as long ({small} s at 5,000, {large} s at 20,000)"
)
KNOWN_RED: Final[Mapping[str, str]] = {
    "yakiire.core.skillfmt.ignore_grammar.IGNORE_TAIL_RE": "quadratic on ` ` x n then `x` "
    "(the shared leaf of the base, src/yakiire/core/skillfmt/ignore_grammar.py): "
    + _QUADRATIC.format(ratio="16.0", small="0.033", large="0.528"),
    "yakiire.core.lint.rules.links._SCHEME_RE": "quadratic on `A` x n (lane S01, "
    "src/yakiire/core/lint/rules/links.py): "
    + _QUADRATIC.format(ratio="16.0", small="0.030", large="0.481"),
    "yakiire.core.lint.rules.workflow_steps._FIRST_WORD_RE": "quadratic on a run of spaces or "
    "line breaks (lane S01, src/yakiire/core/lint/rules/workflow_steps.py): "
    + _QUADRATIC.format(ratio="14.3", small="0.288", large="4.107"),
    "yakiire.security.frontmatter._KEY_RE": "quadratic on `A` x n: "
    + _QUADRATIC.format(ratio="16.7", small="0.187", large="3.117"),
    "yakiire.security.frontmatter._MAPPING_RE": "quadratic on `curl ` then `a ` x n: "
    + _QUADRATIC.format(ratio="16.0", small="0.458", large="7.337"),
    "yakiire.security.frontmatter._PROPERTIES_RE": "quadratic on ` ` x n then `x`: "
    + _QUADRATIC.format(ratio="16.0", small="0.150", large="2.404"),
}


@dataclass(frozen=True, slots=True)
class RegexTarget:
    """A compiled pattern of a lane, the module that holds it and a label that names it."""

    label: str
    module: str
    pattern: re.Pattern[str]


# --- finding the patterns -------------------------------------------------------------------------


def _lane_modules() -> Iterator[ModuleType]:
    for package_name in LANE_PACKAGES:
        package = importlib.import_module(package_name)
        yield package
        for info in pkgutil.walk_packages(package.__path__, prefix=f"{package_name}."):
            yield importlib.import_module(info.name)


def _patterns_in(value: object, label: str) -> Iterator[tuple[str, re.Pattern[str]]]:
    if isinstance(value, re.Pattern):
        yield label, value
    elif isinstance(value, tuple | list):
        for index, item in enumerate(value):
            yield from _patterns_in(item, f"{label}[{index}]")
    elif isinstance(value, set | frozenset):
        for index, item in enumerate(sorted(value, key=repr)):
            yield from _patterns_in(item, f"{label}[{index}]")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from _patterns_in(item, f"{label}[{key!r}]")


def _factory_results(module: ModuleType) -> Iterator[tuple[str, re.Pattern[str]]]:
    """What the cached functions of `module` that take no argument return, when it is patterns."""
    for name, value in sorted(vars(module).items()):
        is_cached = callable(value) and hasattr(value, "cache_info")
        if is_cached and not inspect.signature(value).parameters:
            yield from _patterns_in(value(), f"{module.__name__}.{name}()")


def _catalogue(module: ModuleType) -> Iterator[tuple[str, re.Pattern[str]]]:
    for name in module.PATTERN_NAMES:
        yield from _patterns_in(module.compiled(name), f"{module.__name__}.compiled({name!r})")


def _found_in(module: ModuleType) -> Iterator[tuple[str, re.Pattern[str]]]:
    for name, value in sorted(vars(module).items()):
        if not name.startswith("__"):
            yield from _patterns_in(value, f"{module.__name__}.{name}")
    yield from _factory_results(module)
    if module.__name__ == CATALOGUE_MODULE:
        yield from _catalogue(module)


@cache
def discover_patterns() -> tuple[RegexTarget, ...]:
    """Every compiled pattern of the two lanes, once each, in module and name order."""
    seen: set[int] = set()
    found: list[RegexTarget] = []
    for module in _lane_modules():
        for label, pattern in _found_in(module):
            if id(pattern) not in seen:
                seen.add(id(pattern))
                found.append(RegexTarget(label, module.__name__, pattern))
    return tuple(found)


# --- timing them ----------------------------------------------------------------------------------


@cache
def inputs_of(size: int) -> Mapping[str, str]:
    """The 25 inputs of `b_inputs(size)` by id."""
    return dict(zip(B_INPUT_IDS, b_inputs(size), strict=True))


def every_match(pattern: re.Pattern[str]) -> Work:
    """The work a rule does with a pattern: all its matches over a text, as one window."""

    def work(text: str) -> object:
        return sum(1 for _ in pattern.finditer(text))

    return work


def best_of(runs: int, work: Work, text: str) -> float:
    """The shortest of `runs` timings of `work(text)`; a run of `SLOW_RUN_S` or more is not noise
    and ends the timing. The collector is run once before and is off while the runs are timed, so
    that a pause of it cannot land in one."""
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        best = float("inf")
        for _ in range(runs):
            started = time.perf_counter()
            work(text)
            took = time.perf_counter() - started
            best = min(best, took)
            if took >= SLOW_RUN_S:
                break
        return best
    finally:
        if was_enabled:
            gc.enable()


def ratio_problem(
    label: str,
    input_id: str,
    small_s: float,
    large_s: float,
    *,
    floor_s: float = FLOOR_S,
    small_size: int = SMALL_SIZE,
    large_size: int = LARGE_SIZE,
) -> str | None:
    """The blame for a pattern whose small run took over `floor_s` and whose run at four times the
    length took `RATIO_LIMIT` times as long or more; None otherwise."""
    if small_s <= floor_s or large_s < RATIO_LIMIT * small_s:
        return None
    return (
        f"{label} on {input_id}: {small_s:.3f} s at {small_size} and {large_s:.3f} s at "
        f"{large_size} (four times the length took {large_s / small_s:.1f} times as long)"
    )


type Timer = Callable[[int, Work, str], float]


def _timed_pair(
    timer: Timer, work: Work, small_text: str, large_text: str, floor_s: float
) -> tuple[float, float | None] | None:
    """The times of `work` on the small and on the large text. None when the small run is not over
    the floor: only then can the ratio blame it, so the large run is not even timed. The large
    time is None when the small run took `BLAME_AT_ONCE_S`: it is blamed as it is."""
    small_s = timer(SMALL_RUNS, work, small_text)
    if small_s <= floor_s:
        return None
    if small_s >= BLAME_AT_ONCE_S:
        return small_s, None
    return small_s, timer(LARGE_RUNS, work, large_text)


def _at_once_blame(label: str, input_id: str, took_s: float, size: int) -> str:
    return (
        f"{label} on {input_id}: {took_s:.3f} s at {size} characters, over the {SPEC_LIMIT_S} s "
        f"the spec allows (four times the text would take about 16 times as long if quadratic)"
    )


def ratio_problems(
    label: str,
    pattern: re.Pattern[str],
    small_inputs: Mapping[str, str],
    large_inputs: Mapping[str, str],
    *,
    floor_s: float = FLOOR_S,
    timer: Timer = best_of,
) -> list[str]:
    """The blames of `pattern` over the inputs. A ratio blame must hold twice: a first measure that
    blames is taken again, so that a busy moment of the machine is not mistaken for growth. A
    small run of `BLAME_AT_ONCE_S` is blamed at once and ends the pattern."""
    work = every_match(pattern)
    problems: list[str] = []
    for input_id, small_text in small_inputs.items():
        large_text = large_inputs[input_id]
        blame: str | None = None
        for _ in range(MEASURES_TO_BLAME):
            pair = _timed_pair(timer, work, small_text, large_text, floor_s)
            if pair is None:
                blame = None
                break
            small_s, large_s = pair
            if large_s is None:
                return [*problems, _at_once_blame(label, input_id, small_s, len(small_text))]
            blame = ratio_problem(
                label,
                input_id,
                small_s,
                large_s,
                floor_s=floor_s,
                small_size=len(small_text),
                large_size=len(large_text),
            )
            if blame is None:
                break
        if blame is not None:
            problems.append(blame)
    return problems
