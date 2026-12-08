"""The regular expressions the ratio test times are all of them, and its arithmetic is exact.

Contract text (plan, IC-16, and S12 6.2):

    "IC-16 ... ratio tests (4x input under 8x time) for every regex constant of both lanes on
    b_inputs (slow-marked; they gate THIS acceptance on a quiet machine) (High)."

    "wherever a run takes over 0.02 s, the run at four times the length takes under 8 times as
    long." (S12 6.2, on the 25 inputs `B(n)`.)

A ratio test that timed only the regexes it happened to know would pass while a new one went
quadratic. These tests (not slow: they time nothing) hold the list of regexes to the source of
both lanes: every `re.compile` call of the two packages whose pattern is written out must be one of
the regexes found by name, and every module that builds one from parts must give at least one. They
also hold the arithmetic of the verdict to its edges: "over 0.02 s" is exclusive and "under eight
times" is exclusive.
"""

import ast
import gc
import re
from pathlib import Path

import pytest

from tests.contracts.ratio_b import (
    BLAME_AT_ONCE_S,
    FLOOR_S,
    LANE_PACKAGES,
    LARGE_SIZE,
    MEASURES_TO_BLAME,
    RATIO_LIMIT,
    SLOW_RUN_S,
    SMALL_SIZE,
    SPEC_LIMIT_S,
    Clock,
    RegexTarget,
    Timer,
    Work,
    best_of,
    discover_patterns,
    ratio_problem,
    ratio_problems,
)
from tests.support.paths import SRC

TARGETS = discover_patterns()


def lane_sources() -> list[tuple[str, Path]]:
    """(module name, file) of every Python file of the two lanes."""
    found: list[tuple[str, Path]] = []
    for package in LANE_PACKAGES:
        folder = SRC / Path(*package.split("."))
        for path in sorted(folder.rglob("*.py")):
            parts = path.relative_to(SRC).with_suffix("").parts
            name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
            found.append((name, path))
    return found


def compile_sites(path: Path) -> list[ast.expr | None]:
    """The first argument of every call of `re.compile` in `path` (None when it has none)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[ast.expr | None] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        is_compile = (
            isinstance(function, ast.Attribute)
            and function.attr == "compile"
            and isinstance(function.value, ast.Name)
            and function.value.id == "re"
        )
        if is_compile:
            found.append(node.args[0] if node.args else None)
    return found


# --- the verdict of the ratio ---------------------------------------------------------------------


def test_the_sizes_are_the_four_times_of_the_plan() -> None:
    assert SMALL_SIZE == 20_000
    assert LARGE_SIZE == 4 * SMALL_SIZE
    assert FLOOR_S == 0.02
    assert RATIO_LIMIT == 8.0


def test_a_small_run_at_the_floor_or_below_is_never_blamed() -> None:
    assert ratio_problem("p", "i", 0.02, 100.0) is None
    assert ratio_problem("p", "i", 0.0, 100.0) is None


def test_a_small_run_over_the_floor_is_blamed_when_the_large_one_takes_eight_times_or_more() -> (
    None
):
    small = 0.03
    assert ratio_problem("p", "i", small, small * 8.0 - 0.001) is None
    assert ratio_problem("p", "i", small, small * 8.0) is not None
    assert ratio_problem("p", "i", small, small * 16.0) is not None


def test_a_linear_pattern_is_not_blamed() -> None:
    assert ratio_problem("p", "i", 0.05, 0.2) is None
    assert ratio_problem("p", "i", 0.05, 0.05) is None


def test_the_blame_names_the_pattern_the_input_and_both_times() -> None:
    blame = ratio_problem("the-pattern", "the-input", 0.05, 1.0)
    assert blame is not None
    for part in ("the-pattern", "the-input", "0.050", "1.000", "20.0"):
        assert part in blame


# --- the list of regexes --------------------------------------------------------------------------


def test_both_lanes_and_their_shared_leaves_are_searched() -> None:
    assert LANE_PACKAGES == ("yakiire.core.skillfmt", "yakiire.core.lint", "yakiire.security")
    assert any(target.module.startswith("yakiire.core.skillfmt") for target in TARGETS)
    assert any(target.module.startswith("yakiire.core.lint") for target in TARGETS)
    assert any(target.module.startswith("yakiire.security") for target in TARGETS)
    assert any(target.module.startswith("yakiire.security.rules.") for target in TARGETS)
    assert any(target.module.startswith("yakiire.core.lint.rules.") for target in TARGETS)
    assert any(target.module == "yakiire.core.skillfmt.constants" for target in TARGETS)


def test_every_target_is_a_compiled_pattern_with_a_unique_label() -> None:
    assert all(isinstance(target.pattern, re.Pattern) for target in TARGETS)
    labels = [target.label for target in TARGETS]
    assert len(labels) == len(set(labels))
    assert all(label.startswith("yakiire.") for label in labels)


def test_the_catalogue_of_the_scanner_is_there_name_by_name() -> None:
    labels = {target.label for target in TARGETS}
    for name in ("INJ_001", "EXEC_001", "WS_PAD_V", "NET_001", "DEP_002"):
        assert any(f"compiled({name!r})" in label for label in labels), name


def test_the_constants_of_the_linter_are_there_by_name() -> None:
    labels = {target.label for target in TARGETS}
    for name in ("TRIGGER_RE", "PRONOUN_RE", "NAME_RE", "VERIFY_RE", "IGNORE_RE"):
        assert any(label.endswith(f".{name}") for label in labels), name


@pytest.mark.parametrize("module_and_path", lane_sources(), ids=lambda item: item[0])
def test_every_written_out_pattern_of_the_source_is_in_the_list(
    module_and_path: tuple[str, Path],
) -> None:
    module, path = module_and_path
    sites = compile_sites(path)
    known = {target.pattern.pattern for target in TARGETS}
    mine = [target for target in TARGETS if target.module == module]
    missing: list[str] = []
    for site in sites:
        if isinstance(site, ast.Constant) and isinstance(site.value, str):
            if site.value not in known:
                missing.append(site.value)
        elif not mine:
            missing.append(f"a pattern built from parts at line {getattr(site, 'lineno', '?')}")
    assert missing == []


def test_the_list_is_longer_than_the_number_of_written_out_patterns() -> None:
    written = {
        site.value
        for _, path in lane_sources()
        for site in compile_sites(path)
        if isinstance(site, ast.Constant) and isinstance(site.value, str)
    }
    assert len(written) >= 40
    assert len(TARGETS) >= len(written)


def test_a_target_knows_where_it_came_from() -> None:
    target = RegexTarget(label="yakiire.a.b.X", module="yakiire.a.b", pattern=re.compile("x"))
    assert target.label.endswith("X")


# --- the timing -----------------------------------------------------------------------------------


def test_best_of_runs_the_work_as_often_as_asked_on_the_text_given() -> None:
    seen: list[str] = []

    def work(text: str) -> object:
        seen.append(text)
        return None

    assert best_of(4, work, "abc") >= 0.0
    assert seen == ["abc"] * 4


def run_clock(origin: float, *durations: float) -> Clock:
    """A clock for `best_of`: it is read twice for each run, at the start and at the end, and the
    runs follow each other, the n-th one `durations[n]` long. The durations are binary fractions,
    so every difference is exact and nothing here waits for a real clock."""
    stamps: list[float] = []
    now = origin
    for duration in durations:
        stamps += [now, now + duration]
        now += duration
    return iter(stamps).__next__


def test_best_of_is_the_shortest_run_not_the_sum_or_the_last() -> None:
    clock = run_clock(2.0, 0.125, 0.0625, 0.1875)
    assert best_of(3, lambda text: None, "x", clock=clock) == 0.0625


def test_the_collector_is_off_while_the_work_runs_and_back_on_after() -> None:
    states: list[bool] = []

    def work(text: str) -> object:
        states.append(gc.isenabled())
        return None

    assert gc.isenabled()
    best_of(2, work, "x")
    assert states == [False, False]
    assert gc.isenabled()


def test_a_collector_that_was_off_stays_off() -> None:
    gc.disable()
    try:
        best_of(1, lambda text: None, "x")
        assert not gc.isenabled()
    finally:
        gc.enable()


def test_the_collector_is_back_on_after_work_that_raises() -> None:
    def work(text: str) -> object:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        best_of(1, work, "x")
    assert gc.isenabled()


def test_every_pattern_is_listed_once() -> None:
    assert len({id(target.pattern) for target in TARGETS}) == len(TARGETS)


def test_the_patterns_a_cached_function_builds_are_found_by_their_function() -> None:
    labels = {target.label for target in TARGETS}
    for function in (
        "_hidden_pattern()",
        "_url_pattern()",
        "_installer_pattern()",
        "_literal_pattern()",
    ):
        assert any(label.endswith(function) for label in labels), function


# --- a blame must hold twice ----------------------------------------------------------------------

TEXTS = {"space": " " * 10}


def scripted(times: list[float]) -> Timer:
    """A timer that answers with `times` in turn and fails when asked for more."""
    queue = iter(times)

    def timer(runs: int, work: Work, text: str) -> float:
        return next(queue)

    return timer


def blames(times: list[float]) -> list[str]:
    return ratio_problems("p", re.compile("x"), TEXTS, TEXTS, timer=scripted(times))


def test_two_measures_in_a_row_are_needed_to_blame() -> None:
    assert MEASURES_TO_BLAME == 2


def test_a_pattern_whose_small_run_is_under_the_floor_is_timed_once_and_not_blamed() -> None:
    assert blames([0.001]) == []


def test_a_pattern_in_proportion_is_timed_twice_and_not_blamed() -> None:
    assert blames([0.05, 0.1]) == []


def test_a_pattern_that_grows_in_two_measures_in_a_row_is_blamed_once() -> None:
    found = blames([0.05, 1.0, 0.05, 1.0])
    assert len(found) == 1
    assert "space" in found[0]


def test_a_blame_that_the_second_measure_does_not_repeat_is_dropped() -> None:
    assert blames([0.05, 1.0, 0.05, 0.1]) == []
    assert blames([0.05, 1.0, 0.001]) == []


def test_a_run_that_is_not_noise_ends_the_timing() -> None:
    calls: list[str] = []

    def work(text: str) -> object:
        calls.append(text)
        return None

    clock = run_clock(0.0, *[SLOW_RUN_S] * 5)
    assert best_of(5, work, "x", clock=clock) == SLOW_RUN_S
    assert calls == ["x"]


def test_a_run_just_under_the_slow_limit_is_noise_and_the_timing_goes_on() -> None:
    calls: list[str] = []

    def work(text: str) -> object:
        calls.append(text)
        return None

    clock = run_clock(0.0, *[0.125] * 5)
    assert best_of(5, work, "x", clock=clock) == 0.125
    assert len(calls) == 5


def test_the_slow_limit_is_two_tenths_of_a_second() -> None:
    assert SLOW_RUN_S == 0.2
    short: list[str] = []
    long: list[str] = []

    def short_work(text: str) -> object:
        short.append(text)
        return None

    def long_work(text: str) -> object:
        long.append(text)
        return None

    just_under = run_clock(0.0, *[0.1875] * 5)
    assert best_of(5, short_work, "x", clock=just_under) == 0.1875
    assert len(short) == 5
    at_the_limit = run_clock(0.0, *[0.2] * 5)
    assert best_of(5, long_work, "x", clock=at_the_limit) == 0.2
    assert len(long) == 1


def test_a_slow_run_after_short_ones_ends_the_timing_and_the_shortest_run_stays() -> None:
    calls: list[str] = []

    def work(text: str) -> object:
        calls.append(text)
        return None

    clock = run_clock(0.0, 0.125, 0.25, 0.0625)
    assert best_of(5, work, "x", clock=clock) == 0.125
    assert len(calls) == 2


def test_a_run_at_the_spec_limit_at_the_small_size_is_blamed_at_once_and_ends_the_pattern() -> None:
    two = {"first-input": "x", "second-input": "y"}
    timer = scripted([BLAME_AT_ONCE_S])
    found = ratio_problems("p", re.compile("x"), two, two, timer=timer)
    assert len(found) == 1
    assert "first-input" in found[0]
    assert str(SPEC_LIMIT_S) in found[0]


def test_a_run_just_under_the_spec_limit_is_timed_the_usual_way() -> None:
    assert blames([0.24, 1.0]) == []


def test_a_small_run_exactly_at_the_floor_is_not_followed_by_a_large_one() -> None:
    assert blames([FLOOR_S]) == []
