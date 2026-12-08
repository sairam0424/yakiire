"""The ratio contract times a constant with the method the source calls it with (IC-16).

Contract text (plan, IC-16) and the lead's reading of it:

    "IC-16 ... ratio tests (4x input under 8x time) for every regex constant of both lanes ..."

    "FIX THE CONTRACT, NOT THE LANES ... the ratio contract times each constant with the harness
    method that matches its production method, at the production anchor ... a constant used in
    several ways is timed in each; a constant that is never called directly ... is timed with
    finditer as the conservative default."

The red the first harness gave came from timing every constant with `finditer`, which is not how
six of them are called. These tests (they time nothing: the timers are scripted) hold what the
harness does for each key: `work_of` calls the method of the key and no other, from the start
offset of the key, and `ratio_problems` times each way of calling a constant once and blames it
under the name of that way.
"""

import re

import pytest

from tests.contracts.ratio_b import (
    ANCHOR_OFFSET,
    FLOOR_S,
    Timer,
    Work,
    ratio_problems,
    work_of,
)
from tests.contracts.usage_b import CALL_METHODS, INDIRECT, OFFSET_MARK

LETTER_A = re.compile("a")
TEXT = "baXa"
SCAN_TEXT = "aXa"
TEXTS = {"space": " " * 10}


def span_of(found: object) -> tuple[int, int] | None:
    """The span of a match, or None for no match (a match object has no equality of its own)."""
    if found is None:
        return None
    assert isinstance(found, re.Match)
    return found.span()


# --- what each key does ---------------------------------------------------------------------------


def test_the_offset_of_an_anchored_call_is_one_past_the_first_character() -> None:
    assert ANCHOR_OFFSET == 1


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("match", None),
        ("match@offset", (1, 2)),
        ("fullmatch", None),
        ("search", (1, 2)),
        ("search@offset", (1, 2)),
    ],
)
def test_a_match_style_call_gives_the_match_the_method_would(
    key: str, expected: tuple[int, int] | None
) -> None:
    assert span_of(work_of(LETTER_A, key)(TEXT)) == expected


def test_match_is_anchored_at_the_start_and_search_is_not() -> None:
    assert work_of(LETTER_A, "match")("ab") is not None
    assert work_of(LETTER_A, "match")("ba") is None
    assert work_of(LETTER_A, "search")("ba") is not None


def test_fullmatch_wants_the_whole_text_and_the_offset_moves_where_it_starts() -> None:
    assert span_of(work_of(LETTER_A, "fullmatch")("a")) == (0, 1)
    assert work_of(LETTER_A, "fullmatch")("aa") is None
    assert span_of(work_of(LETTER_A, "fullmatch@offset")("ba")) == (1, 2)
    assert work_of(LETTER_A, "fullmatch@offset")("ab") is None


def test_an_offset_call_starts_after_the_first_character() -> None:
    assert work_of(LETTER_A, "match")("ab") is not None
    assert work_of(LETTER_A, "match@offset")("ab") is None


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("finditer", 2),
        ("finditer@offset", 1),
        ("findall", ["a", "a"]),
        ("findall@offset", ["a"]),
        ("sub", "X"),
        ("split", ["", "X", ""]),
        (INDIRECT, 2),
    ],
)
def test_a_scan_of_the_whole_text_gives_what_the_method_would(key: str, expected: object) -> None:
    assert work_of(LETTER_A, key)(SCAN_TEXT) == expected


def test_every_method_of_the_lead_has_a_work_and_an_unknown_one_has_none() -> None:
    for method in CALL_METHODS:
        assert callable(work_of(LETTER_A, method))
    with pytest.raises(ValueError, match="subn"):
        work_of(LETTER_A, "subn")
    with pytest.raises(ValueError, match="sorcery"):
        work_of(LETTER_A, f"sorcery{OFFSET_MARK}")


def test_a_pattern_is_read_by_one_method_only() -> None:
    """`\\s*x` is linear asked once, anchored, and quadratic when it is scanned for from every
    start: the work of `match` and the work of `finditer` are not the same work."""
    spaces = " " * 3000
    pattern = re.compile(r"\s*x")
    assert work_of(pattern, "match")(spaces) is None
    assert work_of(pattern, "finditer")(spaces) == 0
    assert work_of(pattern, "search")(spaces) is None


# --- timing the ways of one constant --------------------------------------------------------------


def scripted(times: list[float]) -> Timer:
    """A timer that answers with `times` in turn and fails when asked for more."""
    queue = iter(times)

    def timer(runs: int, work: Work, text: str) -> float:
        return next(queue)

    return timer


def blames(times: list[float], usage: tuple[str, ...]) -> list[str]:
    return ratio_problems("p", re.compile("x"), TEXTS, TEXTS, usage=usage, timer=scripted(times))


def test_each_way_of_calling_a_constant_is_timed() -> None:
    assert blames([0.001, 0.001], ("match", "search")) == []
    assert blames([0.001], ("match",)) == []


def test_a_constant_called_in_two_ways_is_blamed_for_the_way_that_grows() -> None:
    found = blames([0.001, 0.05, 1.0, 0.05, 1.0], ("match", "search"))
    assert len(found) == 1
    assert "[search]" in found[0]
    assert "[match]" not in found[0]


def test_the_blame_names_the_way_of_calling_the_constant_was_timed_in() -> None:
    found = blames([0.05, 1.0, 0.05, 1.0], ("finditer@offset",))
    assert len(found) == 1
    assert "p [finditer@offset] on space" in found[0]


def test_two_keys_that_are_the_same_work_are_timed_once() -> None:
    assert blames([0.001], ("finditer", INDIRECT)) == []
    assert blames([0.001], (INDIRECT, "finditer")) == []


def test_a_run_over_the_spec_limit_ends_that_way_but_the_next_way_is_still_timed() -> None:
    found = blames([0.3, 0.3], ("match", "search"))
    assert len(found) == 2
    assert "[match]" in found[0]
    assert "[search]" in found[1]


def test_without_a_usage_a_constant_is_timed_the_conservative_way() -> None:
    timer = scripted([0.001])
    assert ratio_problems("p", re.compile("x"), TEXTS, TEXTS, timer=timer) == []
    grows = scripted([0.05, 1.0, 0.05, 1.0])
    found = ratio_problems("p", re.compile("x"), TEXTS, TEXTS, timer=grows)
    assert len(found) == 1
    assert f"[{INDIRECT}]" in found[0]


def test_a_small_run_at_the_floor_is_not_followed_by_a_large_one_for_any_way() -> None:
    assert blames([FLOOR_S, FLOOR_S], ("match", "search")) == []
