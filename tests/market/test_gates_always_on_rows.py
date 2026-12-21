"""The five always-on rows A1..A5 at, just below and just above every threshold.

DERIVED: the spec has one table line for each of these rows (S02 5.7: A1 56 d, A2 four weekly
scores of 0.85 with gaps breaking the streak, A3 a share of 0.25, A4 100 skills and 40,000
characters, A5 a canary only when required) and no oracle number, so every expectation here is
written from that line and from first principles, not read back from the module. The tests are
named `test_derived_*` for that reason. The A4 wording of a missing budget input and the meaning
of the A2 `weeks` count (the length of the good streak that ends at the newest week) are
PROPOSALs of the module and are pinned here as such.

A test-local `recompute(row)` reads only `observed` and `threshold` of a stored row and must equal
`row.passed` for every row this module builds. Three property tests compare A1, A2 and A3 with a
second implementation written against the raw evidence (seconds, the sorted weeks, integer
cross-multiplication) and not against the module's arithmetic.

Mutation check: an A2 that accepts three weeks, an A2 that ignores the seven-day gap, an A3 with
`>` instead of `>=`, an A4 with 101 skills allowed, an A4 that passes when the budget is None and
an A5 that ignores `require_canary` each turn a test below red.
"""

import dataclasses
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market import gate_always_on
from yakiire.market.config_model import (
    DEFAULT_CONFIG,
    EffectiveGates,
    effective_gates,
    tier_settings,
)
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    GateEvidence,
    GateRow,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.models import Tier
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
ONE_SECOND: Final = timedelta(seconds=1)
ONE_DAY: Final = timedelta(days=1)
SECONDS_PER_DAY: Final = 86_400
CORE: Final = effective_gates(DEFAULT_CONFIG, Tier.CORE)
ALWAYS_ON: Final = effective_gates(DEFAULT_CONFIG, Tier.ALWAYS_ON)
ALWAYS_ON_SETTINGS: Final = tier_settings(DEFAULT_CONFIG, Tier.ALWAYS_ON)
# The spec's own numbers for the default always-on tier (S02 5.7 gate table and 4.2 config).
TENURE_DAYS: Final = 56
STREAK_WEEKS: Final = 4
QUALITY_FLOOR: Final = 0.85
REACH_SHARE: Final = 0.25
MAX_SKILLS: Final = 100
MAX_CHARS: Final = 40_000
MONDAY: Final = date(2026, 10, 26)
GOOD: Final = 0.90
ROW_NAMES: Final = ("tenure", "quality streak", "reach", "budget", "canary")
ROW_KEYS: Final = {
    "A1": (("tenure_days",), ("min_core_tenure_days",)),
    "A2": (("weeks", "newest_week"), ("consecutive_weeks", "min_composite")),
    "A3": (("users_28d", "active_users_28d", "share"), ("min_share_28d",)),
    "A4": (("skills_total", "chars_total"), ("max_skills", "listing_budget_chars")),
    "A5": (("canary_passed",), ("require_canary",)),
}


def _evidence(**changes: Any) -> GateEvidence:
    ev = parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())
    return dataclasses.replace(ev, **changes)


def _gates(gates: EffectiveGates = ALWAYS_ON, **changes: Any) -> EffectiveGates:
    return dataclasses.replace(gates, **changes)


def _week(day: int, composite: float | None = GOOD, *, provisional: bool = False) -> WeeklyQuality:
    return WeeklyQuality(MONDAY + timedelta(days=day), composite, provisional)


def _weeks(*offsets: int, composite: float | None = GOOD) -> tuple[WeeklyQuality, ...]:
    return tuple(_week(7 * offset, composite) for offset in offsets)


def _usage(users: int, active: int) -> UsageEvidence:
    return UsageEvidence(
        users_28d=users, teams_28d=2, active_users_28d=active, p95_users_28d_in_tier=None
    )


def _budget(skills: tuple[int, int], chars: tuple[int, int]) -> AlwaysOnBudget:
    return AlwaysOnBudget(
        existing_skills=skills[0],
        existing_listing_chars=chars[0],
        candidate_skills=skills[1],
        candidate_listing_chars=chars[1],
    )


def _a1(entered_at: datetime, gates: EffectiveGates = ALWAYS_ON, now: datetime = NOW) -> GateRow:
    return gate_always_on.a1_tenure(_evidence(tier_entered_at=entered_at), gates, now)


def _a2(weeks: tuple[WeeklyQuality, ...], gates: EffectiveGates = ALWAYS_ON) -> GateRow:
    return gate_always_on.a2_quality_streak(_evidence(weekly_quality=weeks), gates)


def _a3(users: int, active: int, gates: EffectiveGates = ALWAYS_ON) -> GateRow:
    return gate_always_on.a3_reach(_evidence(usage=_usage(users, active)), gates)


def _a4(
    budget: AlwaysOnBudget | None, *, max_skills: int = MAX_SKILLS, max_chars: int = MAX_CHARS
) -> GateRow:
    return gate_always_on.a4_budget(ALWAYS_ON, budget, max_skills=max_skills, max_chars=max_chars)


def _a5(canary: bool | None, gates: EffectiveGates = ALWAYS_ON) -> GateRow:
    return gate_always_on.a5_canary(_evidence(canary_passed=canary), gates)


def recompute(row: GateRow) -> bool:
    """`passed` from the stored `observed` and `threshold` alone, as the V6 check does."""
    seen, bar = row.observed, row.threshold
    match row.id:
        case "A1":
            return bool(seen["tenure_days"] >= bar["min_core_tenure_days"])
        case "A2":
            return bool(seen["weeks"] >= bar["consecutive_weeks"])
        case "A3":
            share = seen["share"]
            return bool(share is not None and share >= bar["min_share_28d"])
        case "A4":
            if "reason" in seen:
                return False
            return bool(
                seen["skills_total"] <= bar["max_skills"]
                and seen["chars_total"] <= bar["listing_budget_chars"]
            )
        case "A5":
            return bool(not bar["require_canary"] or seen["canary_passed"] is True)
    raise AssertionError(f"no recompute for {row.id}")


def _verify(row: GateRow, expected: bool) -> None:
    assert row.passed is expected
    assert recompute(row) is expected


def test_derived_default_gates_carry_the_spec_numbers() -> None:
    assert ALWAYS_ON.min_core_tenure_days == TENURE_DAYS
    assert ALWAYS_ON.quality_consecutive_weeks == STREAK_WEEKS
    assert ALWAYS_ON.quality_min_composite == QUALITY_FLOOR
    assert ALWAYS_ON.reach_min_share_28d == REACH_SHARE
    assert ALWAYS_ON.require_canary is False
    assert ALWAYS_ON_SETTINGS.max_skills == MAX_SKILLS
    assert ALWAYS_ON_SETTINGS.listing_budget_chars == MAX_CHARS


def test_derived_row_ids_are_the_five_always_on_rows() -> None:
    assert gate_always_on.ALWAYS_ON_ROW_IDS == ("A1", "A2", "A3", "A4", "A5")
    assert MONDAY.weekday() == 0


def test_derived_rows_carry_their_id_name_and_the_contract_keys() -> None:
    rows = (
        _a1(NOW - timedelta(days=TENURE_DAYS)),
        _a2(_weeks(0, 1, 2, 3)),
        _a3(25, 100),
        _a4(_budget((1, 1), (10, 10))),
        _a5(None),
    )
    assert tuple(row.id for row in rows) == gate_always_on.ALWAYS_ON_ROW_IDS
    assert tuple(row.name for row in rows) == ROW_NAMES
    for row in rows:
        observed_keys, threshold_keys = ROW_KEYS[row.id]
        assert tuple(row.observed) == observed_keys
        assert tuple(row.threshold) == threshold_keys


# A1 tenure


@pytest.mark.parametrize(
    ("age", "expected", "days"),
    [
        pytest.param(timedelta(days=TENURE_DAYS), True, 56, id="exactly-56-days"),
        pytest.param(timedelta(days=TENURE_DAYS) + ONE_SECOND, True, 56, id="56-days-and-1s"),
        pytest.param(timedelta(days=TENURE_DAYS) - ONE_SECOND, False, 55, id="56-days-minus-1s"),
        pytest.param(timedelta(days=1), False, 1, id="one-day"),
        pytest.param(timedelta(0), False, 0, id="entered-now"),
        pytest.param(timedelta(days=400), True, 400, id="long-tenure"),
        pytest.param(-ONE_DAY, False, -1, id="entered-in-the-future"),
    ],
)
def test_derived_a1_tenure_is_whole_days_since_the_tier_was_entered(
    age: timedelta, expected: bool, days: int
) -> None:
    row = _a1(NOW - age)
    _verify(row, expected)
    assert row.observed["tenure_days"] == days
    assert row.threshold["min_core_tenure_days"] == TENURE_DAYS


def test_derived_a1_reads_the_minimum_from_the_gates() -> None:
    gates = _gates(min_core_tenure_days=7)
    _verify(_a1(NOW - timedelta(days=7), gates), True)
    _verify(_a1(NOW - timedelta(days=7) + ONE_SECOND, gates), False)


def test_derived_a1_refuses_a_naive_clock_and_a_tier_with_no_tenure_gate() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        _a1(NOW, now=datetime(2026, 12, 20))
    with pytest.raises(ValueError, match="min_core_tenure_days"):
        _a1(NOW, CORE)


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(seconds=st.integers(min_value=-3 * 56 * SECONDS_PER_DAY, max_value=3 * 56 * SECONDS_PER_DAY))
def test_derived_a1_agrees_with_a_second_count_of_the_seconds(seconds: int) -> None:
    row = _a1(NOW - timedelta(seconds=seconds))
    assert row.passed is (seconds >= TENURE_DAYS * SECONDS_PER_DAY)
    assert recompute(row) is row.passed


# A2 quality streak


def test_derived_a2_four_adjacent_good_weeks_pass() -> None:
    row = _a2(_weeks(0, 1, 2, 3))
    _verify(row, True)
    assert row.observed["weeks"] == 4
    assert row.observed["newest_week"] == "2026-11-16"
    assert row.threshold["consecutive_weeks"] == STREAK_WEEKS
    assert row.threshold["min_composite"] == QUALITY_FLOOR


def test_derived_a2_more_weeks_than_asked_pass_and_an_old_bad_week_does_not_count() -> None:
    _verify(_a2(_weeks(0, 1, 2, 3, 4, 5)), True)
    older_bad = (_week(0, 0.10), *_weeks(1, 2, 3, 4))
    row = _a2(older_bad)
    _verify(row, True)
    assert row.observed["weeks"] == 4


@pytest.mark.parametrize("count", [1, 2, 3])
def test_derived_a2_fewer_than_four_weeks_fail(count: int) -> None:
    row = _a2(_weeks(*range(count)))
    _verify(row, False)
    assert row.observed["weeks"] == count
    assert row.observed["newest_week"] == (MONDAY + timedelta(days=7 * (count - 1))).isoformat()


def test_derived_a2_no_weeks_at_all_has_no_newest_week() -> None:
    row = _a2(())
    _verify(row, False)
    assert row.observed["weeks"] == 0
    assert row.observed["newest_week"] is None


@pytest.mark.parametrize(
    ("offsets", "streak"),
    [
        pytest.param((0, 1, 3, 4), 2, id="a-missing-week-in-the-middle"),
        pytest.param((0, 2, 3, 4), 3, id="a-missing-week-at-the-start"),
        pytest.param((0, 1, 2, 4), 1, id="a-missing-week-before-the-newest"),
        pytest.param((0, 3, 6, 9), 1, id="three-weeks-between-each"),
    ],
)
def test_derived_a2_a_gap_breaks_the_streak(offsets: tuple[int, ...], streak: int) -> None:
    row = _a2(_weeks(*offsets))
    _verify(row, False)
    assert row.observed["weeks"] == streak


def test_derived_a2_eight_days_apart_is_not_adjacent() -> None:
    weeks = (_week(0), _week(7), _week(14), _week(22))
    row = _a2(weeks)
    _verify(row, False)
    assert row.observed["weeks"] == 1


def test_derived_a2_a_provisional_week_breaks_the_streak_wherever_it_sits() -> None:
    base = list(_weeks(0, 1, 2, 3))
    for index in range(4):
        weeks = list(base)
        weeks[index] = _week(7 * index, GOOD, provisional=True)
        _verify(_a2(tuple(weeks)), False)


def test_derived_a2_an_unknown_composite_breaks_the_streak() -> None:
    weeks = (*_weeks(0, 1, 2), _week(21, None))
    row = _a2(weeks)
    _verify(row, False)
    assert row.observed["weeks"] == 0


def test_derived_a2_the_floor_is_inclusive_and_read_from_the_gates() -> None:
    _verify(_a2(_weeks(0, 1, 2, 3, composite=QUALITY_FLOOR)), True)
    _verify(_a2(_weeks(0, 1, 2, 3, composite=0.8499)), False)
    stricter = _gates(quality_min_composite=0.95)
    _verify(_a2(_weeks(0, 1, 2, 3), stricter), False)
    _verify(_a2(_weeks(0, 1, 2, 3, composite=0.95), stricter), True)


def test_derived_a2_a_weak_oldest_or_newest_week_fails_with_the_streak_it_saw() -> None:
    oldest_weak = _a2((_week(0, 0.84), *_weeks(1, 2, 3)))
    _verify(oldest_weak, False)
    assert oldest_weak.observed["weeks"] == 3
    newest_weak = _a2((*_weeks(0, 1, 2), _week(21, 0.84)))
    _verify(newest_weak, False)
    assert newest_weak.observed["weeks"] == 0


def test_derived_a2_sorts_the_weeks_by_start_whatever_the_order_given() -> None:
    ordered = _weeks(0, 1, 2, 3)
    expected = dict(_a2(ordered).observed)
    for shuffled in (ordered[::-1], (ordered[2], ordered[0], ordered[3], ordered[1])):
        row = _a2(shuffled)
        _verify(row, True)
        assert dict(row.observed) == expected


def test_derived_a2_reads_the_streak_length_from_the_gates() -> None:
    two = _gates(quality_consecutive_weeks=2)
    _verify(_a2(_weeks(0, 1), two), True)
    _verify(_a2(_weeks(1), two), False)
    assert _a2(_weeks(0, 1), two).threshold["consecutive_weeks"] == 2


def test_derived_a2_refuses_a_tier_with_no_streak_gate() -> None:
    with pytest.raises(ValueError, match="quality_consecutive_weeks"):
        _a2(_weeks(0, 1, 2, 3), CORE)


COMPOSITES: Final = (None, 0.5, 0.8499, 0.85, 0.9, 1.0)
week_entries = st.lists(
    st.tuples(
        st.integers(min_value=0, max_value=10),
        st.sampled_from((0, 0, 0, 3)),
        st.sampled_from(COMPOSITES),
        st.booleans(),
    ),
    unique_by=lambda entry: 7 * entry[0] + entry[1],
    max_size=8,
)


def _a2_expected(weeks: tuple[WeeklyQuality, ...], needed: int, floor: float) -> bool:
    """The newest `needed` weeks by start date, all good and exactly seven days apart."""
    ordered = sorted(weeks, key=lambda week: week.week_start)
    if len(ordered) < needed:
        return False
    newest = ordered[-needed:]
    spaced = all(
        (later.week_start - earlier.week_start).days == 7
        for earlier, later in zip(newest, newest[1:], strict=False)
    )
    good = all(
        w.composite is not None and not w.provisional and w.composite >= floor for w in newest
    )
    return spaced and good


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(entries=week_entries, needed=st.integers(min_value=1, max_value=5))
def test_derived_a2_agrees_with_the_newest_n_weeks_taken_from_the_sorted_list(
    entries: list[tuple[int, int, float | None, bool]], needed: int
) -> None:
    weeks = tuple(
        _week(7 * week + extra, composite, provisional=provisional)
        for week, extra, composite, provisional in entries
    )
    row = _a2(weeks, _gates(quality_consecutive_weeks=needed))
    assert row.passed is _a2_expected(weeks, needed, QUALITY_FLOOR)
    assert recompute(row) is row.passed


# A3 reach


@pytest.mark.parametrize(
    ("users", "active", "expected", "share"),
    [
        pytest.param(25, 100, True, 0.25, id="exactly-a-quarter"),
        pytest.param(1, 4, True, 0.25, id="one-of-four"),
        pytest.param(24, 100, False, 0.24, id="just-below"),
        pytest.param(26, 100, True, 0.26, id="just-above"),
        pytest.param(1, 5, False, 0.2, id="one-of-five"),
        pytest.param(10, 10, True, 1.0, id="everyone"),
        pytest.param(0, 100, False, 0.0, id="nobody-of-many"),
        pytest.param(5, 0, False, None, id="no-active-user-with-users"),
        pytest.param(0, 0, False, None, id="no-active-user-and-no-users"),
    ],
)
def test_derived_a3_reach_is_users_over_active_users(
    users: int, active: int, expected: bool, share: float | None
) -> None:
    row = _a3(users, active)
    _verify(row, expected)
    assert row.observed["users_28d"] == users
    assert row.observed["active_users_28d"] == active
    assert row.observed["share"] == share
    assert row.threshold["min_share_28d"] == REACH_SHARE


def test_derived_a3_reads_the_share_from_the_gates() -> None:
    half = _gates(reach_min_share_28d=0.5)
    _verify(_a3(50, 100, half), True)
    _verify(_a3(49, 100, half), False)


def test_derived_a3_refuses_a_tier_with_no_reach_gate() -> None:
    with pytest.raises(ValueError, match="reach_min_share_28d"):
        _a3(25, 100, CORE)


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(
    users=st.integers(min_value=0, max_value=400), active=st.integers(min_value=0, max_value=400)
)
def test_derived_a3_agrees_with_integer_cross_multiplication(users: int, active: int) -> None:
    row = _a3(users, active)
    assert row.passed is (active > 0 and 4 * users >= active)
    assert recompute(row) is row.passed


# A4 budget


@pytest.mark.parametrize(
    ("skills", "chars", "expected"),
    [
        pytest.param((99, 1), (30_000, 10_000), True, id="100-skills-and-40000-chars-exactly"),
        pytest.param((100, 1), (30_000, 10_000), False, id="101-skills"),
        pytest.param((99, 1), (30_000, 10_001), False, id="40001-chars"),
        pytest.param((100, 1), (30_000, 10_001), False, id="both-over"),
        pytest.param((0, 1), (0, 100), True, id="an-empty-listing-and-one-candidate"),
        pytest.param((0, 100), (0, 40_000), True, id="the-candidate-alone-fills-it"),
        pytest.param((0, 101), (0, 100), False, id="the-candidate-alone-is-too-many-skills"),
        pytest.param((0, 1), (0, 40_001), False, id="the-candidate-alone-is-too-many-chars"),
    ],
)
def test_derived_a4_holds_when_the_listing_with_the_candidate_fits(
    skills: tuple[int, int], chars: tuple[int, int], expected: bool
) -> None:
    row = _a4(_budget(skills, chars))
    _verify(row, expected)
    assert row.observed["skills_total"] == sum(skills)
    assert row.observed["chars_total"] == sum(chars)
    assert row.threshold["max_skills"] == MAX_SKILLS
    assert row.threshold["listing_budget_chars"] == MAX_CHARS


def test_derived_a4_reads_the_limits_from_its_keyword_arguments() -> None:
    budget = _budget((2, 1), (6, 4))
    _verify(_a4(budget, max_skills=3, max_chars=10), True)
    _verify(_a4(budget, max_skills=2, max_chars=10), False)
    _verify(_a4(budget, max_skills=3, max_chars=9), False)
    assert dict(_a4(budget, max_skills=3, max_chars=10).threshold) == {
        "max_skills": 3,
        "listing_budget_chars": 10,
    }


def test_derived_a4_with_no_budget_fails_and_says_why() -> None:
    row = _a4(None)
    _verify(row, False)
    assert dict(row.observed) == {"reason": "no budget input"}
    assert dict(row.threshold) == {"max_skills": MAX_SKILLS, "listing_budget_chars": MAX_CHARS}
    huge = _a4(None, max_skills=10**9, max_chars=10**9)
    _verify(huge, False)


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(
    skills=st.tuples(st.integers(0, 120), st.integers(0, 120)),
    chars=st.tuples(st.integers(0, 50_000), st.integers(0, 50_000)),
)
def test_derived_a4_agrees_with_the_two_limits_taken_one_by_one(
    skills: tuple[int, int], chars: tuple[int, int]
) -> None:
    row = _a4(_budget(skills, chars))
    fits_skills = skills[0] + skills[1] <= MAX_SKILLS
    fits_chars = chars[0] + chars[1] <= MAX_CHARS
    assert row.passed is (fits_skills and fits_chars)
    assert recompute(row) is row.passed


# A5 canary


@pytest.mark.parametrize("canary", [None, False, True])
def test_derived_a5_with_the_canary_not_required_always_passes(canary: bool | None) -> None:
    row = _a5(canary)
    _verify(row, True)
    assert row.observed["canary_passed"] is canary
    assert row.threshold["require_canary"] is False


@pytest.mark.parametrize(
    ("canary", "expected"),
    [(True, True), (False, False), (None, False)],
)
def test_derived_a5_with_the_canary_required_needs_a_pass(
    canary: bool | None, expected: bool
) -> None:
    row = _a5(canary, _gates(require_canary=True))
    _verify(row, expected)
    assert row.observed["canary_passed"] is canary
    assert row.threshold["require_canary"] is True


# Purity


def test_derived_every_row_is_a_pure_function_of_its_inputs() -> None:
    builders: tuple[Callable[[], GateRow], ...] = (
        lambda: _a1(NOW - timedelta(days=60)),
        lambda: _a2(_weeks(0, 1, 2, 3)),
        lambda: _a3(30, 100),
        lambda: _a4(_budget((1, 1), (1, 1))),
        lambda: _a5(None),
    )
    for build in builders:
        first, second = build(), build()
        assert (first.id, first.name, first.passed) == (second.id, second.name, second.passed)
        assert dict(first.observed) == dict(second.observed)
        assert dict(first.threshold) == dict(second.threshold)
