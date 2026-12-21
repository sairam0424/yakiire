"""`evaluate_demotion`: the triggers D1 quality_low, D2 ablation_unsupported and D3 error_high.

The three headline behaviours are the spec (S02 5.7 and 4.2: a score below 0.70 for two
consecutive non-provisional weeks, a skill that no supported model backs with an allowed verdict,
a Wilson UB95 above 0.15 with at least 20 invocations) and carry `test_spec_*` names. The edges
around them (adjacency by seven days, the strict comparisons, which skills have data, the tier
allow-lists of OD-W2-30, the row keys of the C8 contract, the domain and naive-clock cases) are
DERIVED and carry `test_derived_*` names, so does the pinned fact that 20 or 21 clean invocations
fire D3 (the spec rule has no failure floor). The Wilson bound is written out here, not read back
from the module, and a test-local `recompute(row)` reads only `observed` and `threshold` of a
stored row and must equal `row.passed` for every row this module builds (the V6 check of S02 5.8).

Mutation check: D1 `<` turned into `<=` (`newest-equal-to-floor`), D2 counting `none` verdicts as
unsupported (`none-only`), D3 with `min_invocations` 20 turned into 0 (19 invocations), D1 firing
on a provisional week (`newest-provisional`) and D2 using the core allow-list for an always-on
plugin (`borderline-always-on`) each turn a test below red.
"""

import dataclasses
import math
from datetime import UTC, date, datetime, timedelta
from statistics import NormalDist
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.demotion import DEMOTION_ROW_IDS, evaluate_demotion
from yakiire.market.gate_models import (
    ErrorEvidence,
    GateEvidence,
    GateResult,
    GateRow,
    SkillAblation,
    WeeklyQuality,
)
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
CFG: Final = DEFAULT_CONFIG
# The spec's own numbers for the default demotion triggers (S02 4.2 config block).
QUALITY_BELOW: Final = 0.70
CONSECUTIVE_WEEKS: Final = 2
ERROR_UB95_ABOVE: Final = 0.15
MIN_INVOCATIONS: Final = 20
MONDAY: Final = date(2026, 10, 26)
LOW: Final = 0.60
GOOD: Final = 0.90
SUPPORTED: Final = "us.anthropic.claude-sonnet-5-5"
OTHER: Final = "some-other-model"
KNIFE_EDGE: Final = 1e-9
ROW_NAMES: Final = ("quality_low", "ablation_unsupported", "error_high")
ROW_KEYS: Final = {
    "D1": (("weeks", "newest_week"), ("consecutive_weeks", "quality_below")),
    "D2": (("skills",), ("allowed",)),
    "D3": (("invocations", "failed", "ub95"), ("min_invocations", "error_ub95_above")),
}
HELPS: Final = AblationVerdict.HELPS
BORDERLINE: Final = AblationVerdict.BORDERLINE
ABSORBED: Final = AblationVerdict.ABSORBED
HURTS: Final = AblationVerdict.HURTS
NONE: Final = AblationVerdict.NONE


def _evidence(**changes: Any) -> GateEvidence:
    ev = parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())
    return dataclasses.replace(ev, **{"current_tier": Tier.CORE, **changes})


def _with_demotion(**changes: Any) -> MarketConfig:
    limits = dataclasses.replace(CFG.gates.demotion, **changes)
    return dataclasses.replace(CFG, gates=dataclasses.replace(CFG.gates, demotion=limits))


def _with_core(**changes: Any) -> MarketConfig:
    core = dataclasses.replace(CFG.gates.core, **changes)
    return dataclasses.replace(CFG, gates=dataclasses.replace(CFG.gates, core=core))


def _with_always_on(**changes: Any) -> MarketConfig:
    always_on = dataclasses.replace(CFG.gates.always_on, **changes)
    return dataclasses.replace(CFG, gates=dataclasses.replace(CFG.gates, always_on=always_on))


def _evaluate(ev: GateEvidence, cfg: MarketConfig = CFG) -> GateResult:
    return evaluate_demotion(ev, cfg, now=NOW)


def _row(result: GateResult, row_id: str) -> GateRow:
    return {row.id: row for row in result.rows}[row_id]


def _w(day: int, composite: float | None = LOW, *, provisional: bool = False) -> WeeklyQuality:
    return WeeklyQuality(MONDAY + timedelta(days=day), composite, provisional)


def _skill(name: str, verdicts: dict[str, AblationVerdict]) -> SkillAblation:
    return SkillAblation(name, verdicts)


def _d1(weeks: tuple[WeeklyQuality, ...], cfg: MarketConfig = CFG) -> GateRow:
    return _row(_evaluate(_evidence(weekly_quality=weeks), cfg), "D1")


def _d2(
    skills: tuple[SkillAblation, ...], tier: Tier = Tier.CORE, cfg: MarketConfig = CFG, **more: Any
) -> GateRow:
    return _row(_evaluate(_evidence(ablation=skills, current_tier=tier, **more), cfg), "D2")


def _d3(invocations: int, failed: int, cfg: MarketConfig = CFG) -> GateRow:
    errors = ErrorEvidence(invocations=invocations, failed=failed)
    return _row(_evaluate(_evidence(errors=errors), cfg), "D3")


def recompute(row: GateRow) -> bool:
    """`passed` from the stored `observed` and `threshold` alone, as the V6 check does."""
    seen, bar = row.observed, row.threshold
    match row.id:
        case "D1":
            return bool(seen["weeks"] >= bar["consecutive_weeks"])
        case "D2":
            return len(seen["skills"]) > 0
        case "D3":
            return bool(
                seen["invocations"] >= bar["min_invocations"]
                and seen["ub95"] > bar["error_ub95_above"]
            )
    raise AssertionError(f"no recompute for {row.id}")


def _verify(row: GateRow, expected: bool) -> None:
    assert row.passed is expected
    assert recompute(row) is expected


def _wilson_upper(failures: int, trials: int) -> float:
    """The upper end of the Wilson 95% interval of S02 5.6, written out; no data says 1.0."""
    if trials == 0:
        return 1.0
    z = NormalDist().inv_cdf(0.975)
    p = failures / trials
    denominator = 1 + z**2 / trials
    centre = (p + z**2 / (2 * trials)) / denominator
    half = z * math.sqrt(p * (1 - p) / trials + z**2 / (4 * trials**2)) / denominator
    return min(1.0, centre + half)


def test_derived_default_demotion_gates_carry_the_spec_numbers() -> None:
    limits = CFG.gates.demotion
    assert limits.quality_below == QUALITY_BELOW
    assert limits.consecutive_weeks == CONSECUTIVE_WEEKS
    assert limits.error_ub95_above == ERROR_UB95_ABOVE
    assert limits.min_invocations == MIN_INVOCATIONS


def test_derived_row_ids_are_the_three_demotion_triggers() -> None:
    assert DEMOTION_ROW_IDS == ("D1", "D2", "D3")


def test_derived_a_core_plugin_gets_three_rows_with_their_id_name_and_contract_keys() -> None:
    result = _evaluate(_evidence())
    assert result.kind == "demotion"
    assert tuple(row.id for row in result.rows) == DEMOTION_ROW_IDS
    assert tuple(row.name for row in result.rows) == ROW_NAMES
    for row in result.rows:
        observed, threshold = ROW_KEYS[row.id]
        assert set(row.observed) == set(observed)
        assert set(row.threshold) == set(threshold)


def test_derived_an_always_on_plugin_gets_the_same_three_rows() -> None:
    result = _evaluate(_evidence(current_tier=Tier.ALWAYS_ON))
    assert tuple(row.id for row in result.rows) == DEMOTION_ROW_IDS


def test_derived_the_thresholds_echo_the_configuration() -> None:
    result = _evaluate(_evidence())
    assert _row(result, "D1").threshold == {
        "consecutive_weeks": CONSECUTIVE_WEEKS,
        "quality_below": QUALITY_BELOW,
    }
    assert _row(result, "D2").threshold == {"allowed": ["helps", "borderline"]}
    assert _row(result, "D3").threshold == {
        "min_invocations": MIN_INVOCATIONS,
        "error_ub95_above": ERROR_UB95_ABOVE,
    }


def test_derived_the_always_on_allow_list_of_the_default_gates_is_helps_only() -> None:
    result = _evaluate(_evidence(current_tier=Tier.ALWAYS_ON))
    assert _row(result, "D2").threshold == {"allowed": ["helps"]}


def test_spec_d1_two_consecutive_non_provisional_weeks_below_the_floor_fire() -> None:
    row = _d1((_w(0, 0.69), _w(7, 0.50)))
    _verify(row, True)
    assert row.observed == {"weeks": 2, "newest_week": (MONDAY + timedelta(days=7)).isoformat()}


D1_CASES: Final = (
    ("two-low-adjacent", (_w(0), _w(7)), True, 2),
    ("three-low", (_w(0), _w(7), _w(14)), True, 3),
    ("one-low", (_w(7),), False, 1),
    ("no-weeks", (), False, 0),
    ("newest-provisional", (_w(0), _w(7, provisional=True)), False, 0),
    ("older-provisional", (_w(0, provisional=True), _w(7)), False, 1),
    ("two-weeks-gap", (_w(0), _w(14)), False, 1),
    ("six-days-apart", (_w(0), _w(6)), False, 1),
    ("eight-days-apart", (_w(0), _w(8)), False, 1),
    ("newest-good-older-low", (_w(0), _w(7), _w(14, GOOD)), False, 0),
    ("older-good-newest-two-low", (_w(0, GOOD), _w(7), _w(14)), True, 2),
    ("newest-equal-to-floor", (_w(0), _w(7, QUALITY_BELOW)), False, 0),
    ("older-equal-to-floor", (_w(0, QUALITY_BELOW), _w(7)), False, 1),
    ("newest-unknown", (_w(0), _w(7, None)), False, 0),
    ("older-unknown", (_w(0, None), _w(7)), False, 1),
)


@pytest.mark.parametrize(
    ("weeks", "fired", "streak"),
    [pytest.param(weeks, fired, streak, id=name) for name, weeks, fired, streak in D1_CASES],
)
def test_derived_d1_cases(weeks: tuple[WeeklyQuality, ...], fired: bool, streak: int) -> None:
    row = _d1(weeks)
    _verify(row, fired)
    assert row.observed["weeks"] == streak


def test_derived_d1_no_weeks_has_no_newest_week() -> None:
    assert _d1(()).observed["newest_week"] is None


def test_derived_d1_the_floor_is_strict_and_read_from_the_gates() -> None:
    just_below = math.nextafter(QUALITY_BELOW, 0.0)
    _verify(_d1((_w(0, just_below), _w(7, just_below))), True)
    _verify(_d1((_w(0, QUALITY_BELOW), _w(7, QUALITY_BELOW))), False)
    lowered = _with_demotion(quality_below=0.5)
    _verify(_d1((_w(0), _w(7)), lowered), False)
    _verify(_d1((_w(0, 0.4), _w(7, 0.4)), lowered), True)


def test_derived_d1_reads_the_run_length_from_the_gates() -> None:
    longer = _with_demotion(consecutive_weeks=3)
    _verify(_d1((_w(0), _w(7)), longer), False)
    _verify(_d1((_w(0), _w(7), _w(14)), longer), True)
    shorter = _with_demotion(consecutive_weeks=1)
    _verify(_d1((_w(0),), shorter), True)


def test_derived_d1_sorts_the_weeks_by_start_whatever_the_order_given() -> None:
    weeks = (_w(0, GOOD), _w(7), _w(14))
    assert _d1(weeks).passed is True
    assert _d1(tuple(reversed(weeks))).observed == _d1(weeks).observed
    assert _d1((_w(7), _w(14), _w(0, GOOD))).passed is True


WEEK_SCORES: Final = (None, 0.5, 0.69, 0.70, 0.9)


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(
    weeks=st.lists(
        st.tuples(st.integers(0, 7), st.sampled_from(WEEK_SCORES), st.booleans()),
        unique_by=lambda item: item[0],
        max_size=8,
    )
)
def test_derived_d1_agrees_with_the_newest_two_weeks_taken_from_the_sorted_list(
    weeks: list[tuple[int, float | None, bool]],
) -> None:
    stored = tuple(
        WeeklyQuality(MONDAY + timedelta(weeks=offset), score, provisional)
        for offset, score, provisional in weeks
    )
    newest_two = sorted(stored, key=lambda week: week.week_start, reverse=True)[:2]
    expected = (
        len(newest_two) == 2
        and all(
            week.composite is not None and week.composite < QUALITY_BELOW and not week.provisional
            for week in newest_two
        )
        and newest_two[0].week_start - newest_two[1].week_start == timedelta(days=7)
    )
    _verify(_d1(stored), expected)


def test_spec_d2_a_skill_only_absorbed_or_hurt_on_the_supported_model_fires() -> None:
    absorbed = _d2((_skill("run-query", {SUPPORTED: ABSORBED}),))
    _verify(absorbed, True)
    assert absorbed.observed == {"skills": ["run-query"]}
    _verify(_d2((_skill("run-query", {SUPPORTED: HURTS}),)), True)


D2_CASES: Final[tuple[tuple[str, dict[str, AblationVerdict], Tier, bool], ...]] = (
    ("absorbed-only", {SUPPORTED: ABSORBED}, Tier.CORE, True),
    ("hurts-only", {SUPPORTED: HURTS}, Tier.CORE, True),
    ("none-only", {SUPPORTED: NONE}, Tier.CORE, False),
    ("no-verdicts", {}, Tier.CORE, False),
    ("none-on-two-models", {SUPPORTED: NONE, OTHER: NONE}, Tier.CORE, False),
    ("helps", {SUPPORTED: HELPS}, Tier.CORE, False),
    ("borderline-core", {SUPPORTED: BORDERLINE}, Tier.CORE, False),
    ("borderline-always-on", {SUPPORTED: BORDERLINE}, Tier.ALWAYS_ON, True),
    ("helps-always-on", {SUPPORTED: HELPS}, Tier.ALWAYS_ON, False),
    ("absorbed-always-on", {SUPPORTED: ABSORBED}, Tier.ALWAYS_ON, True),
    ("none-only-always-on", {SUPPORTED: NONE}, Tier.ALWAYS_ON, False),
    ("helps-only-on-an-unsupported-model", {OTHER: HELPS}, Tier.CORE, True),
    (
        "none-on-the-supported-model-helps-elsewhere",
        {SUPPORTED: NONE, OTHER: HELPS},
        Tier.CORE,
        True,
    ),
    ("helps-supported-hurts-elsewhere", {SUPPORTED: HELPS, OTHER: HURTS}, Tier.CORE, False),
)


@pytest.mark.parametrize(
    ("verdicts", "tier", "fired"),
    [pytest.param(verdicts, tier, fired, id=name) for name, verdicts, tier, fired in D2_CASES],
)
def test_derived_d2_cases(verdicts: dict[str, AblationVerdict], tier: Tier, fired: bool) -> None:
    row = _d2((_skill("run-query", verdicts),), tier)
    _verify(row, fired)
    assert row.observed["skills"] == (["run-query"] if fired else [])


def test_derived_d2_no_ablation_result_at_all_fires_nothing() -> None:
    row = _d2(())
    _verify(row, False)
    assert row.observed == {"skills": []}


def test_derived_d2_lists_only_the_skills_that_fire_in_evidence_order() -> None:
    skills = (
        _skill("good", {SUPPORTED: HELPS}),
        _skill("bad-b", {SUPPORTED: ABSORBED}),
        _skill("no-data", {SUPPORTED: NONE}),
        _skill("bad-a", {SUPPORTED: HURTS}),
    )
    row = _d2(skills)
    _verify(row, True)
    assert row.observed == {"skills": ["bad-b", "bad-a"]}


def test_derived_d2_one_none_only_skill_beside_a_backed_skill_fires_nothing() -> None:
    skills = (_skill("good", {SUPPORTED: HELPS}), _skill("no-data", {SUPPORTED: NONE}))
    _verify(_d2(skills), False)


def test_derived_d2_one_supported_model_with_an_allowed_verdict_is_enough() -> None:
    two_models = dataclasses.replace(CFG, supported_models=(SUPPORTED, OTHER))
    skill = (_skill("run-query", {SUPPORTED: ABSORBED, OTHER: HELPS}),)
    _verify(_d2(skill, cfg=two_models), False)
    _verify(_d2(skill), True)


def test_derived_d2_reads_the_models_of_the_configuration_not_the_echo_of_the_evidence() -> None:
    skill = (_skill("run-query", {SUPPORTED: ABSORBED, OTHER: HELPS}),)
    _verify(_d2(skill, supported_models=(OTHER,)), True)


def test_derived_d2_reads_the_allow_list_of_the_tier_from_the_gates() -> None:
    borderline = (_skill("run-query", {SUPPORTED: BORDERLINE}),)
    helps_only_core = _with_core(ablation_allowed=(HELPS,))
    _verify(_d2(borderline, Tier.CORE, helps_only_core), True)
    lenient_always_on = _with_always_on(ablation_allowed=(HELPS, BORDERLINE))
    _verify(_d2(borderline, Tier.ALWAYS_ON, lenient_always_on), False)
    assert _d2(borderline, Tier.ALWAYS_ON, lenient_always_on).threshold == {
        "allowed": ["helps", "borderline"]
    }


def test_spec_d3_enough_invocations_and_an_upper_bound_above_the_cap_fire() -> None:
    row = _d3(20, 10)
    _verify(row, True)
    assert row.observed["ub95"] > ERROR_UB95_ABOVE


@pytest.mark.parametrize(
    ("invocations", "failed", "fired"),
    [
        pytest.param(19, 10, False, id="19-invocations-too-few"),
        pytest.param(20, 10, True, id="20-invocations-enough"),
        pytest.param(0, 0, False, id="no-invocations"),
        pytest.param(80, 2, False, id="80-with-2-failed"),
        pytest.param(80, 20, True, id="80-with-20-failed"),
        pytest.param(21, 0, True, id="21-clean-invocations"),
        pytest.param(22, 0, False, id="22-clean-invocations"),
    ],
)
def test_derived_d3_cases(invocations: int, failed: int, fired: bool) -> None:
    row = _d3(invocations, failed)
    _verify(row, fired)
    assert row.observed["invocations"] == invocations
    assert row.observed["failed"] == failed


def test_derived_d3_agrees_with_a_written_out_wilson_bound_on_a_grid() -> None:
    for invocations in (0, 1, 10, 19, 20, 21, 22, 25, 40, 80, 200):
        for failed in range(0, invocations + 1, max(1, invocations // 8)):
            bound = _wilson_upper(failed, invocations)
            assert abs(bound - ERROR_UB95_ABOVE) > KNIFE_EDGE
            row = _d3(invocations, failed)
            assert row.observed["ub95"] == pytest.approx(bound, abs=1e-12)
            _verify(row, invocations >= MIN_INVOCATIONS and bound > ERROR_UB95_ABOVE)


def test_derived_d3_the_cap_is_strict() -> None:
    bound = _d3(20, 10).observed["ub95"]
    _verify(_d3(20, 10, _with_demotion(error_ub95_above=bound)), False)
    _verify(_d3(20, 10, _with_demotion(error_ub95_above=math.nextafter(bound, 0.0))), True)


def test_derived_d3_reads_the_cap_and_the_minimum_from_the_gates() -> None:
    _verify(_d3(20, 10, _with_demotion(error_ub95_above=0.99)), False)
    _verify(_d3(25, 25, _with_demotion(min_invocations=30)), False)
    _verify(_d3(30, 30, _with_demotion(min_invocations=30)), True)
    _verify(_d3(5, 5, _with_demotion(min_invocations=5)), True)


@pytest.mark.parametrize(
    ("tier", "target"),
    [
        pytest.param(Tier.ALWAYS_ON, Tier.CORE, id="always-on-to-core"),
        pytest.param(Tier.CORE, Tier.DOMAIN, id="core-to-domain"),
        pytest.param(Tier.DOMAIN, Tier.DOMAIN, id="domain-has-nothing-below"),
    ],
)
def test_derived_the_target_is_the_tier_one_below(tier: Tier, target: Tier) -> None:
    assert _evaluate(_evidence(current_tier=tier)).target is target


def test_derived_a_clear_result_carries_no_quality_and_no_fired_row() -> None:
    result = _evaluate(_evidence())
    assert result.passed is False
    assert result.outcome == "clear"
    assert result.quality is None
    for row in result.rows:
        _verify(row, False)


def _firing_evidence(trigger: str) -> GateEvidence:
    if trigger == "D1":
        return _evidence(weekly_quality=(_w(0), _w(7)))
    if trigger == "D2":
        return _evidence(ablation=(_skill("run-query", {SUPPORTED: ABSORBED}),))
    return _evidence(errors=ErrorEvidence(invocations=20, failed=10))


@pytest.mark.parametrize("trigger", DEMOTION_ROW_IDS)
def test_derived_one_fired_trigger_alone_makes_the_result_triggered(trigger: str) -> None:
    result = _evaluate(_firing_evidence(trigger))
    assert [row.id for row in result.rows if row.passed] == [trigger]
    assert result.passed is True
    assert result.outcome == "triggered"
    for row in result.rows:
        _verify(row, row.id == trigger)


def test_derived_every_trigger_fired_at_once_is_one_triggered_result() -> None:
    ev = _evidence(
        weekly_quality=(_w(0), _w(7)),
        ablation=(_skill("run-query", {SUPPORTED: HURTS}),),
        errors=ErrorEvidence(invocations=20, failed=20),
    )
    result = _evaluate(ev)
    assert [row.passed for row in result.rows] == [True, True, True]
    assert result.outcome == "triggered"
    assert result.passed is True


def test_derived_a_domain_plugin_has_no_rows_and_is_clear_whatever_the_evidence_says() -> None:
    ev = _evidence(
        current_tier=Tier.DOMAIN,
        weekly_quality=(_w(0), _w(7)),
        ablation=(_skill("run-query", {SUPPORTED: HURTS}),),
        errors=ErrorEvidence(invocations=20, failed=20),
    )
    result = _evaluate(ev)
    assert result.kind == "demotion"
    assert result.rows == ()
    assert result.passed is False
    assert result.outcome == "clear"
    assert result.quality is None


@pytest.mark.parametrize("tier", list(Tier))
def test_derived_a_naive_clock_is_refused_for_every_tier(tier: Tier) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate_demotion(_evidence(current_tier=tier), CFG, now=datetime(2026, 12, 20))


@pytest.mark.parametrize("tier", [Tier.CORE, Tier.ALWAYS_ON])
def test_derived_demotion_never_fires_on_the_pass_fixture(tier: Tier) -> None:
    result = _evaluate(_evidence(current_tier=tier))
    assert result.outcome == "clear"
    assert [row.passed for row in result.rows] == [False, False, False]


def test_derived_the_low_n_fixture_does_not_fire_d3_below_the_invocation_floor() -> None:
    ev = parse_gate_evidence((SIGNALS / "data-analyst-low-n.json").read_bytes())
    assert ev.errors.invocations < MIN_INVOCATIONS
    assert _wilson_upper(ev.errors.failed, ev.errors.invocations) > ERROR_UB95_ABOVE
    row = _row(_evaluate(dataclasses.replace(ev, current_tier=Tier.CORE)), "D3")
    _verify(row, False)


def test_derived_the_fail_error_fixture_agrees_with_the_written_out_bound() -> None:
    ev = parse_gate_evidence((SIGNALS / "data-analyst-fail-error.json").read_bytes())
    bound = _wilson_upper(ev.errors.failed, ev.errors.invocations)
    row = _row(_evaluate(dataclasses.replace(ev, current_tier=Tier.CORE)), "D3")
    _verify(row, ev.errors.invocations >= MIN_INVOCATIONS and bound > ERROR_UB95_ABOVE)
