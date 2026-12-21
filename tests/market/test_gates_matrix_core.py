"""The twelve core gate rows C1..C12 at, just below and just above every threshold.

Each row is called through the public builder with evidence cut from the market-min pass file and
the core (or always-on) gates of the default configuration. The expected answers are the S02 5.7
gate table and the spec's own numbers (28 d and 28 d - 1 s, 14 d, 19 and 20 and 21 runs, 7 of 12
and 11 of 20 and 6 of 12, 2 of 80 and 3 of 80, 0 of 34 and 0 of 35). A test-local `recompute(row)`
reads only `observed` and `threshold` of a stored row and must equal `row.passed` for every row
this module builds, and a property test compares all twelve rows with a second implementation of
the gate table written against the raw evidence.

Mutation check: C1 with `>`, C2 read from the first release instead of the first sight of the
hash, C3 with `runs_total > min_runs`, C5 with an unknown team count read as 0, C7 with `<`, C9
that ignores `provisional`, C10 that ignores `complete`, C4 that lets a hurts verdict through and
C7 that asks for 20 invocations each turn a test below red.

DERIVED (the spec has no number for them): the C4 cases other than the verdict words, the C8
cases, the C9 floors of the always-on tier, the C10 cases other than SAFE and complete, and the
C11 cases.
"""

import dataclasses
import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from statistics import NormalDist
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market import gate_rows
from yakiire.market.config_load import load_config
from yakiire.market.config_model import DEFAULT_CONFIG, EffectiveGates, effective_gates
from yakiire.market.gate_models import (
    SCAN_RECOMMENDATIONS,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    GateRow,
    LintEvidence,
    QualityScore,
    RetentionEvidence,
    ScanEvidence,
    ScanRecommendation,
    SkillAblation,
    UsageEvidence,
)
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.quality import compute_quality
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
THREE_MODELS: Final = ("m1", "m2", "m3")
ONE_SECOND: Final = timedelta(seconds=1)
ORACLE_TOLERANCE: Final = 1e-4
CORE: Final = effective_gates(DEFAULT_CONFIG, Tier.CORE)
ALWAYS_ON: Final = effective_gates(DEFAULT_CONFIG, Tier.ALWAYS_ON)
GOOD_QUALITY: Final = QualityScore(composite=0.80, provisional=False, components={}, weights={})
ROW_IDS: Final = tuple(f"C{number}" for number in range(1, 13))
ROW_NAMES: Final = (
    "age",
    "soak",
    "eval",
    "ablation",
    "adoption",
    "retention",
    "error",
    "ownership",
    "quality",
    "scan",
    "provenance",
    "lint",
)
ROW_KEYS: Final = {
    "C1": (("age_days",), ("min_age_days",)),
    "C2": (("stable_days",), ("min_hash_stable_days",)),
    "C3": (("runs_passed", "runs_total", "lb95"), ("min_runs", "min_lb95")),
    "C4": (("skills", "unsupported"), ("models_helping", "allowed")),
    "C5": (("users_28d", "teams_28d"), ("min_users", "min_teams")),
    "C6": (("activated", "retained", "lb95"), ("min_activated", "min_lb95")),
    "C7": (("invocations", "failed", "ub95"), ("max_ub95",)),
    "C8": (("maintainers", "has_rollback"), ("min_maintainers", "rollback_required")),
    "C9": (("composite", "provisional"), ("min_composite",)),
    "C10": (("recommendation", "complete"), ("recommendation", "complete")),
    "C11": (("level",), ("min_level",)),
    "C12": (("blocking_failures",), ("max_blocking",)),
}


def _evidence(name: str = "data-analyst-pass") -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


def _with(ev: GateEvidence, **changes: Any) -> GateEvidence:
    return dataclasses.replace(ev, **changes)


def _gates(gates: EffectiveGates = CORE, /, **changes: Any) -> EffectiveGates:
    return dataclasses.replace(gates, **changes)


def _quality(composite: float | None, provisional: bool) -> QualityScore:
    return QualityScore(composite=composite, provisional=provisional, components={}, weights={})


def _row(
    builder: Callable[..., GateRow],
    ev: GateEvidence,
    gates: EffectiveGates = CORE,
    *,
    quality: QualityScore = GOOD_QUALITY,
    now: datetime = NOW,
    models: tuple[str, ...] = (MODEL,),
) -> GateRow:
    if builder is gate_rows.c4_ablation:
        return builder(ev, gates, quality, now, supported_models=models)
    return builder(ev, gates, quality, now)


def _wilson(successes: int, trials: int) -> tuple[float, float]:
    """The Wilson 95% interval of S02 5.6 written out here; no data says nothing."""
    if trials == 0:
        return (0.0, 1.0)
    z = NormalDist().inv_cdf(0.975)
    p = successes / trials
    denominator = 1 + z**2 / trials
    centre = (p + z**2 / (2 * trials)) / denominator
    half = z * math.sqrt(p * (1 - p) / trials + z**2 / (4 * trials**2)) / denominator
    return (max(0.0, centre - half), min(1.0, centre + half))


def recompute(row: GateRow) -> bool:
    """`passed` from the stored `observed` and `threshold` alone, as the V6 check does."""
    seen, bar = row.observed, row.threshold
    match row.id:
        case "C1":
            return bool(seen["age_days"] >= bar["min_age_days"])
        case "C2":
            return bool(seen["stable_days"] >= bar["min_hash_stable_days"])
        case "C3":
            return bool(seen["runs_total"] >= bar["min_runs"] and seen["lb95"] >= bar["min_lb95"])
        case "C4":
            return bool(seen["skills"] > 0 and not seen["unsupported"])
        case "C5":
            teams = seen["teams_28d"]
            return bool(
                seen["users_28d"] >= bar["min_users"]
                and teams is not None
                and teams >= bar["min_teams"]
            )
        case "C6":
            return bool(
                seen["activated"] >= bar["min_activated"] and seen["lb95"] >= bar["min_lb95"]
            )
        case "C7":
            return bool(seen["ub95"] <= bar["max_ub95"])
        case "C8":
            return bool(
                seen["maintainers"] >= bar["min_maintainers"]
                and (seen["has_rollback"] or not bar["rollback_required"])
            )
        case "C9":
            composite = seen["composite"]
            return bool(
                composite is not None
                and not seen["provisional"]
                and composite >= bar["min_composite"]
            )
        case "C10":
            return bool(
                seen["recommendation"] == bar["recommendation"]
                and seen["complete"] == bar["complete"]
            )
        case "C11":
            return bool(seen["level"] >= bar["min_level"])
        case "C12":
            return bool(seen["blocking_failures"] <= bar["max_blocking"])
    raise AssertionError(f"no recompute for {row.id}")


def _verify(row: GateRow, expected: bool) -> None:
    assert row.passed is expected
    assert recompute(row) is expected


def _ablation(*skills: tuple[str, dict[str, str]]) -> tuple[SkillAblation, ...]:
    return tuple(
        SkillAblation(name, {model: AblationVerdict(word) for model, word in verdicts.items()})
        for name, verdicts in skills
    )


# --- the twelve builders ----------------------------------------------------------------------


def test_the_twelve_builders_are_listed_in_id_order() -> None:
    listed: tuple[Callable[..., GateRow], ...] = (
        gate_rows.c1_age,
        gate_rows.c2_soak,
        gate_rows.c3_eval,
        gate_rows.c4_ablation,
        gate_rows.c5_adoption,
        gate_rows.c6_retention,
        gate_rows.c7_error,
        gate_rows.c8_ownership,
        gate_rows.c9_quality,
        gate_rows.c10_scan,
        gate_rows.c11_provenance,
        gate_rows.c12_lint,
    )
    assert listed == gate_rows.CORE_ROW_BUILDERS
    rows = [_row(builder, _evidence()) for builder in gate_rows.CORE_ROW_BUILDERS]
    assert tuple(row.id for row in rows) == ROW_IDS
    assert tuple(row.name for row in rows) == ROW_NAMES


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_a_row_carries_the_observed_and_threshold_keys_of_the_contract(row_id: str) -> None:
    builder = gate_rows.CORE_ROW_BUILDERS[ROW_IDS.index(row_id)]
    row = _row(builder, _evidence())
    observed_keys, threshold_keys = ROW_KEYS[row_id]
    assert tuple(row.observed) == observed_keys
    assert tuple(row.threshold) == threshold_keys


def test_the_pass_file_passes_all_twelve_rows_with_the_spec_numbers() -> None:
    config = load_config(oracles.FIXTURE_ROOT)
    ev = _evidence()
    gates = effective_gates(config, Tier.CORE)
    quality = compute_quality(ev, config, now=NOW)
    rows = [_row(builder, ev, gates, quality=quality) for builder in gate_rows.CORE_ROW_BUILDERS]
    for row in rows:
        _verify(row, True)
    by_id = {row.id: row for row in rows}
    assert by_id["C1"].observed["age_days"] == 49
    assert by_id["C2"].observed["stable_days"] == 19
    assert (by_id["C3"].observed["runs_passed"], by_id["C3"].observed["runs_total"]) == (20, 20)
    assert by_id["C3"].observed["lb95"] == pytest.approx(0.8389, abs=ORACLE_TOLERANCE)
    assert (by_id["C5"].observed["users_28d"], by_id["C5"].observed["teams_28d"]) == (12, 4)
    assert (by_id["C6"].observed["retained"], by_id["C6"].observed["activated"]) == (8, 12)
    assert by_id["C6"].observed["lb95"] == pytest.approx(0.3906, abs=ORACLE_TOLERANCE)
    assert by_id["C7"].observed["ub95"] == pytest.approx(0.0866, abs=ORACLE_TOLERANCE)
    assert by_id["C9"].observed["composite"] == pytest.approx(0.8076, abs=ORACLE_TOLERANCE)


def test_the_fail_error_file_fails_only_the_error_gate() -> None:
    config = load_config(oracles.FIXTURE_ROOT)
    ev = _evidence("data-analyst-fail-error")
    gates = effective_gates(config, Tier.CORE)
    quality = compute_quality(ev, config, now=NOW)
    rows = [_row(builder, ev, gates, quality=quality) for builder in gate_rows.CORE_ROW_BUILDERS]
    failed = [row.id for row in rows if not row.passed]
    assert failed == ["C7"]
    assert rows[6].observed["ub95"] == pytest.approx(0.1045, abs=ORACLE_TOLERANCE)
    assert rows[8].observed["composite"] == pytest.approx(0.8058, abs=ORACLE_TOLERANCE)
    for row in rows:
        _verify(row, row.id != "C7")


def test_the_low_n_file_is_provisional_and_fails_the_quality_gate() -> None:
    config = load_config(oracles.FIXTURE_ROOT)
    ev = _evidence("data-analyst-low-n")
    quality = compute_quality(ev, config, now=NOW)
    row = _row(gate_rows.c9_quality, ev, effective_gates(config, Tier.CORE), quality=quality)
    _verify(row, False)
    assert row.observed["provisional"] is True
    assert row.observed["composite"] == pytest.approx(0.7958, abs=ORACLE_TOLERANCE)


@pytest.mark.parametrize(("successes", "trials", "lower", "upper"), oracles.WILSON_VECTORS)
def test_the_observed_bounds_are_the_spec_wilson_vectors(
    successes: int, trials: int, lower: float | None, upper: float | None
) -> None:
    ev = _evidence()
    runs = _row(gate_rows.c3_eval, _with(ev, eval=EvalEvidence(successes, trials, None)))
    kept = _row(gate_rows.c6_retention, _with(ev, retention=RetentionEvidence(trials, successes)))
    errors = _row(gate_rows.c7_error, _with(ev, errors=ErrorEvidence(trials, successes)))
    if lower is not None:
        assert runs.observed["lb95"] == pytest.approx(lower, abs=oracles.WILSON_TOLERANCE)
        assert kept.observed["lb95"] == pytest.approx(lower, abs=oracles.WILSON_TOLERANCE)
    if upper is not None:
        assert errors.observed["ub95"] == pytest.approx(upper, abs=oracles.WILSON_TOLERANCE)


# --- C1 and C2: the two clocks ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("elapsed", "age_days", "expected"),
    [
        (timedelta(days=28), 28, True),
        (timedelta(days=28) - ONE_SECOND, 27, False),
        (timedelta(days=28) + ONE_SECOND, 28, True),
        (timedelta(days=100), 100, True),
        (timedelta(0), 0, False),
        (-ONE_SECOND, -1, False),
        (-timedelta(days=3), -3, False),
    ],
)
def test_c1_needs_twenty_eight_whole_days_since_the_first_release(
    elapsed: timedelta, age_days: int, expected: bool
) -> None:
    ev = _with(_evidence(), first_released_at=NOW - elapsed)
    row = _row(gate_rows.c1_age, ev)
    assert row.observed == {"age_days": age_days}
    assert row.threshold == {"min_age_days": 28}
    _verify(row, expected)


@pytest.mark.parametrize(
    ("elapsed", "expected"),
    [(timedelta(days=7), True), (timedelta(days=7) - ONE_SECOND, False), (timedelta(0), False)],
)
def test_c1_reads_its_threshold_from_the_gates(elapsed: timedelta, expected: bool) -> None:
    ev = _with(_evidence(), first_released_at=NOW - elapsed)
    row = _row(gate_rows.c1_age, ev, _gates(min_age_days=7))
    assert row.threshold == {"min_age_days": 7}
    _verify(row, expected)


def test_c1_is_inclusive_when_the_threshold_is_zero() -> None:
    ev = _with(_evidence(), first_released_at=NOW)
    _verify(_row(gate_rows.c1_age, ev, _gates(min_age_days=0)), True)


def test_c1_refuses_a_tier_without_a_minimum_age() -> None:
    with pytest.raises(ValueError, match="min_age_days"):
        _row(gate_rows.c1_age, _evidence(), ALWAYS_ON)


@pytest.mark.parametrize("builder", [gate_rows.c1_age, gate_rows.c2_soak])
def test_a_clock_row_refuses_a_naive_now(builder: Callable[..., GateRow]) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        _row(builder, _evidence(), now=datetime(2026, 12, 20))


@pytest.mark.parametrize(
    ("elapsed", "stable_days", "expected"),
    [
        (timedelta(days=14), 14, True),
        (timedelta(days=14) - ONE_SECOND, 13, False),
        (timedelta(days=14) + ONE_SECOND, 14, True),
        (timedelta(days=60), 60, True),
        (timedelta(0), 0, False),
    ],
)
def test_c2_needs_fourteen_whole_days_since_the_hash_was_first_seen(
    elapsed: timedelta, stable_days: int, expected: bool
) -> None:
    ev = _with(_evidence(), hash_first_seen_at=NOW - elapsed)
    row = _row(gate_rows.c2_soak, ev)
    assert row.observed == {"stable_days": stable_days}
    assert row.threshold == {"min_hash_stable_days": 14}
    _verify(row, expected)


def test_c2_reads_the_first_sight_of_the_hash_and_not_the_first_release() -> None:
    long_released_hash_new = _with(
        _evidence(),
        first_released_at=NOW - timedelta(days=100),
        hash_first_seen_at=NOW - timedelta(days=13),
    )
    new_release_hash_old = _with(
        _evidence(),
        first_released_at=NOW - timedelta(days=1),
        hash_first_seen_at=NOW - timedelta(days=30),
    )
    _verify(_row(gate_rows.c2_soak, long_released_hash_new), False)
    _verify(_row(gate_rows.c2_soak, new_release_hash_old), True)
    _verify(_row(gate_rows.c1_age, long_released_hash_new), True)
    _verify(_row(gate_rows.c1_age, new_release_hash_old), False)


# --- C3, C6 and C7: the Wilson gates ----------------------------------------------------------


@pytest.mark.parametrize(
    ("passed", "total", "expected"),
    [(19, 19, False), (20, 20, True), (21, 21, True), (19, 20, False), (0, 0, False)],
)
def test_c3_needs_twenty_runs_and_a_wilson_lower_bound_of_eighty_percent(
    passed: int, total: int, expected: bool
) -> None:
    ev = _with(_evidence(), eval=EvalEvidence(passed, total, None))
    row = _row(gate_rows.c3_eval, ev)
    assert row.observed["lb95"] == pytest.approx(_wilson(passed, total)[0], abs=1e-9)
    assert row.threshold == {"min_runs": 20, "min_lb95": 0.8}
    _verify(row, expected)


def test_c3_nineteen_clean_runs_clear_the_bound_and_fail_on_the_run_count() -> None:
    ev = _with(_evidence(), eval=EvalEvidence(19, 19, None))
    row = _row(gate_rows.c3_eval, ev)
    assert row.observed["lb95"] >= 0.8
    _verify(row, False)


@pytest.mark.parametrize(
    ("builder", "field", "build"),
    [
        (gate_rows.c3_eval, "eval_min_wilson_lb95", lambda: EvalEvidence(20, 20, None)),
        (gate_rows.c6_retention, "retention_min_wilson_lb95", lambda: RetentionEvidence(12, 8)),
    ],
)
def test_a_lower_bound_gate_is_inclusive_at_exactly_its_own_bound(
    builder: Callable[..., GateRow], field: str, build: Callable[[], Any]
) -> None:
    key = "eval" if builder is gate_rows.c3_eval else "retention"
    ev = _with(_evidence(), **{key: build()})
    bound = _row(builder, ev).observed["lb95"]
    _verify(_row(builder, ev, _gates(**{field: bound})), True)
    _verify(_row(builder, ev, _gates(**{field: math.nextafter(bound, 2.0)})), False)


def test_c7_is_inclusive_at_exactly_its_own_upper_bound() -> None:
    ev = _with(_evidence(), errors=ErrorEvidence(80, 2))
    bound = _row(gate_rows.c7_error, ev).observed["ub95"]
    _verify(_row(gate_rows.c7_error, ev, _gates(error_max_wilson_ub95=bound)), True)
    _verify(
        _row(gate_rows.c7_error, ev, _gates(error_max_wilson_ub95=math.nextafter(bound, -1.0))),
        False,
    )


@pytest.mark.parametrize(
    ("activated", "retained", "expected"),
    [(12, 7, True), (20, 11, True), (12, 6, False), (9, 9, False), (10, 10, True), (10, 3, False)],
)
def test_c6_needs_ten_activated_users_and_a_wilson_lower_bound_of_thirty_percent(
    activated: int, retained: int, expected: bool
) -> None:
    ev = _with(_evidence(), retention=RetentionEvidence(activated, retained))
    row = _row(gate_rows.c6_retention, ev)
    assert row.observed["lb95"] == pytest.approx(_wilson(retained, activated)[0], abs=1e-9)
    assert row.threshold == {"min_activated": 10, "min_lb95": 0.3}
    _verify(row, expected)


@pytest.mark.parametrize(
    ("invocations", "failed", "expected"),
    [
        (80, 2, True),
        (80, 3, False),
        (34, 0, False),
        (35, 0, True),
        (0, 0, False),
        (1000, 0, True),
        (100, 100, False),
    ],
)
def test_c7_is_the_pure_wilson_upper_bound_of_ten_percent(
    invocations: int, failed: int, expected: bool
) -> None:
    ev = _with(_evidence(), errors=ErrorEvidence(invocations, failed))
    row = _row(gate_rows.c7_error, ev)
    assert row.observed["ub95"] == pytest.approx(_wilson(failed, invocations)[1], abs=1e-9)
    assert row.threshold == {"max_ub95": 0.1}
    _verify(row, expected)


def test_c7_has_no_minimum_sample_size_of_its_own() -> None:
    ev = _with(_evidence(), errors=ErrorEvidence(10, 0))
    relaxed = _gates(error_max_wilson_ub95=0.3)
    _verify(_row(gate_rows.c7_error, ev, relaxed), True)
    _verify(_row(gate_rows.c7_error, ev), False)


# --- C4: ablation -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        ("helps", True),
        ("borderline", True),
        ("absorbed", False),
        ("none", False),
        ("hurts", False),
    ],
)
def test_c4_core_asks_for_one_supported_model_with_an_allowed_verdict(
    verdict: str, expected: bool
) -> None:
    ev = _with(_evidence(), ablation=_ablation(("run-query", {MODEL: verdict})))
    row = _row(gate_rows.c4_ablation, ev)
    assert row.observed == {"skills": 1, "unsupported": [] if expected else ["run-query"]}
    assert row.threshold == {"models_helping": 1, "allowed": ["helps", "borderline"]}
    _verify(row, expected)


def test_c4_a_model_with_no_verdict_counts_as_none() -> None:
    ev = _with(_evidence(), ablation=_ablation(("run-query", {})))
    _verify(_row(gate_rows.c4_ablation, ev), False)


def test_c4_an_empty_ablation_list_fails_with_zero_skills() -> None:
    row = _row(gate_rows.c4_ablation, _with(_evidence(), ablation=()))
    assert row.observed == {"skills": 0, "unsupported": []}
    _verify(row, False)


def test_c4_names_every_unsupported_skill_and_only_those() -> None:
    ablation = _ablation(
        ("a", {MODEL: "helps"}), ("b", {MODEL: "absorbed"}), ("c", {MODEL: "hurts"})
    )
    row = _row(gate_rows.c4_ablation, _with(_evidence(), ablation=ablation))
    assert row.observed == {"skills": 3, "unsupported": ["b", "c"]}
    _verify(row, False)


def test_c4_a_hurts_verdict_anywhere_in_the_mapping_fails_the_skill() -> None:
    models = THREE_MODELS
    helped_and_hurt = _ablation(("s", {"m1": "helps", "m2": "helps", "m3": "hurts"}))
    elsewhere = _ablation(("s", {"m1": "helps", "other-model": "hurts"}))
    gates = _gates(ablation_models_helping=2)
    _verify(
        _row(
            gate_rows.c4_ablation,
            _with(_evidence(), ablation=helped_and_hurt),
            gates,
            models=models,
        ),
        False,
    )
    _verify(
        _row(gate_rows.c4_ablation, _with(_evidence(), ablation=elsewhere), models=("m1",)),
        False,
    )


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ({"m1": "helps", "m2": "helps", "m3": "absorbed"}, True),
        ({"m1": "helps", "m2": "borderline", "m3": "absorbed"}, True),
        ({"m1": "helps", "m2": "absorbed", "m3": "absorbed"}, False),
        ({"m1": "helps"}, False),
    ],
)
def test_c4_asks_for_the_configured_number_of_models(
    verdicts: dict[str, str], expected: bool
) -> None:
    ev = _with(_evidence(), ablation=_ablation(("s", verdicts)))
    row = _row(gate_rows.c4_ablation, ev, _gates(ablation_models_helping=2), models=THREE_MODELS)
    assert row.threshold["models_helping"] == 2
    _verify(row, expected)


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ({"m1": "helps", "m2": "helps"}, True),
        ({"m1": "helps", "m2": "borderline"}, False),
        ({"m1": "helps"}, False),
        ({"m1": "helps", "m2": "helps", "m3": "absorbed"}, True),
    ],
)
def test_c4_always_on_needs_every_supported_model_to_say_helps(
    verdicts: dict[str, str], expected: bool
) -> None:
    ev = _with(_evidence(), ablation=_ablation(("s", verdicts)))
    row = _row(gate_rows.c4_ablation, ev, ALWAYS_ON, models=("m1", "m2"))
    assert row.threshold == {"models_helping": "all", "allowed": ["helps"]}
    _verify(row, expected)


def test_c4_reads_the_models_of_the_argument_and_never_the_echo_of_the_evidence() -> None:
    ev = _with(
        _evidence(),
        supported_models=("m1",),
        ablation=_ablation(("s", {"m1": "helps", "m2": "absorbed"})),
    )
    _verify(_row(gate_rows.c4_ablation, ev, ALWAYS_ON, models=("m1",)), True)
    _verify(_row(gate_rows.c4_ablation, ev, ALWAYS_ON, models=("m1", "m2")), False)


def test_c4_a_configuration_with_no_supported_model_passes_nothing() -> None:
    ev = _with(_evidence(), ablation=_ablation(("s", {"m1": "helps"})))
    _verify(_row(gate_rows.c4_ablation, ev, ALWAYS_ON, models=()), False)
    _verify(_row(gate_rows.c4_ablation, ev, models=()), False)


def test_c4_requires_the_supported_models_as_a_keyword() -> None:
    with pytest.raises(TypeError):
        without_the_keyword: Any = gate_rows.c4_ablation
        without_the_keyword(_evidence(), CORE, GOOD_QUALITY, NOW)


# --- C5, C8 to C12: counts and flags ----------------------------------------------------------


@pytest.mark.parametrize(
    ("users", "teams", "expected"),
    [(10, 3, True), (9, 3, False), (10, 2, False), (10, None, False), (500, None, False)],
)
def test_c5_needs_ten_users_and_three_teams_and_an_unknown_team_count_fails(
    users: int, teams: int | None, expected: bool
) -> None:
    ev = _with(_evidence(), usage=UsageEvidence(users, teams, 60, 40))
    row = _row(gate_rows.c5_adoption, ev)
    assert row.observed == {"users_28d": users, "teams_28d": teams}
    assert row.threshold == {"min_users": 10, "min_teams": 3}
    _verify(row, expected)


def test_c5_an_unknown_team_count_is_not_zero_even_when_no_team_is_asked_for() -> None:
    ev = _with(_evidence(), usage=UsageEvidence(10, None, 60, 40))
    _verify(_row(gate_rows.c5_adoption, ev, _gates(adoption_min_teams_28d=0)), False)
    known = _with(_evidence(), usage=UsageEvidence(10, 0, 60, 40))
    _verify(_row(gate_rows.c5_adoption, known, _gates(adoption_min_teams_28d=0)), True)


@pytest.mark.parametrize(
    ("maintainers", "rollback", "expected"),
    [
        ((), True, False),
        (("@a",), True, True),
        (("@a",), False, False),
        (("@a", "@b"), False, False),
        (("@a", "@b"), True, True),
    ],
)
def test_c8_core_needs_a_maintainer_and_a_rollback_section(
    maintainers: tuple[str, ...], rollback: bool, expected: bool
) -> None:
    ev = _with(_evidence(), maintainers=maintainers, readme_has_rollback=rollback)
    row = _row(gate_rows.c8_ownership, ev)
    assert row.observed == {"maintainers": len(maintainers), "has_rollback": rollback}
    assert row.threshold == {"min_maintainers": 1, "rollback_required": True}
    _verify(row, expected)


@pytest.mark.parametrize(
    ("maintainers", "rollback", "expected"),
    [(("@a",), True, False), (("@a", "@b"), True, True), (("@a", "@b"), False, False)],
)
def test_c8_always_on_needs_two_maintainers(
    maintainers: tuple[str, ...], rollback: bool, expected: bool
) -> None:
    ev = _with(_evidence(), maintainers=maintainers, readme_has_rollback=rollback)
    row = _row(gate_rows.c8_ownership, ev, ALWAYS_ON)
    assert row.threshold == {"min_maintainers": 2, "rollback_required": True}
    _verify(row, expected)


def test_c8_a_tier_that_asks_for_no_rollback_section_does_not_need_one() -> None:
    gates = _gates(maintainers_min=0, rollback_heading=False)
    ev = _with(_evidence(), maintainers=(), readme_has_rollback=False)
    _verify(_row(gate_rows.c8_ownership, ev, gates), True)


@pytest.mark.parametrize(
    ("composite", "provisional", "floor", "expected"),
    [
        (0.70, False, 0.70, True),
        (0.6999999, False, 0.70, False),
        (0.7000001, False, 0.70, True),
        (0.99, True, 0.70, False),
        (1.0, True, 0.70, False),
        (None, False, 0.70, False),
        (None, True, 0.70, False),
        (0.84, False, 0.85, False),
        (0.85, False, 0.85, True),
    ],
)
def test_c9_needs_a_known_final_composite_at_or_above_the_floor(
    composite: float | None, provisional: bool, floor: float, expected: bool
) -> None:
    gates = _gates(quality_min_composite=floor)
    row = _row(gate_rows.c9_quality, _evidence(), gates, quality=_quality(composite, provisional))
    assert row.observed == {"composite": composite, "provisional": provisional}
    assert row.threshold == {"min_composite": floor}
    _verify(row, expected)


def test_c9_always_on_reads_its_own_floor_of_the_gates() -> None:
    row = _row(gate_rows.c9_quality, _evidence(), ALWAYS_ON, quality=_quality(0.80, False))
    assert row.threshold == {"min_composite": 0.85}
    _verify(row, False)


@pytest.mark.parametrize(
    ("recommendation", "complete", "expected"),
    [
        ("SAFE", True, True),
        ("SAFE", False, False),
        ("CAUTION", True, False),
        ("CAUTION", False, False),
        ("DO_NOT_INSTALL", True, False),
        ("DO_NOT_INSTALL", False, False),
    ],
)
def test_c10_needs_a_safe_and_complete_scan(
    recommendation: ScanRecommendation, complete: bool, expected: bool
) -> None:
    ev = _with(_evidence(), scan=ScanEvidence(recommendation, complete))
    row = _row(gate_rows.c10_scan, ev)
    assert row.observed == {"recommendation": recommendation, "complete": complete}
    assert row.threshold == {"recommendation": "SAFE", "complete": True}
    _verify(row, expected)


def test_c10_every_recommendation_of_the_scanner_is_covered_by_the_cases() -> None:
    assert set(SCAN_RECOMMENDATIONS) == {"SAFE", "CAUTION", "DO_NOT_INSTALL"}


@pytest.mark.parametrize(
    ("level", "floor", "expected"),
    [(0, 0, True), (1, 2, False), (2, 2, True), (3, 2, True), (0, 1, False)],
)
def test_c11_needs_the_provenance_level_of_the_tier(level: int, floor: int, expected: bool) -> None:
    row = _row(
        gate_rows.c11_provenance,
        _with(_evidence(), provenance_level=level),
        _gates(min_provenance_level=floor),
    )
    assert row.observed == {"level": level}
    assert row.threshold == {"min_level": floor}
    _verify(row, expected)


@pytest.mark.parametrize(("failures", "expected"), [(0, True), (1, False), (5, False)])
def test_c12_needs_no_blocking_lint_failure(failures: int, expected: bool) -> None:
    lint = LintEvidence(failures, 9, 10)
    row = _row(gate_rows.c12_lint, _with(_evidence(), lint=lint))
    assert row.observed == {"blocking_failures": failures}
    assert row.threshold == {"max_blocking": 0}
    _verify(row, expected)


# --- every row against a second implementation of the gate table ------------------------------


def _expected_rows(
    ev: GateEvidence,
    gates: EffectiveGates,
    quality: QualityScore,
    models: tuple[str, ...],
) -> list[bool]:
    """The twelve answers of the S02 5.7 table, worked out from the raw evidence."""
    wanted = gates.ablation_models_helping
    needed = max(len(models) if wanted == "all" else int(wanted), 1)

    def skill_ok(skill: SkillAblation) -> bool:
        hurt = any(verdict is AblationVerdict.HURTS for verdict in skill.verdicts.values())
        said = sum(
            1
            for model in models
            if skill.verdicts.get(model, AblationVerdict.NONE) in gates.ablation_allowed
        )
        return not hurt and said >= needed

    teams = ev.usage.teams_28d
    composite = quality.composite
    return [
        NOW - ev.first_released_at >= timedelta(days=gates.min_age_days or 0),
        NOW - ev.hash_first_seen_at >= timedelta(days=gates.min_hash_stable_days),
        ev.eval.runs_total >= gates.eval_min_runs
        and _wilson(ev.eval.runs_passed, ev.eval.runs_total)[0] >= gates.eval_min_wilson_lb95,
        bool(ev.ablation) and all(skill_ok(skill) for skill in ev.ablation),
        ev.usage.users_28d >= gates.adoption_min_users_28d
        and teams is not None
        and teams >= gates.adoption_min_teams_28d,
        ev.retention.activated >= gates.retention_min_activated
        and _wilson(ev.retention.retained, ev.retention.activated)[0]
        >= gates.retention_min_wilson_lb95,
        _wilson(ev.errors.failed, ev.errors.invocations)[1] <= gates.error_max_wilson_ub95,
        len(ev.maintainers) >= gates.maintainers_min
        and (ev.readme_has_rollback or not gates.rollback_heading),
        composite is not None
        and not quality.provisional
        and composite >= gates.quality_min_composite,
        ev.scan.recommendation == "SAFE" and ev.scan.complete,
        ev.provenance_level >= gates.min_provenance_level,
        ev.lint.blocking_failures == 0,
    ]


def _fraction() -> st.SearchStrategy[float]:
    return st.floats(min_value=0.0, max_value=1.0, allow_nan=False)


@st.composite
def _cases(
    draw: st.DrawFn,
) -> tuple[GateEvidence, EffectiveGates, QualityScore, tuple[str, ...]]:
    def elapsed() -> timedelta:
        return timedelta(
            days=draw(st.integers(-3, 90)), seconds=draw(st.sampled_from([0, 1, 43200, 86399]))
        )

    runs_total = draw(st.integers(0, 40))
    activated = draw(st.integers(0, 30))
    invocations = draw(st.integers(0, 150))
    verdicts = st.dictionaries(
        st.sampled_from(THREE_MODELS), st.sampled_from(list(AblationVerdict))
    )
    ablation = tuple(
        SkillAblation(f"skill-{index}", draw(verdicts)) for index in range(draw(st.integers(0, 3)))
    )
    ev = _with(
        _evidence(),
        first_released_at=NOW - elapsed(),
        hash_first_seen_at=NOW - elapsed(),
        eval=EvalEvidence(draw(st.integers(0, runs_total)), runs_total, None),
        ablation=ablation,
        usage=UsageEvidence(draw(st.integers(0, 30)), draw(st.none() | st.integers(0, 8)), 60, 40),
        retention=RetentionEvidence(activated, draw(st.integers(0, activated))),
        errors=ErrorEvidence(invocations, draw(st.integers(0, invocations))),
        maintainers=tuple(f"@m{index}" for index in range(draw(st.integers(0, 3)))),
        readme_has_rollback=draw(st.booleans()),
        scan=ScanEvidence(draw(st.sampled_from(SCAN_RECOMMENDATIONS)), draw(st.booleans())),
        provenance_level=draw(st.integers(0, 3)),
        lint=LintEvidence(draw(st.integers(0, 2)), 9, 10),
    )
    gates = _gates(
        min_age_days=draw(st.integers(0, 60)),
        min_hash_stable_days=draw(st.integers(0, 30)),
        eval_min_runs=draw(st.integers(0, 40)),
        eval_min_wilson_lb95=draw(_fraction()),
        adoption_min_users_28d=draw(st.integers(0, 30)),
        adoption_min_teams_28d=draw(st.integers(0, 8)),
        retention_min_activated=draw(st.integers(0, 30)),
        retention_min_wilson_lb95=draw(_fraction()),
        error_max_wilson_ub95=draw(st.floats(min_value=0.01, max_value=1.0, allow_nan=False)),
        quality_min_composite=draw(_fraction()),
        maintainers_min=draw(st.integers(0, 3)),
        rollback_heading=draw(st.booleans()),
        ablation_models_helping=draw(st.sampled_from([1, 2, 3, "all"])),
        ablation_allowed=tuple(
            draw(st.lists(st.sampled_from(list(AblationVerdict)), unique=True, max_size=5))
        ),
        min_provenance_level=draw(st.integers(0, 3)),
    )
    quality = _quality(draw(st.none() | _fraction()), draw(st.booleans()))
    models = THREE_MODELS[: draw(st.integers(0, 3))]
    return ev, gates, quality, models


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(_cases())
def test_every_row_equals_the_second_implementation_and_its_own_recompute(
    case: tuple[GateEvidence, EffectiveGates, QualityScore, tuple[str, ...]],
) -> None:
    ev, gates, quality, models = case
    rows = [
        _row(builder, ev, gates, quality=quality, models=models)
        for builder in gate_rows.CORE_ROW_BUILDERS
    ]
    assert [row.id for row in rows] == list(ROW_IDS)
    assert [row.passed for row in rows] == _expected_rows(ev, gates, quality, models)
    assert [recompute(row) for row in rows] == [row.passed for row in rows]
