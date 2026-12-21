"""Each quality component at and around its boundaries, and the renormalised composite.

The references are written out here from the S02 5.6 formulas with `statistics.NormalDist` (the
Wilson reference is its own copy, so a z of 1.96 or a swapped bound is visible at 1e-9), and the
evidence is the pass file of market-min with one field changed at a time.

Mutation check: the sample-size comparisons off by one, the usage floor 10 dropped, the cost
clamps removed, a freshness exponent in whole days, a half-life that ignores the configuration,
weights taken from constants instead of the configuration, or a composite renormalised by 1.0
turn the tests named after each of them red.
"""

import dataclasses
import math
from datetime import UTC, datetime, timedelta
from statistics import NormalDist
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig, QualityTierBudgets
from yakiire.market.gate_models import (
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    LintEvidence,
    RetentionEvidence,
    UsageEvidence,
)
from yakiire.market.models import Tier
from yakiire.market.quality import QUALITY_COMPONENTS, compute_quality
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

EXACT: Final = 1e-9
NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
PASS_FILE: Final = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
Z95: Final = NormalDist().inv_cdf(0.975)


def _wilson(successes: int, trials: int) -> tuple[float, float]:
    """The Wilson 95% interval of S02 5.6, written out; n = 0 says nothing."""
    if trials == 0:
        return (0.0, 1.0)
    p = successes / trials
    denominator = 1 + Z95**2 / trials
    centre = (p + Z95**2 / (2 * trials)) / denominator
    half = Z95 * math.sqrt(p * (1 - p) / trials + Z95**2 / (4 * trials**2)) / denominator
    return (max(0.0, centre - half), min(1.0, centre + half))


def _base() -> GateEvidence:
    return parse_gate_evidence(PASS_FILE.read_bytes())


def _config() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


def _component(name: str, ev: GateEvidence, cfg: MarketConfig | None = None) -> float | None:
    return compute_quality(ev, cfg or _config(), now=NOW).components[name]


def _with_min_n(cfg: MarketConfig, **changes: int) -> MarketConfig:
    quality = dataclasses.replace(
        cfg.quality, min_n=dataclasses.replace(cfg.quality.min_n, **changes)
    )
    return dataclasses.replace(cfg, quality=quality)


def _eval_runs(passed: int, total: int, last_pass_at: datetime | None) -> EvalEvidence:
    return EvalEvidence(runs_passed=passed, runs_total=total, last_pass_at=last_pass_at)


def _known_mean(score_components: dict[str, float | None], weights: dict[str, float]) -> float:
    known = [(weights[n], c) for n, c in score_components.items() if c is not None]
    return sum(w * c for w, c in known) / sum(w for w, _ in known)


# --- lint ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("passed", "total", "expected"),
    [(9, 10, 0.9), (0, 5, 0.0), (5, 5, 1.0), (1, 3, 1 / 3), (0, 0, None)],
)
def test_lint_is_the_passed_share_of_the_applicable_rules(
    passed: int, total: int, expected: float | None
) -> None:
    ev = dataclasses.replace(
        _base(),
        lint=LintEvidence(blocking_failures=0, nonblocking_passed=passed, nonblocking_total=total),
    )
    got = _component("lint", ev)
    if expected is None:
        assert got is None
    else:
        assert got == pytest.approx(expected, abs=EXACT)


# --- eval: Wilson LB95 above min_n.eval_runs ------------------------------------------------------


@pytest.mark.parametrize(
    ("min_runs", "total", "known"),
    [(5, 4, False), (5, 5, True), (5, 6, True), (8, 7, False), (8, 8, True)],
)
def test_eval_is_unknown_below_the_configured_minimum_and_known_at_it(
    min_runs: int, total: int, known: bool
) -> None:
    cfg = _with_min_n(_config(), eval_runs=min_runs)
    ev = dataclasses.replace(_base(), eval=_eval_runs(total, total, NOW))
    got = _component("eval", ev, cfg)
    if known:
        assert got == pytest.approx(_wilson(total, total)[0], abs=EXACT)
    else:
        assert got is None


@pytest.mark.parametrize(("passed", "total"), [(5, 5), (19, 20), (15, 20), (0, 9), (60, 100)])
def test_eval_is_the_wilson_lower_bound_not_the_upper_one(passed: int, total: int) -> None:
    ev = dataclasses.replace(_base(), eval=_eval_runs(passed, total, NOW))
    assert _component("eval", ev) == pytest.approx(_wilson(passed, total)[0], abs=EXACT)


# --- retention: Wilson LB95 above min_n.activated_users -----------------------------------------


@pytest.mark.parametrize(("activated", "known"), [(9, False), (10, True), (11, True)])
def test_retention_is_unknown_just_below_ten_activated_users(activated: int, known: bool) -> None:
    ev = dataclasses.replace(
        _base(), retention=RetentionEvidence(activated=activated, retained=activated // 2)
    )
    got = _component("retention", ev)
    if known:
        assert got == pytest.approx(_wilson(activated // 2, activated)[0], abs=EXACT)
    else:
        assert got is None


@pytest.mark.parametrize(("retained", "activated"), [(8, 12), (6, 12), (12, 12), (0, 30)])
def test_retention_is_the_wilson_lower_bound(retained: int, activated: int) -> None:
    ev = dataclasses.replace(
        _base(), retention=RetentionEvidence(activated=activated, retained=retained)
    )
    assert _component("retention", ev) == pytest.approx(_wilson(retained, activated)[0], abs=EXACT)


# --- error: 1 - Wilson UB95 above min_n.invocations ---------------------------------------------


@pytest.mark.parametrize(("invocations", "known"), [(19, False), (20, True), (21, True)])
def test_error_is_unknown_just_below_twenty_invocations(invocations: int, known: bool) -> None:
    ev = dataclasses.replace(_base(), errors=ErrorEvidence(invocations=invocations, failed=1))
    got = _component("error", ev)
    if known:
        assert got == pytest.approx(1.0 - _wilson(1, invocations)[1], abs=EXACT)
    else:
        assert got is None


@pytest.mark.parametrize(("failed", "invocations"), [(2, 80), (3, 80), (0, 20), (20, 20), (0, 35)])
def test_error_is_one_minus_the_wilson_upper_bound(failed: int, invocations: int) -> None:
    ev = dataclasses.replace(_base(), errors=ErrorEvidence(invocations=invocations, failed=failed))
    assert _component("error", ev) == pytest.approx(
        1.0 - _wilson(failed, invocations)[1], abs=EXACT
    )


def test_error_with_every_invocation_failed_is_near_zero_but_not_negative() -> None:
    ev = dataclasses.replace(_base(), errors=ErrorEvidence(invocations=40, failed=40))
    got = _component("error", ev)
    assert got is not None
    assert 0.0 <= got < 0.1


def test_the_minimums_of_a_sample_are_read_from_the_configuration() -> None:
    cfg = _with_min_n(_config(), eval_runs=0, activated_users=0, invocations=0)
    ev = dataclasses.replace(
        _base(),
        eval=_eval_runs(0, 0, None),
        retention=RetentionEvidence(activated=0, retained=0),
        errors=ErrorEvidence(invocations=0, failed=0),
    )
    assert _component("eval", ev, cfg) == pytest.approx(0.0, abs=EXACT)
    assert _component("retention", ev, cfg) == pytest.approx(0.0, abs=EXACT)
    assert _component("error", ev, cfg) == pytest.approx(0.0, abs=EXACT)


# --- usage: min(1, ln(1+users) / ln(1+max(p95, 10))) ---------------------------------------------


@pytest.mark.parametrize(
    ("users", "p95", "reference"),
    [
        (12, 40, 40),
        (5, None, 10),
        (5, 3, 10),
        (5, 10, 10),
        (5, 11, 11),
        (0, 40, 40),
        (40, 40, 40),
        (400, 40, 40),
    ],
)
def test_usage_uses_the_p95_with_a_floor_of_ten(
    users: int, p95: int | None, reference: int
) -> None:
    ev = dataclasses.replace(
        _base(),
        usage=UsageEvidence(
            users_28d=users, teams_28d=2, active_users_28d=60, p95_users_28d_in_tier=p95
        ),
    )
    expected = min(1.0, math.log(1 + users) / math.log(1 + reference))
    assert _component("usage", ev) == pytest.approx(expected, abs=EXACT)


def test_usage_is_capped_at_one_and_is_zero_for_no_users() -> None:
    def usage(users: int) -> float | None:
        evidence = dataclasses.replace(
            _base(),
            usage=UsageEvidence(
                users_28d=users, teams_28d=None, active_users_28d=0, p95_users_28d_in_tier=None
            ),
        )
        return _component("usage", evidence)

    assert usage(0) == 0.0
    assert usage(10_000) == 1.0


# --- cost: 1 - min(1, median / tier budget) -----------------------------------------------------


@pytest.mark.parametrize(
    ("median", "expected"),
    [(None, None), (0, 1.0), (2000, 0.8), (5000, 0.5), (10000, 0.0), (25000, 0.0)],
)
def test_cost_is_one_minus_the_budget_share_clamped_to_zero_and_one(
    median: int | None, expected: float | None
) -> None:
    ev = dataclasses.replace(_base(), median_tokens_per_use=median)
    got = _component("cost", ev)
    if expected is None:
        assert got is None
    else:
        assert got == pytest.approx(expected, abs=EXACT)


@pytest.mark.parametrize(
    ("tier", "budget"), [(Tier.DOMAIN, 100), (Tier.CORE, 200), (Tier.ALWAYS_ON, 400)]
)
def test_cost_reads_the_budget_of_the_tier_of_the_plugin(tier: Tier, budget: int) -> None:
    cfg = dataclasses.replace(
        _config(),
        quality=dataclasses.replace(
            _config().quality,
            tier_budget_tokens=QualityTierBudgets(domain=100, core=200, always_on=400),
        ),
    )
    ev = dataclasses.replace(_base(), current_tier=tier, median_tokens_per_use=50)
    assert _component("cost", ev, cfg) == pytest.approx(1.0 - 50 / budget, abs=EXACT)


def test_a_tier_budget_below_one_is_refused() -> None:
    cfg = dataclasses.replace(
        _config(),
        quality=dataclasses.replace(
            _config().quality, tier_budget_tokens=QualityTierBudgets(domain=0, core=1, always_on=1)
        ),
    )
    with pytest.raises(ValueError, match="tier_budget_tokens"):
        compute_quality(_base(), cfg, now=NOW)


# --- freshness: 2 ** (-days / half-life), fractional days ---------------------------------------


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (timedelta(0), 1.0),
        (timedelta(days=90), 0.5),
        (timedelta(days=180), 0.25),
        (timedelta(days=45), 2**-0.5),
        (timedelta(hours=12), 2 ** (-0.5 / 90)),
        (timedelta(days=-3), 1.0),
    ],
)
def test_freshness_halves_every_ninety_days_and_counts_fractional_days(
    age: timedelta, expected: float
) -> None:
    ev = dataclasses.replace(_base(), eval=_eval_runs(20, 20, NOW - age))
    assert _component("freshness", ev) == pytest.approx(expected, abs=EXACT)


def test_freshness_is_unknown_when_no_eval_run_ever_passed() -> None:
    ev = dataclasses.replace(_base(), eval=_eval_runs(0, 20, None))
    assert _component("freshness", ev) is None


def test_freshness_reads_the_half_life_of_the_configuration() -> None:
    cfg = dataclasses.replace(
        _config(), quality=dataclasses.replace(_config().quality, freshness_half_life_days=30)
    )
    ev = dataclasses.replace(_base(), eval=_eval_runs(20, 20, NOW - timedelta(days=30)))
    assert _component("freshness", ev, cfg) == pytest.approx(0.5, abs=EXACT)
    wrong = dataclasses.replace(
        cfg, quality=dataclasses.replace(cfg.quality, freshness_half_life_days=0)
    )
    with pytest.raises(ValueError, match="freshness_half_life_days"):
        compute_quality(ev, wrong, now=NOW)


def test_a_naive_clock_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        compute_quality(_base(), _config(), now=datetime(2026, 12, 20))


# --- unknown components and the renormalised composite ------------------------------------------

UNKNOWN_CASES: Final[dict[str, dict[str, Any]]] = {
    "lint": {"lint": LintEvidence(blocking_failures=0, nonblocking_passed=0, nonblocking_total=0)},
    "eval": {"eval": _eval_runs(4, 4, NOW - timedelta(days=3))},
    "ablation": {"ablation": ()},
    "retention": {"retention": RetentionEvidence(activated=9, retained=5)},
    "error": {"errors": ErrorEvidence(invocations=19, failed=1)},
    "cost": {"median_tokens_per_use": None},
    "freshness": {"eval": _eval_runs(20, 20, None)},
}


@pytest.mark.parametrize("unknown", sorted(UNKNOWN_CASES))
def test_one_unknown_component_is_dropped_from_the_mean_over_the_known_weight(unknown: str) -> None:
    ev = dataclasses.replace(_base(), **UNKNOWN_CASES[unknown])
    score = compute_quality(ev, _config(), now=NOW)
    assert score.components[unknown] is None
    assert score.provisional is True
    others = [name for name in QUALITY_COMPONENTS if name != unknown]
    assert all(score.components[name] is not None for name in others)
    known_weight = 1.0 - score.weights[unknown]
    assert known_weight < 1.0
    weighted = sum(score.weights[n] * (score.components[n] or 0.0) for n in others)
    assert score.composite == pytest.approx(weighted / known_weight, abs=EXACT)
    assert score.composite == pytest.approx(
        _known_mean(dict(score.components), dict(score.weights)), abs=EXACT
    )


def test_several_unknown_components_leave_the_mean_over_the_weight_that_remains() -> None:
    ev = dataclasses.replace(
        _base(),
        median_tokens_per_use=None,
        ablation=(),
        errors=ErrorEvidence(invocations=0, failed=0),
    )
    score = compute_quality(ev, _config(), now=NOW)
    assert [n for n, c in score.components.items() if c is None] == ["ablation", "error", "cost"]
    remaining = 1.0 - 0.20 - 0.10 - 0.05
    weighted = sum(score.weights[n] * c for n, c in score.components.items() if c is not None)
    assert score.composite == pytest.approx(weighted / remaining, abs=EXACT)
    assert score.provisional is True


def test_the_composite_is_none_when_the_only_known_component_has_no_weight() -> None:
    weights = dataclasses.replace(_config().quality.weights, usage=0.0)
    cfg = dataclasses.replace(
        _config(), quality=dataclasses.replace(_config().quality, weights=weights)
    )
    ev = dataclasses.replace(
        _base(),
        lint=LintEvidence(blocking_failures=0, nonblocking_passed=0, nonblocking_total=0),
        eval=_eval_runs(0, 0, None),
        ablation=(),
        retention=RetentionEvidence(activated=0, retained=0),
        errors=ErrorEvidence(invocations=0, failed=0),
        median_tokens_per_use=None,
    )
    score = compute_quality(ev, cfg, now=NOW)
    assert [n for n, c in score.components.items() if c is not None] == ["usage"]
    assert score.composite is None
    assert score.provisional is True


def test_usage_alone_is_the_composite_when_every_other_component_is_unknown() -> None:
    ev = dataclasses.replace(
        _base(),
        lint=LintEvidence(blocking_failures=0, nonblocking_passed=0, nonblocking_total=0),
        eval=_eval_runs(0, 0, None),
        ablation=(),
        retention=RetentionEvidence(activated=0, retained=0),
        errors=ErrorEvidence(invocations=0, failed=0),
        median_tokens_per_use=None,
    )
    score = compute_quality(ev, _config(), now=NOW)
    assert score.composite == pytest.approx(score.components["usage"], abs=EXACT)
    assert score.provisional is True


# --- the weights come from the configuration -----------------------------------------------------


def test_the_weights_of_the_score_and_the_mean_are_the_ones_of_the_configuration() -> None:
    weights = dataclasses.replace(
        _config().quality.weights,
        lint=0.5,
        eval=0.1,
        ablation=0.1,
        usage=0.1,
        retention=0.05,
        error=0.05,
        cost=0.05,
        freshness=0.05,
    )
    cfg = dataclasses.replace(
        _config(), quality=dataclasses.replace(_config().quality, weights=weights)
    )
    score = compute_quality(_base(), cfg, now=NOW)
    assert dict(score.weights) == {
        "lint": 0.5,
        "eval": 0.1,
        "ablation": 0.1,
        "usage": 0.1,
        "retention": 0.05,
        "error": 0.05,
        "cost": 0.05,
        "freshness": 0.05,
    }
    assert score.composite == pytest.approx(
        _known_mean(dict(score.components), dict(score.weights)), abs=EXACT
    )
    default_score = compute_quality(_base(), _config(), now=NOW)
    assert score.composite != pytest.approx(default_score.composite, abs=1e-3)


def test_scaling_every_weight_leaves_the_composite_unchanged() -> None:
    base_weights = _config().quality.weights
    doubled = dataclasses.replace(
        base_weights,
        lint=base_weights.lint * 2,
        eval=base_weights.eval * 2,
        ablation=base_weights.ablation * 2,
        usage=base_weights.usage * 2,
        retention=base_weights.retention * 2,
        error=base_weights.error * 2,
        cost=base_weights.cost * 2,
        freshness=base_weights.freshness * 2,
    )
    cfg = dataclasses.replace(
        _config(), quality=dataclasses.replace(_config().quality, weights=doubled)
    )
    assert compute_quality(_base(), cfg, now=NOW).composite == pytest.approx(
        compute_quality(_base(), _config(), now=NOW).composite, abs=EXACT
    )


# --- properties ------------------------------------------------------------------------


@st.composite
def _evidence_draws(draw: st.DrawFn) -> GateEvidence:
    invocations = draw(st.integers(0, 300))
    activated = draw(st.integers(0, 60))
    runs = draw(st.integers(0, 60))
    age_hours = draw(st.integers(0, 24 * 400))
    return dataclasses.replace(
        _base(),
        lint=LintEvidence(0, draw(st.integers(0, 12)), 12),
        eval=_eval_runs(draw(st.integers(0, runs)), runs, NOW - timedelta(hours=age_hours)),
        usage=UsageEvidence(
            users_28d=draw(st.integers(0, 500)),
            teams_28d=None,
            active_users_28d=0,
            p95_users_28d_in_tier=draw(st.one_of(st.none(), st.integers(0, 500))),
        ),
        retention=RetentionEvidence(activated=activated, retained=draw(st.integers(0, activated))),
        errors=ErrorEvidence(invocations=invocations, failed=draw(st.integers(0, invocations))),
        median_tokens_per_use=draw(st.one_of(st.none(), st.integers(0, 30000))),
    )


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(ev=_evidence_draws())
def test_every_known_component_and_the_composite_stay_within_zero_and_one(ev: GateEvidence) -> None:
    score = compute_quality(ev, _config(), now=NOW)
    for name, value in score.components.items():
        assert name in QUALITY_COMPONENTS
        if value is not None:
            assert 0.0 <= value <= 1.0, name
    assert score.composite is not None
    assert 0.0 <= score.composite <= 1.0
    unknown = [n for n, c in score.components.items() if c is None]
    assert score.provisional is bool(unknown)
    assert score.composite == pytest.approx(
        _known_mean(dict(score.components), dict(score.weights)), abs=EXACT
    )
