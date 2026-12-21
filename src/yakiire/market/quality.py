"""The quality composite of one plugin version: eight components and their renormalised mean.

S02 5.6. Each component is a number in 0..1 or None (unknown, because the sample is below its
`min_n` or the signal is missing):

* `lint`: non-blocking rules passed over the rules that apply.
* `eval`: Wilson LB95 of the eval runs passed.
* `ablation`: mean over the listed skills of the mean over `cfg.supported_models` of the value of
  the verdict (a model with no verdict counts as `none`). The models are the ones of the
  configuration: `evidence.supported_models` is only an echo and cannot change the score.
* `usage`: `min(1, ln(1 + users_28d) / ln(1 + max(p95, 10)))`, an unknown p95 meaning the floor.
* `retention`: Wilson LB95 of the retained users among the activated ones.
* `error`: 1 minus the Wilson UB95 of the failed invocations.
* `cost`: 1 minus the median tokens per use over the token budget of the tier, at most 1.
* `freshness`: `2 ** (-days since the last passing eval / half-life)`, with fractional days.

The composite is `sum(w_i * c_i) / sum(w_i)` over the known components, with the weights of the
configuration. Any unknown component marks the score provisional; a blocking lint failure makes
the composite None (a hard gate) and the score provisional. The numbers are stored unrounded.

The Wilson bounds come from `yakiire.core.stats.wilson_interval`, the one implementation of the
product. The function is pure: the clock is the `now` argument.
"""

import math
from datetime import datetime
from typing import Final

from yakiire.core.stats import wilson_interval
from yakiire.market.config_model import (
    MarketConfig,
    QualityAblationValues,
    QualityTierBudgets,
    QualityWeights,
)
from yakiire.market.gate_models import GateEvidence, QualityScore
from yakiire.market.models import AblationVerdict, Tier

__all__ = ["QUALITY_COMPONENTS", "compute_quality"]

QUALITY_COMPONENTS: Final[tuple[str, ...]] = (
    "lint",
    "eval",
    "ablation",
    "usage",
    "retention",
    "error",
    "cost",
    "freshness",
)

USAGE_P95_FLOOR: Final = 10  # S02 5.6: an empty tier cannot divide by zero (S04 D-S04-8)
SECONDS_PER_DAY: Final = 86_400.0
LOWER_BOUND: Final = 0  # index of the lower end of a Wilson interval
UPPER_BOUND: Final = 1  # index of the upper end of a Wilson interval


def _lint(ev: GateEvidence) -> float | None:
    lint = ev.lint
    if lint.nonblocking_total == 0:
        return None
    return lint.nonblocking_passed / lint.nonblocking_total


def _eval(ev: GateEvidence, cfg: MarketConfig) -> float | None:
    runs = ev.eval
    if runs.runs_total < cfg.quality.min_n.eval_runs:
        return None
    return wilson_interval(runs.runs_passed, runs.runs_total)[LOWER_BOUND]


def _verdict_values(values: QualityAblationValues) -> dict[AblationVerdict, float]:
    return {
        AblationVerdict.HELPS: values.helps,
        AblationVerdict.BORDERLINE: values.borderline,
        AblationVerdict.ABSORBED: values.absorbed,
        AblationVerdict.HURTS: values.hurts,
        AblationVerdict.NONE: values.none,
    }


def _ablation(ev: GateEvidence, cfg: MarketConfig) -> float | None:
    models = cfg.supported_models
    if not ev.ablation or not models:
        return None
    values = _verdict_values(cfg.quality.ablation_values)
    per_skill = [
        math.fsum(values[skill.verdicts.get(model, AblationVerdict.NONE)] for model in models)
        / len(models)
        for skill in ev.ablation
    ]
    return math.fsum(per_skill) / len(per_skill)


def _usage(ev: GateEvidence) -> float:
    p95 = ev.usage.p95_users_28d_in_tier
    reference = USAGE_P95_FLOOR if p95 is None else max(p95, USAGE_P95_FLOOR)
    return min(1.0, math.log(1 + ev.usage.users_28d) / math.log(1 + reference))


def _retention(ev: GateEvidence, cfg: MarketConfig) -> float | None:
    retention = ev.retention
    if retention.activated < cfg.quality.min_n.activated_users:
        return None
    return wilson_interval(retention.retained, retention.activated)[LOWER_BOUND]


def _error(ev: GateEvidence, cfg: MarketConfig) -> float | None:
    errors = ev.errors
    if errors.invocations < cfg.quality.min_n.invocations:
        return None
    return 1.0 - wilson_interval(errors.failed, errors.invocations)[UPPER_BOUND]


def _tier_budget(budgets: QualityTierBudgets, tier: Tier) -> int:
    by_tier = {
        Tier.DOMAIN: budgets.domain,
        Tier.CORE: budgets.core,
        Tier.ALWAYS_ON: budgets.always_on,
    }
    return by_tier[tier]


def _cost(ev: GateEvidence, cfg: MarketConfig) -> float | None:
    median = ev.median_tokens_per_use
    if median is None:
        return None
    budget = _tier_budget(cfg.quality.tier_budget_tokens, ev.current_tier)
    if budget < 1:
        raise ValueError("quality.tier_budget_tokens must be positive")
    return 1.0 - min(1.0, median / budget)


def _freshness(ev: GateEvidence, cfg: MarketConfig, now: datetime) -> float | None:
    last_pass = ev.eval.last_pass_at
    if last_pass is None:
        return None
    half_life = cfg.quality.freshness_half_life_days
    if half_life < 1:
        raise ValueError("quality.freshness_half_life_days must be positive")
    days = max(0.0, (now - last_pass).total_seconds() / SECONDS_PER_DAY)
    return math.pow(2.0, -days / half_life)


def _weights(weights: QualityWeights) -> dict[str, float]:
    return {
        "lint": weights.lint,
        "eval": weights.eval,
        "ablation": weights.ablation,
        "usage": weights.usage,
        "retention": weights.retention,
        "error": weights.error,
        "cost": weights.cost,
        "freshness": weights.freshness,
    }


def _renormalised(known: list[tuple[float, float]]) -> float | None:
    """The weighted mean of the known (weight, component) pairs; None when no weight is left."""
    total_weight = math.fsum(weight for weight, _ in known)
    if total_weight <= 0.0:
        return None
    return math.fsum(weight * component for weight, component in known) / total_weight


def compute_quality(ev: GateEvidence, cfg: MarketConfig, *, now: datetime) -> QualityScore:
    """The quality score of `ev` under the weights, sample sizes and budgets of `cfg`."""
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    components: dict[str, float | None] = {
        "lint": _lint(ev),
        "eval": _eval(ev, cfg),
        "ablation": _ablation(ev, cfg),
        "usage": _usage(ev),
        "retention": _retention(ev, cfg),
        "error": _error(ev, cfg),
        "cost": _cost(ev, cfg),
        "freshness": _freshness(ev, cfg, now),
    }
    weights = _weights(cfg.quality.weights)
    known = [
        (weights[name], value)
        for name in QUALITY_COMPONENTS
        if (value := components[name]) is not None
    ]
    blocked = ev.lint.blocking_failures > 0
    composite = None if blocked else _renormalised(known)
    provisional = composite is None or len(known) < len(QUALITY_COMPONENTS)
    return QualityScore(
        composite=composite, provisional=provisional, components=components, weights=weights
    )
