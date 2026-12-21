"""Demotion evaluation: the three triggers D1..D3 of S02 5.7, one pure function each.

`evaluate_demotion(ev, cfg, *, now)` reads the evidence of a plugin version that sits in the core
or always-on tier and says whether a demotion to the tier one below should be proposed. It reads
no file and no clock; the evidence, the configuration and the instant are all arguments.

* D1 `quality_low`: the newest `consecutive_weeks` weekly scores are all known, not provisional,
  below `quality_below`, and each exactly seven days after the one before. A provisional score
  never fires a trigger (S02 5.6).
* D2 `ablation_unsupported` (OD-W2-30): a skill that has at least one verdict other than `none`
  and no supported model whose verdict is allowed for the tier the plugin sits in now (core:
  helps or borderline, always-on: helps). A skill with only `none` verdicts has no data and never
  fires: no data does not demote. The models are the ones of the configuration.
* D3 `error_high`: at least `min_invocations` invocations and a Wilson UB95 of the failure rate
  above `error_ub95_above`.

A row whose `passed` is True means its trigger FIRED; the result passes when any row fired and its
outcome is `triggered`, else `clear`. Every row records what it saw under `observed` and what it
was held to under `threshold`, with the keys of the contract, and `passed` is a pure function of
those two mappings, so the V6 check of S02 5.8 recomputes it from a stored row alone.

PROPOSAL (the spec is silent, recorded for the PR body):
- A domain plugin has no tier below it: the result has no rows, passes nothing, is `clear` and
  names the domain tier as its target.
- `now` is checked to be timezone-aware and is read by no trigger: D1 reads stored week starts.
- The result carries no quality score (`quality` None): D1 reads the stored weekly composites.
- D2 `observed.skills` lists the names of the skills that fired, in evidence order, and fires
  when the list is not empty. A verdict of a model outside the configured list still counts as
  data (the skill is considered) but never as support.
- D3 has no minimum failure count, so with the defaults 20 or 21 clean invocations already give
  an upper bound of 0.161 or 0.155, above the cap, and fire the trigger; it is the rule exactly
  as the spec words it.
"""

from collections.abc import Sequence
from datetime import date, datetime, timedelta
from typing import Final

from yakiire.core.stats import wilson_interval
from yakiire.market.config_model import DemotionGates, MarketConfig, effective_gates
from yakiire.market.gate_models import (
    GateEvidence,
    GateResult,
    GateRow,
    SkillAblation,
    WeeklyQuality,
)
from yakiire.market.models import AblationVerdict, Tier

__all__ = [
    "DEMOTION_ROW_IDS",
    "d1_quality_low",
    "d2_ablation_unsupported",
    "d3_error_high",
    "evaluate_demotion",
]

DEMOTION_ROW_IDS: Final = ("D1", "D2", "D3")
UPPER_BOUND: Final = 1  # index of the upper end of a Wilson interval
ONE_WEEK: Final = timedelta(days=7)


def _is_low(week: WeeklyQuality, ceiling: float) -> bool:
    """A week counts toward D1 when its score is known, not provisional and below the ceiling."""
    return week.composite is not None and not week.provisional and week.composite < ceiling


def _low_streak(newest_first: Sequence[WeeklyQuality], ceiling: float) -> int:
    """How many low weeks, each exactly seven days after the one before, end at the newest."""
    streak = 0
    later: date | None = None
    for week in newest_first:
        if not _is_low(week, ceiling):
            break
        if later is not None and later - week.week_start != ONE_WEEK:
            break
        streak += 1
        later = week.week_start
    return streak


def d1_quality_low(ev: GateEvidence, limits: DemotionGates) -> GateRow:
    """D1: the newest `consecutive_weeks` weekly scores are all low, adjacent and not provisional.

    The stored weeks may come in any order; they are sorted by `week_start` here. Fewer weeks
    than asked for, a gap of more than seven days, a provisional or unknown week and a score at or
    above the ceiling all end the run, so none of them fires the trigger.
    """
    newest_first = sorted(ev.weekly_quality, key=lambda week: week.week_start, reverse=True)
    weeks = _low_streak(newest_first, limits.quality_below)
    newest_week = newest_first[0].week_start.isoformat() if newest_first else None
    return GateRow(
        "D1",
        "quality_low",
        weeks >= limits.consecutive_weeks,
        {"weeks": weeks, "newest_week": newest_week},
        {"consecutive_weeks": limits.consecutive_weeks, "quality_below": limits.quality_below},
    )


def _has_data(skill: SkillAblation) -> bool:
    """A skill has data when any model gave a verdict other than `none`."""
    return any(verdict is not AblationVerdict.NONE for verdict in skill.verdicts.values())


def _is_backed(
    skill: SkillAblation,
    supported_models: tuple[str, ...],
    allowed: tuple[AblationVerdict, ...],
) -> bool:
    """A supported model has an allowed verdict for the skill; a missing verdict counts as none."""
    return any(
        skill.verdicts.get(model, AblationVerdict.NONE) in allowed for model in supported_models
    )


def d2_ablation_unsupported(
    ev: GateEvidence,
    allowed: tuple[AblationVerdict, ...],
    *,
    supported_models: tuple[str, ...],
) -> GateRow:
    """D2: a skill with ablation data that no supported model backs with an allowed verdict.

    `allowed` is the list of the tier the plugin sits in now and `supported_models` the list of
    the configuration, which the evidence cannot widen. A plugin with no ablation result, or with
    only `none` verdicts, fires nothing.
    """
    unsupported = [
        skill.skill
        for skill in ev.ablation
        if _has_data(skill) and not _is_backed(skill, supported_models, allowed)
    ]
    return GateRow(
        "D2",
        "ablation_unsupported",
        bool(unsupported),
        {"skills": unsupported},
        {"allowed": [verdict.value for verdict in allowed]},
    )


def d3_error_high(ev: GateEvidence, limits: DemotionGates) -> GateRow:
    """D3: enough invocations and a Wilson UB95 of the failure rate above the cap."""
    errors = ev.errors
    ub95 = wilson_interval(errors.failed, errors.invocations)[UPPER_BOUND]
    return GateRow(
        "D3",
        "error_high",
        errors.invocations >= limits.min_invocations and ub95 > limits.error_ub95_above,
        {"invocations": errors.invocations, "failed": errors.failed, "ub95": ub95},
        {
            "min_invocations": limits.min_invocations,
            "error_ub95_above": limits.error_ub95_above,
        },
    )


def _tier_below(tier: Tier) -> Tier:
    """The tier a demotion moves a plugin to; the domain tier has none below it."""
    if tier is Tier.ALWAYS_ON:
        return Tier.CORE
    return Tier.DOMAIN


def evaluate_demotion(ev: GateEvidence, cfg: MarketConfig, *, now: datetime) -> GateResult:
    """Evaluate the demotion triggers D1..D3 for the tier `ev.current_tier`.

    Raises ValueError for a naive `now`. A plugin in the domain tier returns no rows and `clear`.
    """
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    target = _tier_below(ev.current_tier)
    if ev.current_tier is Tier.DOMAIN:
        return GateResult(
            kind="demotion", target=target, rows=(), passed=False, outcome="clear", quality=None
        )
    limits = cfg.gates.demotion
    allowed = effective_gates(cfg, ev.current_tier).ablation_allowed
    rows = (
        d1_quality_low(ev, limits),
        d2_ablation_unsupported(ev, allowed, supported_models=cfg.supported_models),
        d3_error_high(ev, limits),
    )
    fired = any(row.passed for row in rows)
    return GateResult(
        kind="demotion",
        target=target,
        rows=rows,
        passed=fired,
        outcome="triggered" if fired else "clear",
        quality=None,
    )
