"""Graduation evaluation: the twelve core rows C1..C12, or the always-on rows C2..C12 + A1..A5.

S02 5.7. `evaluate_gates(target, ev, cfg, now=..., budget=...)` is the one place the rows of
`yakiire.market.gate_rows` and `yakiire.market.gate_always_on` are put together into a
`GateResult`. It reads no file and no clock: the evidence, the configuration, the instant and the
always-on budget are all arguments, so the same inputs give the same result.

* target CORE: C1..C12 held to `effective_gates(cfg, Tier.CORE)`.
* target ALWAYS_ON: C2..C12 held to `effective_gates(cfg, Tier.ALWAYS_ON)` (C1 is not evaluated:
  an always-on plugin is already core, its age is not asked again), then A1..A5, sixteen rows.
* target DOMAIN: a plugin graduates into core or always-on only; ValueError.

The quality score is computed once, through `compute_quality`, and the very same value is handed
to C9 and attached to the result. The models the evidence is judged on are the ones of the
configuration (`cfg.supported_models`): evidence cannot weaken the list it is held to. The result
passes when every row passes; `outcome` is `pass` or `fail`.

PROPOSAL (the spec is silent, recorded for the PR body):
- Quality is scored on the evidence as given, so its cost component reads the token budget of
  `ev.current_tier`, the tier the plugin sits in while the evidence was gathered, also when the
  target is always-on.
- The A4 limits are the `max_skills` and `listing_budget_chars` of the always-on tier section of
  the configuration; a caller with no budget input passes `budget=None` and A4 fails with the
  reason `no budget input`.
"""

from datetime import datetime

from yakiire.market.config_model import MarketConfig, effective_gates
from yakiire.market.gate_always_on import (
    a1_tenure,
    a2_quality_streak,
    a3_reach,
    a4_budget,
    a5_canary,
)
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    GateEvidence,
    GateResult,
    GateRow,
    QualityScore,
)
from yakiire.market.gate_rows import (
    c1_age,
    c2_soak,
    c3_eval,
    c4_ablation,
    c5_adoption,
    c6_retention,
    c7_error,
    c8_ownership,
    c9_quality,
    c10_scan,
    c11_provenance,
    c12_lint,
)
from yakiire.market.models import Tier
from yakiire.market.quality import compute_quality

__all__ = ["evaluate_gates"]


def _shared_rows(
    ev: GateEvidence,
    cfg: MarketConfig,
    tier: Tier,
    quality: QualityScore,
    now: datetime,
) -> tuple[GateRow, ...]:
    """C2..C12, the rows of both targets, held to the gates of `tier`."""
    gates = effective_gates(cfg, tier)
    return (
        c2_soak(ev, gates, quality, now),
        c3_eval(ev, gates, quality, now),
        c4_ablation(ev, gates, quality, now, supported_models=cfg.supported_models),
        c5_adoption(ev, gates, quality, now),
        c6_retention(ev, gates, quality, now),
        c7_error(ev, gates, quality, now),
        c8_ownership(ev, gates, quality, now),
        c9_quality(ev, gates, quality, now),
        c10_scan(ev, gates, quality, now),
        c11_provenance(ev, gates, quality, now),
        c12_lint(ev, gates, quality, now),
    )


def _core_rows(
    ev: GateEvidence, cfg: MarketConfig, quality: QualityScore, now: datetime
) -> tuple[GateRow, ...]:
    gates = effective_gates(cfg, Tier.CORE)
    return (c1_age(ev, gates, quality, now), *_shared_rows(ev, cfg, Tier.CORE, quality, now))


def _always_on_rows(
    ev: GateEvidence,
    cfg: MarketConfig,
    quality: QualityScore,
    now: datetime,
    budget: AlwaysOnBudget | None,
) -> tuple[GateRow, ...]:
    gates = effective_gates(cfg, Tier.ALWAYS_ON)
    listing = cfg.tiers.always_on
    return (
        *_shared_rows(ev, cfg, Tier.ALWAYS_ON, quality, now),
        a1_tenure(ev, gates, now),
        a2_quality_streak(ev, gates),
        a3_reach(ev, gates),
        a4_budget(
            gates,
            budget,
            max_skills=listing.max_skills,
            max_chars=listing.listing_budget_chars,
        ),
        a5_canary(ev, gates),
    )


def evaluate_gates(
    target: Tier,
    ev: GateEvidence,
    cfg: MarketConfig,
    *,
    now: datetime,
    budget: AlwaysOnBudget | None = None,
) -> GateResult:
    """Evaluate the graduation gates of `target` for one plugin version.

    `budget` is the always-on listing before and with the candidate (A4) and is read for the
    always-on target only. Raises ValueError for the domain tier and for a naive `now`.
    """
    if target is Tier.DOMAIN:
        raise ValueError("the domain tier has no graduation gates")
    quality = compute_quality(ev, cfg, now=now)
    if target is Tier.CORE:
        rows = _core_rows(ev, cfg, quality, now)
    else:
        rows = _always_on_rows(ev, cfg, quality, now, budget)
    passed = all(row.passed for row in rows)
    return GateResult(
        kind="graduation",
        target=target,
        rows=rows,
        passed=passed,
        outcome="pass" if passed else "fail",
        quality=quality,
    )
