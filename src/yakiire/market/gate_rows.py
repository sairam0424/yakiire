"""The twelve core gate rows C1..C12 of S02 5.7, one pure function each.

Every row has the signature `(ev, gates, quality, now) -> GateRow`: the evidence of one plugin
version, the gates the tier is held to (`EffectiveGates`), the quality score of that version and
the clock as an argument. The one exception is `c4_ablation`, which also needs the models the
configuration supports as the keyword `supported_models`: the evidence only echoes its own list,
and evidence must not be able to weaken what the configuration asks for.

A row records what it saw under `observed` and what it was held to under `threshold`, with the
keys of the contract, and `passed` is a pure function of those two mappings: a reader that holds
only a stored row (the V6 check of S02 5.8) recomputes it without the evidence. Every comparison
is inclusive exactly as the S02 gate table writes it. `CORE_ROW_BUILDERS` lists the rows in id
order.

The rows read no file, no clock and no configuration; they raise only on a naive `now` or on
counts the signals reader already refuses.
"""

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Final

from yakiire.core.stats import wilson_interval
from yakiire.market.config_model import EffectiveGates
from yakiire.market.gate_models import GateEvidence, GateRow, QualityScore
from yakiire.market.models import AblationVerdict

__all__ = [
    "CORE_ROW_BUILDERS",
    "REQUIRED_RECOMMENDATION",
    "c1_age",
    "c2_soak",
    "c3_eval",
    "c4_ablation",
    "c5_adoption",
    "c6_retention",
    "c7_error",
    "c8_ownership",
    "c9_quality",
    "c10_scan",
    "c11_provenance",
    "c12_lint",
]

REQUIRED_RECOMMENDATION: Final = "SAFE"  # C10: the only scan verdict that lets a plugin graduate
MAX_BLOCKING_FAILURES: Final = 0  # C12: one blocking lint failure holds a plugin back
LOWER_BOUND: Final = 0  # index of the lower end of a Wilson interval
UPPER_BOUND: Final = 1  # index of the upper end of a Wilson interval
ONE_DAY: Final = timedelta(days=1)


def _whole_days(now: datetime, since: datetime) -> int:
    """Complete days from `since` to `now`, rounded down; negative when `since` is in the future.

    Rounding down loses nothing for an integer threshold: `floor(x) >= n` holds exactly when
    `x >= n` does, so the stored whole days and the timedelta comparison agree on every instant.
    """
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    return (now - since) // ONE_DAY


def c1_age(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C1 age: at least `min_age_days` since the first release; not evaluated for always-on."""
    minimum = gates.min_age_days
    if minimum is None:
        raise ValueError("C1 is not evaluated for a tier without min_age_days")
    age_days = _whole_days(now, ev.first_released_at)
    return GateRow(
        "C1", "age", age_days >= minimum, {"age_days": age_days}, {"min_age_days": minimum}
    )


def c2_soak(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C2 soak: the current content hash has been seen for at least `min_hash_stable_days`."""
    stable_days = _whole_days(now, ev.hash_first_seen_at)
    minimum = gates.min_hash_stable_days
    return GateRow(
        "C2",
        "soak",
        stable_days >= minimum,
        {"stable_days": stable_days},
        {"min_hash_stable_days": minimum},
    )


def c3_eval(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C3 eval: enough runs on the current hash and a Wilson LB95 above the floor."""
    runs = ev.eval
    lb95 = wilson_interval(runs.runs_passed, runs.runs_total)[LOWER_BOUND]
    passed = runs.runs_total >= gates.eval_min_runs and lb95 >= gates.eval_min_wilson_lb95
    return GateRow(
        "C3",
        "eval",
        passed,
        {"runs_passed": runs.runs_passed, "runs_total": runs.runs_total, "lb95": lb95},
        {"min_runs": gates.eval_min_runs, "min_lb95": gates.eval_min_wilson_lb95},
    )


def _models_required(gates: EffectiveGates, supported_models: tuple[str, ...]) -> int:
    """How many supported models must say a skill helps: `all` of them, or the configured count.

    PROPOSAL: at least one model is always required, so a configuration that supports no model,
    or asks for none, cannot pass a skill that no model says anything good about.
    """
    helping = gates.ablation_models_helping
    wanted = helping if isinstance(helping, int) else len(supported_models)
    return max(wanted, 1)


def _skill_is_supported(
    verdicts: Mapping[str, AblationVerdict],
    supported_models: tuple[str, ...],
    allowed: tuple[AblationVerdict, ...],
    required: int,
) -> bool:
    """A skill passes when no model says it hurts and enough supported models say it helps.

    A hurts verdict counts wherever it sits in the mapping, also for a model that is not
    supported. A supported model with no verdict counts as `none`, as in the quality score.
    """
    if AblationVerdict.HURTS in verdicts.values():
        return False
    helping = sum(
        1 for model in supported_models if verdicts.get(model, AblationVerdict.NONE) in allowed
    )
    return helping >= required


def c4_ablation(
    ev: GateEvidence,
    gates: EffectiveGates,
    quality: QualityScore,
    now: datetime,
    *,
    supported_models: tuple[str, ...],
) -> GateRow:
    """C4 ablation: every listed skill is helped on enough models and hurt on none.

    `supported_models` is the list of the configuration. A plugin with no ablation result at all
    fails with `skills` 0: nothing was measured.
    """
    required = _models_required(gates, supported_models)
    unsupported = [
        skill.skill
        for skill in ev.ablation
        if not _skill_is_supported(
            skill.verdicts, supported_models, gates.ablation_allowed, required
        )
    ]
    skills = len(ev.ablation)
    return GateRow(
        "C4",
        "ablation",
        skills > 0 and not unsupported,
        {"skills": skills, "unsupported": unsupported},
        {
            "models_helping": gates.ablation_models_helping,
            "allowed": [verdict.value for verdict in gates.ablation_allowed],
        },
    )


def c5_adoption(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C5 adoption: enough users and teams in 28 days; unknown teams (None) never pass."""
    users = ev.usage.users_28d
    teams = ev.usage.teams_28d
    passed = (
        users >= gates.adoption_min_users_28d
        and teams is not None
        and teams >= gates.adoption_min_teams_28d
    )
    return GateRow(
        "C5",
        "adoption",
        passed,
        {"users_28d": users, "teams_28d": teams},
        {"min_users": gates.adoption_min_users_28d, "min_teams": gates.adoption_min_teams_28d},
    )


def c6_retention(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C6 retention: enough activated users and a Wilson LB95 of those retained above the floor."""
    retention = ev.retention
    lb95 = wilson_interval(retention.retained, retention.activated)[LOWER_BOUND]
    passed = (
        retention.activated >= gates.retention_min_activated
        and lb95 >= gates.retention_min_wilson_lb95
    )
    return GateRow(
        "C6",
        "retention",
        passed,
        {"activated": retention.activated, "retained": retention.retained, "lb95": lb95},
        {
            "min_activated": gates.retention_min_activated,
            "min_lb95": gates.retention_min_wilson_lb95,
        },
    )


def c7_error(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C7 error: the Wilson UB95 of the failure rate is at most the cap.

    There is no minimum sample size: with no invocation the bound is 1.0 and the gate fails, and
    with zero failures the cap of 0.10 is met from 35 invocations on.
    """
    errors = ev.errors
    ub95 = wilson_interval(errors.failed, errors.invocations)[UPPER_BOUND]
    return GateRow(
        "C7",
        "error",
        ub95 <= gates.error_max_wilson_ub95,
        {"invocations": errors.invocations, "failed": errors.failed, "ub95": ub95},
        {"max_ub95": gates.error_max_wilson_ub95},
    )


def c8_ownership(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C8 ownership: enough maintainers, and a README rollback section when the tier asks."""
    maintainers = len(ev.maintainers)
    has_rollback = ev.readme_has_rollback
    passed = maintainers >= gates.maintainers_min and (has_rollback or not gates.rollback_heading)
    return GateRow(
        "C8",
        "ownership",
        passed,
        {"maintainers": maintainers, "has_rollback": has_rollback},
        {"min_maintainers": gates.maintainers_min, "rollback_required": gates.rollback_heading},
    )


def c9_quality(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C9 quality: a known, non-provisional composite at or above the floor."""
    composite = quality.composite
    passed = (
        composite is not None
        and not quality.provisional
        and composite >= gates.quality_min_composite
    )
    return GateRow(
        "C9",
        "quality",
        passed,
        {"composite": composite, "provisional": quality.provisional},
        {"min_composite": gates.quality_min_composite},
    )


def c10_scan(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C10 scan: the plugin scanner says SAFE and its scan covered everything."""
    scan = ev.scan
    return GateRow(
        "C10",
        "scan",
        scan.recommendation == REQUIRED_RECOMMENDATION and scan.complete,
        {"recommendation": scan.recommendation, "complete": scan.complete},
        {"recommendation": REQUIRED_RECOMMENDATION, "complete": True},
    )


def c11_provenance(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C11 provenance: the provenance level reaches the minimum of the tier."""
    level = ev.provenance_level
    minimum = gates.min_provenance_level
    return GateRow("C11", "provenance", level >= minimum, {"level": level}, {"min_level": minimum})


def c12_lint(
    ev: GateEvidence, gates: EffectiveGates, quality: QualityScore, now: datetime
) -> GateRow:
    """C12 lint: no blocking lint failure."""
    failures = ev.lint.blocking_failures
    return GateRow(
        "C12",
        "lint",
        failures <= MAX_BLOCKING_FAILURES,
        {"blocking_failures": failures},
        {"max_blocking": MAX_BLOCKING_FAILURES},
    )


CORE_ROW_BUILDERS: Final[tuple[Callable[..., GateRow], ...]] = (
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
