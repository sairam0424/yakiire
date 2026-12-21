"""The marketplace configuration as typed, frozen records, the defaults, and the gate views.

The records mirror the `yakiire.market.yaml` block of the S02 spec (4.2) key for key, so the
loader of a later unit only has to copy a validated mapping into them. `DEFAULT_CONFIG` is the
table of defaults. `effective_gates` resolves what a tier is held to: core reads its own gates,
and always-on starts from every core key, takes the keys it overrides, and never gets
`min_age_days`. The domain tier has no gates, so asking for them is a programming error.

Every record is a frozen, slotted dataclass of scalars, enums, tuples and other records, so every
record is hashable and a built value cannot change. Nothing here reads a file or the clock.
"""

from dataclasses import dataclass
from typing import Final, Literal

from yakiire.market.models import AblationVerdict, Tier

__all__ = [
    "ALL_MODELS",
    "DEFAULT_CONFIG",
    "AdoptionGates",
    "AlwaysOnGates",
    "AlwaysOnQuality",
    "AlwaysOnTier",
    "CoreGates",
    "CoreQuality",
    "CoreTier",
    "DemotionGates",
    "DomainTier",
    "EffectiveGates",
    "ErrorGates",
    "EvalGates",
    "GatesSection",
    "GithubSection",
    "LimitsSection",
    "MarketConfig",
    "MarketplaceOwner",
    "MarketplaceSection",
    "ModelsHelping",
    "QualityAblationValues",
    "QualityMinN",
    "QualitySection",
    "QualityTierBudgets",
    "QualityWeights",
    "ReachGates",
    "RetentionGates",
    "TierSettings",
    "TiersSection",
    "effective_gates",
    "tier_settings",
]

CONFIG_SCHEMA: Final = "yakiire.market.config/1"
ALL_MODELS: Final = "all"

# How many of the supported models must say a skill helps: a count, or every one of them.
type ModelsHelping = int | Literal["all"]


@dataclass(frozen=True, slots=True)
class MarketplaceOwner:
    """The `owner` of the generated marketplace.json."""

    name: str


@dataclass(frozen=True, slots=True)
class MarketplaceSection:
    """Names and branches of the marketplace repository."""

    name: str
    owner: MarketplaceOwner
    description: str
    default_branch: str
    release_branch: str
    force_remove_deleted: bool


@dataclass(frozen=True, slots=True)
class GithubSection:
    """Who owns the repository on GitHub and which CI check gates a merge."""

    owner_type: str
    platform_owners: tuple[str, ...]
    platform_reviewers: tuple[str, ...]
    graduation_authors: tuple[str, ...]
    ci_context: str
    ci_integration_id: int | None


@dataclass(frozen=True, slots=True)
class LimitsSection:
    """Caps on what discovery reads; a config may only lower them (contract C9)."""

    max_files: int
    max_file_bytes: int
    max_plugin_bytes: int
    max_config_bytes: int


@dataclass(frozen=True, slots=True)
class DomainTier:
    """What a plugin must have to sit in the domain tier."""

    min_eval_cases: int
    approvals: int
    allow_code_components: bool


@dataclass(frozen=True, slots=True)
class CoreTier:
    """What a plugin must have to sit in the core tier."""

    min_eval_cases: int
    approvals: int
    allow_code_components: bool
    direct_add_allowlist: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AlwaysOnTier:
    """What a plugin must have to sit in the always-on tier, and the listing budget of the tier."""

    min_eval_cases: int
    approvals: int
    allow_code_components: bool
    direct_add_allowlist: tuple[str, ...]
    max_skills: int
    listing_budget_chars: int
    listing_warn_chars: int


@dataclass(frozen=True, slots=True)
class TiersSection:
    """The three tier settings."""

    domain: DomainTier
    core: CoreTier
    always_on: AlwaysOnTier


@dataclass(frozen=True, slots=True)
class EvalGates:
    """Eval-run gate (C3): runs needed and the Wilson lower bound at 95 percent."""

    min_runs: int
    min_wilson_lb95: float


@dataclass(frozen=True, slots=True)
class AdoptionGates:
    """Adoption gate (C5): distinct users and teams over 28 days."""

    min_users_28d: int
    min_teams_28d: int


@dataclass(frozen=True, slots=True)
class RetentionGates:
    """Retention gate (C6): activated users and the Wilson lower bound of those retained."""

    min_activated: int
    min_wilson_lb95: float


@dataclass(frozen=True, slots=True)
class ErrorGates:
    """Error gate (C7): the Wilson upper bound of the failure rate."""

    max_wilson_ub95: float


@dataclass(frozen=True, slots=True)
class CoreQuality:
    """Quality gate of the core tier (C9)."""

    min_composite: float


@dataclass(frozen=True, slots=True)
class AlwaysOnQuality:
    """Quality gate of the always-on tier: a higher floor held for consecutive weeks (A2)."""

    min_composite: float
    consecutive_weeks: int


@dataclass(frozen=True, slots=True)
class ReachGates:
    """Reach gate of the always-on tier (A3): the share of active users that use the plugin."""

    min_share_28d: float


@dataclass(frozen=True, slots=True)
class CoreGates:
    """The gates of the core tier; always-on inherits every key it does not override."""

    min_age_days: int
    min_hash_stable_days: int
    eval: EvalGates
    adoption: AdoptionGates
    retention: RetentionGates
    error: ErrorGates
    quality: CoreQuality
    maintainers_min: int
    rollback_heading: bool
    ablation_models_helping: ModelsHelping
    ablation_allowed: tuple[AblationVerdict, ...]
    min_provenance_level: int


@dataclass(frozen=True, slots=True)
class AlwaysOnGates:
    """The explicit overrides of the always-on tier; None means the core value is inherited.

    The tenure, quality, reach and canary keys exist only here. `min_age_days` has no field: the
    always-on tier is never held to an age of its own.
    """

    min_core_tenure_days: int
    quality: AlwaysOnQuality
    reach: ReachGates
    require_canary: bool
    min_hash_stable_days: int | None = None
    eval: EvalGates | None = None
    adoption: AdoptionGates | None = None
    retention: RetentionGates | None = None
    error: ErrorGates | None = None
    maintainers_min: int | None = None
    rollback_heading: bool | None = None
    ablation_models_helping: ModelsHelping | None = None
    ablation_allowed: tuple[AblationVerdict, ...] | None = None
    min_provenance_level: int | None = None


@dataclass(frozen=True, slots=True)
class DemotionGates:
    """The triggers of a demotion (D1 to D3)."""

    quality_below: float
    consecutive_weeks: int
    error_ub95_above: float
    min_invocations: int


@dataclass(frozen=True, slots=True)
class GatesSection:
    """All gate settings and how old a signals file may be."""

    evidence_max_age_days: int
    core: CoreGates
    always_on: AlwaysOnGates
    demotion: DemotionGates


@dataclass(frozen=True, slots=True)
class QualityWeights:
    """The weight of each component of the composite quality score; they sum to 1."""

    lint: float
    eval: float
    ablation: float
    usage: float
    retention: float
    error: float
    cost: float
    freshness: float


@dataclass(frozen=True, slots=True)
class QualityMinN:
    """The sample sizes under which a quality component is provisional."""

    eval_runs: int
    activated_users: int
    invocations: int


@dataclass(frozen=True, slots=True)
class QualityAblationValues:
    """The score each ablation verdict contributes."""

    helps: float
    borderline: float
    absorbed: float
    hurts: float
    none: float


@dataclass(frozen=True, slots=True)
class QualityTierBudgets:
    """The token budget of a plugin per tier, the yardstick of the cost component."""

    domain: int
    core: int
    always_on: int


@dataclass(frozen=True, slots=True)
class QualitySection:
    """How the composite quality score is built (S02 5.6)."""

    weights: QualityWeights
    min_n: QualityMinN
    ablation_values: QualityAblationValues
    freshness_half_life_days: int
    tier_budget_tokens: QualityTierBudgets


@dataclass(frozen=True, slots=True)
class MarketConfig:
    """The whole of `yakiire.market.yaml`."""

    schema: str
    marketplace: MarketplaceSection
    github: GithubSection
    limits: LimitsSection
    tiers: TiersSection
    supported_models: tuple[str, ...]
    gates: GatesSection
    quality: QualitySection


DEFAULT_CONFIG: Final = MarketConfig(
    schema=CONFIG_SCHEMA,
    marketplace=MarketplaceSection(
        name="acme-skills",
        owner=MarketplaceOwner(name="Acme Platform"),
        description="Acme agent skills",
        default_branch="main",
        release_branch="release",
        force_remove_deleted=False,
    ),
    github=GithubSection(
        owner_type="org",
        platform_owners=("@acme/platform",),
        platform_reviewers=(),
        graduation_authors=(),
        ci_context="ci",
        ci_integration_id=None,
    ),
    limits=LimitsSection(
        max_files=10000,
        max_file_bytes=20971520,
        max_plugin_bytes=104857600,
        max_config_bytes=1048576,
    ),
    tiers=TiersSection(
        domain=DomainTier(min_eval_cases=0, approvals=1, allow_code_components=False),
        core=CoreTier(
            min_eval_cases=3,
            approvals=1,
            allow_code_components=True,
            direct_add_allowlist=(),
        ),
        always_on=AlwaysOnTier(
            min_eval_cases=5,
            approvals=2,
            allow_code_components=True,
            direct_add_allowlist=(),
            max_skills=100,
            listing_budget_chars=40000,
            listing_warn_chars=8000,
        ),
    ),
    supported_models=("us.anthropic.claude-sonnet-5-5",),
    gates=GatesSection(
        evidence_max_age_days=7,
        core=CoreGates(
            min_age_days=28,
            min_hash_stable_days=14,
            eval=EvalGates(min_runs=20, min_wilson_lb95=0.80),
            adoption=AdoptionGates(min_users_28d=10, min_teams_28d=3),
            retention=RetentionGates(min_activated=10, min_wilson_lb95=0.30),
            error=ErrorGates(max_wilson_ub95=0.10),
            quality=CoreQuality(min_composite=0.70),
            maintainers_min=1,
            rollback_heading=True,
            ablation_models_helping=1,
            ablation_allowed=(AblationVerdict.HELPS, AblationVerdict.BORDERLINE),
            min_provenance_level=0,
        ),
        always_on=AlwaysOnGates(
            min_core_tenure_days=56,
            quality=AlwaysOnQuality(min_composite=0.85, consecutive_weeks=4),
            reach=ReachGates(min_share_28d=0.25),
            require_canary=False,
            min_hash_stable_days=14,
            maintainers_min=2,
            ablation_models_helping=ALL_MODELS,
            ablation_allowed=(AblationVerdict.HELPS,),
        ),
        demotion=DemotionGates(
            quality_below=0.70,
            consecutive_weeks=2,
            error_ub95_above=0.15,
            min_invocations=20,
        ),
    ),
    quality=QualitySection(
        weights=QualityWeights(
            lint=0.10,
            eval=0.25,
            ablation=0.20,
            usage=0.10,
            retention=0.15,
            error=0.10,
            cost=0.05,
            freshness=0.05,
        ),
        min_n=QualityMinN(eval_runs=5, activated_users=10, invocations=20),
        ablation_values=QualityAblationValues(
            helps=1.0, borderline=0.75, absorbed=0.5, hurts=0.0, none=0.25
        ),
        freshness_half_life_days=90,
        tier_budget_tokens=QualityTierBudgets(domain=10000, core=10000, always_on=5000),
    ),
)


@dataclass(frozen=True, slots=True)
class EffectiveGates:
    """The gates a plugin is held to for one tier, with inheritance already resolved.

    Keys that exist only for always-on (`min_core_tenure_days`, `reach_min_share_28d`,
    `quality_consecutive_weeks`) are None for core, and `min_age_days` is None for always-on.
    """

    tier: Tier
    min_age_days: int | None
    min_hash_stable_days: int
    eval_min_runs: int
    eval_min_wilson_lb95: float
    adoption_min_users_28d: int
    adoption_min_teams_28d: int
    retention_min_activated: int
    retention_min_wilson_lb95: float
    error_max_wilson_ub95: float
    quality_min_composite: float
    quality_consecutive_weeks: int | None
    maintainers_min: int
    rollback_heading: bool
    ablation_models_helping: ModelsHelping
    ablation_allowed: tuple[AblationVerdict, ...]
    min_provenance_level: int
    min_core_tenure_days: int | None
    reach_min_share_28d: float | None
    require_canary: bool


@dataclass(frozen=True, slots=True)
class TierSettings:
    """What a tier requires of a plugin, apart from the gates; the listing keys are always-on."""

    min_eval_cases: int
    approvals: int
    allow_code_components: bool
    direct_add_allowlist: tuple[str, ...]
    max_skills: int | None
    listing_budget_chars: int | None
    listing_warn_chars: int | None


def _pick[T](override: T | None, inherited: T) -> T:
    """The override when the tier sets one, else the value it inherits."""
    return inherited if override is None else override


def _core_view(core: CoreGates) -> EffectiveGates:
    return EffectiveGates(
        tier=Tier.CORE,
        min_age_days=core.min_age_days,
        min_hash_stable_days=core.min_hash_stable_days,
        eval_min_runs=core.eval.min_runs,
        eval_min_wilson_lb95=core.eval.min_wilson_lb95,
        adoption_min_users_28d=core.adoption.min_users_28d,
        adoption_min_teams_28d=core.adoption.min_teams_28d,
        retention_min_activated=core.retention.min_activated,
        retention_min_wilson_lb95=core.retention.min_wilson_lb95,
        error_max_wilson_ub95=core.error.max_wilson_ub95,
        quality_min_composite=core.quality.min_composite,
        quality_consecutive_weeks=None,
        maintainers_min=core.maintainers_min,
        rollback_heading=core.rollback_heading,
        ablation_models_helping=core.ablation_models_helping,
        ablation_allowed=core.ablation_allowed,
        min_provenance_level=core.min_provenance_level,
        min_core_tenure_days=None,
        reach_min_share_28d=None,
        require_canary=False,
    )


def _always_on_view(core: CoreGates, own: AlwaysOnGates) -> EffectiveGates:
    eval_gates = _pick(own.eval, core.eval)
    adoption = _pick(own.adoption, core.adoption)
    retention = _pick(own.retention, core.retention)
    error = _pick(own.error, core.error)
    return EffectiveGates(
        tier=Tier.ALWAYS_ON,
        min_age_days=None,
        min_hash_stable_days=_pick(own.min_hash_stable_days, core.min_hash_stable_days),
        eval_min_runs=eval_gates.min_runs,
        eval_min_wilson_lb95=eval_gates.min_wilson_lb95,
        adoption_min_users_28d=adoption.min_users_28d,
        adoption_min_teams_28d=adoption.min_teams_28d,
        retention_min_activated=retention.min_activated,
        retention_min_wilson_lb95=retention.min_wilson_lb95,
        error_max_wilson_ub95=error.max_wilson_ub95,
        quality_min_composite=own.quality.min_composite,
        quality_consecutive_weeks=own.quality.consecutive_weeks,
        maintainers_min=_pick(own.maintainers_min, core.maintainers_min),
        rollback_heading=_pick(own.rollback_heading, core.rollback_heading),
        ablation_models_helping=_pick(own.ablation_models_helping, core.ablation_models_helping),
        ablation_allowed=_pick(own.ablation_allowed, core.ablation_allowed),
        min_provenance_level=_pick(own.min_provenance_level, core.min_provenance_level),
        min_core_tenure_days=own.min_core_tenure_days,
        reach_min_share_28d=own.reach.min_share_28d,
        require_canary=own.require_canary,
    )


def effective_gates(cfg: MarketConfig, tier: Tier) -> EffectiveGates:
    """The gates for `tier`: the core gates, or always-on resolved over them.

    Raises ValueError for the domain tier, which has no gates; a caller that asks has a bug.
    """
    if tier is Tier.CORE:
        return _core_view(cfg.gates.core)
    if tier is Tier.ALWAYS_ON:
        return _always_on_view(cfg.gates.core, cfg.gates.always_on)
    raise ValueError("the domain tier has no gate settings")


def tier_settings(cfg: MarketConfig, tier: Tier) -> TierSettings:
    """What `tier` requires of a plugin; the listing keys are None outside always-on."""
    if tier is Tier.DOMAIN:
        domain = cfg.tiers.domain
        return TierSettings(
            min_eval_cases=domain.min_eval_cases,
            approvals=domain.approvals,
            allow_code_components=domain.allow_code_components,
            direct_add_allowlist=(),
            max_skills=None,
            listing_budget_chars=None,
            listing_warn_chars=None,
        )
    if tier is Tier.CORE:
        core = cfg.tiers.core
        return TierSettings(
            min_eval_cases=core.min_eval_cases,
            approvals=core.approvals,
            allow_code_components=core.allow_code_components,
            direct_add_allowlist=core.direct_add_allowlist,
            max_skills=None,
            listing_budget_chars=None,
            listing_warn_chars=None,
        )
    always_on = cfg.tiers.always_on
    return TierSettings(
        min_eval_cases=always_on.min_eval_cases,
        approvals=always_on.approvals,
        allow_code_components=always_on.allow_code_components,
        direct_add_allowlist=always_on.direct_add_allowlist,
        max_skills=always_on.max_skills,
        listing_budget_chars=always_on.listing_budget_chars,
        listing_warn_chars=always_on.listing_warn_chars,
    )
