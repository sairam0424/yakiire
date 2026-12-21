"""The records of the graduation gates: the evidence read, the quality score and the gate results.

`GateEvidence` is what a gate evaluation reads; it is also the format of a `--signals-file`
(S02 4.2), parsed strictly by `yakiire.market.signals`. Every record is a frozen, slotted
dataclass. A record that holds a mapping (`SkillAblation.verdicts`, `GateRow.observed` and
`.threshold`, `QualityScore.components` and `.weights`) keeps a read-only copy of it, so a built
value cannot be changed through the dict it was built from. Such a record is not promised to be
hashable; the records of `yakiire.market.models` are.

Time: the stamps are aware UTC datetimes; the week of a weekly score is a date.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from types import MappingProxyType
from typing import Any, Final, Literal

from yakiire.market.models import AblationVerdict, Tier

__all__ = [
    "SCAN_RECOMMENDATIONS",
    "AlwaysOnBudget",
    "ErrorEvidence",
    "EvalEvidence",
    "GateEvidence",
    "GateResult",
    "GateRow",
    "LintEvidence",
    "QualityScore",
    "RetentionEvidence",
    "ScanEvidence",
    "SkillAblation",
    "UsageEvidence",
    "WeeklyQuality",
]

type ScanRecommendation = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL"]

SCAN_RECOMMENDATIONS: Final[tuple[ScanRecommendation, ...]] = ("SAFE", "CAUTION", "DO_NOT_INSTALL")


def _read_only[V](mapping: Mapping[str, V]) -> Mapping[str, V]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True, slots=True)
class LintEvidence:
    """The lint counts of the plugin: blocking failures and the non-blocking pass ratio."""

    blocking_failures: int
    nonblocking_passed: int
    nonblocking_total: int


@dataclass(frozen=True, slots=True)
class EvalEvidence:
    """The eval runs of the plugin and when one last passed (None when none ever did)."""

    runs_passed: int
    runs_total: int
    last_pass_at: datetime | None


@dataclass(frozen=True, slots=True)
class SkillAblation:
    """The ablation verdict of one skill, per model id."""

    skill: str
    verdicts: Mapping[str, AblationVerdict]

    def __post_init__(self) -> None:
        object.__setattr__(self, "verdicts", _read_only(self.verdicts))


@dataclass(frozen=True, slots=True)
class UsageEvidence:
    """Aggregate usage over 28 days; `teams_28d` and `p95_users_28d_in_tier` may be unknown."""

    users_28d: int
    teams_28d: int | None
    active_users_28d: int
    p95_users_28d_in_tier: int | None


@dataclass(frozen=True, slots=True)
class RetentionEvidence:
    """Users who activated and the ones of them who stayed (3 active days in 28)."""

    activated: int
    retained: int


@dataclass(frozen=True, slots=True)
class ErrorEvidence:
    """Invocations and the failed ones."""

    invocations: int
    failed: int


@dataclass(frozen=True, slots=True)
class ScanEvidence:
    """The verdict of the plugin scanner and whether the scan covered everything."""

    recommendation: ScanRecommendation
    complete: bool


@dataclass(frozen=True, slots=True)
class WeeklyQuality:
    """A stored weekly quality composite; `composite` is None for a blocked or unknown score."""

    week_start: date
    composite: float | None
    provisional: bool


@dataclass(frozen=True, slots=True)
class GateEvidence:
    """Every signal a graduation or demotion gate reads about one plugin version.

    `supported_models` only echoes what the evidence was gathered for: the gates read the list
    of the configuration, which evidence cannot weaken.
    """

    plugin: str
    version: str
    content_hash: str
    current_tier: Tier
    first_released_at: datetime
    hash_first_seen_at: datetime
    tier_entered_at: datetime
    lint: LintEvidence
    eval: EvalEvidence
    ablation: tuple[SkillAblation, ...]
    supported_models: tuple[str, ...]
    usage: UsageEvidence
    retention: RetentionEvidence
    errors: ErrorEvidence
    median_tokens_per_use: int | None
    scan: ScanEvidence
    provenance_level: int
    maintainers: tuple[str, ...]
    readme_has_rollback: bool
    weekly_quality: tuple[WeeklyQuality, ...]
    canary_passed: bool | None


@dataclass(frozen=True, slots=True)
class QualityScore:
    """A composite in 0..1 (None when a blocking lint failure or no known component), its parts."""

    composite: float | None
    provisional: bool
    components: Mapping[str, float | None]
    weights: Mapping[str, float]

    def __post_init__(self) -> None:
        object.__setattr__(self, "components", _read_only(self.components))
        object.__setattr__(self, "weights", _read_only(self.weights))


@dataclass(frozen=True, slots=True)
class GateRow:
    """One gate: `passed` is a pure function of `observed` and `threshold`."""

    id: str
    name: str
    passed: bool
    observed: Mapping[str, Any]
    threshold: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "observed", _read_only(self.observed))
        object.__setattr__(self, "threshold", _read_only(self.threshold))


@dataclass(frozen=True, slots=True)
class GateResult:
    """The outcome of a graduation or demotion evaluation.

    For a demotion a row with `passed` True means the trigger fired.
    """

    kind: Literal["graduation", "demotion"]
    target: Tier
    rows: tuple[GateRow, ...]
    passed: bool
    outcome: Literal["pass", "fail", "triggered", "clear"]
    quality: QualityScore | None


@dataclass(frozen=True, slots=True)
class AlwaysOnBudget:
    """The always-on listing before a plugin is added and what the candidate would add."""

    existing_skills: int
    existing_listing_chars: int
    candidate_skills: int
    candidate_listing_chars: int
