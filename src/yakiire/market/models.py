"""The records of discovery: tiers, path classes, skills, plugins and the issues found.

Every record is a frozen, slotted dataclass whose fields are scalars, enums or tuples, so every
record is hashable and a built value cannot change. The two closed vocabularies of the layout
step are fixed here: `ISSUE_KINDS` for what discovery reports (contract C7), and the enums for
tiers, ablation verdicts and the kind of a classified path.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "ISSUE_KINDS",
    "TIER_RANK",
    "AblationVerdict",
    "DiscoveryIssue",
    "PathClass",
    "PathKind",
    "PluginRecord",
    "SkillRecord",
    "Tier",
]


class Tier(StrEnum):
    """Where a plugin sits in the marketplace; a higher rank is a stricter tier."""

    ALWAYS_ON = "always-on"
    CORE = "core"
    DOMAIN = "domain"


TIER_RANK: Final[Mapping[Tier, int]] = MappingProxyType(
    {Tier.DOMAIN: 1, Tier.CORE: 2, Tier.ALWAYS_ON: 3}
)


class AblationVerdict(StrEnum):
    """What the ablation runs say about a plugin's skills."""

    HELPS = "helps"
    BORDERLINE = "borderline"
    ABSORBED = "absorbed"
    HURTS = "hurts"
    NONE = "none"


class PathKind(StrEnum):
    """What a repository path is, as the layout sees it."""

    PLUGIN_FILE = "plugin-file"
    AREA_FILE = "area-file"
    INVALID = "invalid"
    OUTSIDE = "outside"


ISSUE_KINDS: Final[tuple[str, ...]] = (
    "layout-invalid",
    "area-missing",
    "symlink",
    "special-file",
    "manifest-missing",
    "manifest-unreadable",
    "manifest-invalid",
    "name-too-long",
    "hash-refused",
    "limit-exceeded",
    "skill-unreadable",
)

_PLUGIN_TUPLE_FIELDS: Final[tuple[str, ...]] = (
    "maintainers",
    "dependencies",
    "code_components",
    "skills",
    "symlinks",
    "special",
    "issues",
)


@dataclass(frozen=True, slots=True)
class PathClass:
    """The result of classifying one repository path."""

    kind: PathKind
    tier: Tier | None
    area: str | None
    plugin: str | None
    rest: str | None
    reason: str | None


@dataclass(frozen=True, slots=True)
class SkillRecord:
    """One skill of a plugin as discovery found it."""

    name: str
    qualified: str
    path: str
    description: str
    when_to_use: str | None
    lines: int
    has_scripts: bool
    content_hash: str | None
    listing_chars: int


@dataclass(frozen=True, slots=True)
class DiscoveryIssue:
    """A problem found while discovering a plugin; `kind` is one of `ISSUE_KINDS`."""

    kind: str
    path: str
    detail: str

    def __post_init__(self) -> None:
        if self.kind not in ISSUE_KINDS:
            raise ValueError("DiscoveryIssue.kind is not one of ISSUE_KINDS")


@dataclass(frozen=True, slots=True)
class PluginRecord:
    """One plugin folder as discovery found it, with its skills and the issues it raised."""

    name: str | None
    dir_name: str
    version: str | None
    tier: Tier
    area: str | None
    path: str
    description: str | None
    license: str | None
    maintainers: tuple[str, ...]
    dependencies: tuple[str, ...]
    content_hash: str | None
    tag: str | None
    has_scripts: bool
    code_components: tuple[str, ...]
    listing_chars: int
    skills: tuple[SkillRecord, ...]
    symlinks: tuple[str, ...]
    special: tuple[str, ...]
    issues: tuple[DiscoveryIssue, ...]

    def __post_init__(self) -> None:
        for field_name in _PLUGIN_TUPLE_FIELDS:
            if not isinstance(getattr(self, field_name), tuple):
                raise TypeError(f"PluginRecord.{field_name} must be a tuple")
