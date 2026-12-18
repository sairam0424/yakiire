"""The degrade policy (spec 5.6, AT-S03-15), derived from the capability table.

A Claude-only frontmatter field warns (`W_IGNORED_FIELD`) on every agent whose capability row does
not honour Claude frontmatter; with `--strict`, `allowed-tools` and `hooks` for such an agent are
`E_UNENFORCED_CONTROL` (exit 3). `disable-model-invocation` is native, an overlay file, or a
warning, per the row of the agent; plugin components other than skills are not installed outside
Claude (`W_COMPONENT_NOT_INSTALLED`). The inputs are values (`SkillTraits`, `Traits`): reading a
SKILL.md or a plugin folder is the caller's job, so this module opens nothing.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.terminal import printable
from yakiire.install.capabilities import capabilities_for
from yakiire.install.errors import install_error
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import AgentDetection, AgentId

CLAUDE_ONLY_FIELDS: Final = (
    "allowed-tools",
    "disallowed-tools",
    "context",
    "agent",
    "hooks",
    "model",
    "effort",
    "when_to_use",
    "argument-hint",
    "arguments",
    "user-invocable",
    "background",
    "shell",
)
STRICT_FIELDS: Final = ("allowed-tools", "hooks")
PATHS_FIELD: Final = "paths"
PATHS_AGENTS: Final[frozenset[AgentId]] = frozenset({"claude-code", "cursor"})  # spec 5.6
NON_PORTABLE_COMPONENTS: Final = (
    "hooks",
    "commands",
    "agents",
    "monitors",
    ".lsp.json",
    "bin",
    "output-styles",
    "workflows",
    "themes",
)
OVERLAY_NOTE: Final = "overlay:agents/openai.yaml"
IGNORED_FIELD: Final = "W_IGNORED_FIELD"
COMPONENT_GAP: Final = "W_COMPONENT_NOT_INSTALLED"
DISABLE_FIELD: Final = "disable-model-invocation"
OPENCODE_V2: Final = 2
_MAJOR_RE: Final = re.compile(r"(\d+)(?:\.|$)")

type DisableOutcome = Literal["native", "overlay", "warn"]


@dataclass(frozen=True, slots=True)
class SkillTraits:
    """What a SKILL.md says that the policy cares about: its frontmatter keys and the opt-out."""

    fields: frozenset[str] = frozenset()
    disable_model_invocation: bool = False


def _no_skills() -> Mapping[str, SkillTraits]:
    return MappingProxyType({})


def _no_components() -> Mapping[str, tuple[str, ...]]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True)
class Traits:
    """`skills` by skill name; `components` by plugin name (paths relative to the plugin)."""

    skills: Mapping[str, SkillTraits] = field(default_factory=_no_skills)
    components: Mapping[str, tuple[str, ...]] = field(default_factory=_no_components)


@dataclass(frozen=True, slots=True)
class SkillDegrade:
    warnings: tuple[PlanWarning, ...] = ()
    notes: tuple[str, ...] = ()


def _major(detection: AgentDetection | None) -> int | None:
    if detection is None or detection.version is None:
        return None
    found = _MAJOR_RE.match(detection.version)
    return None if found is None else int(found.group(1))


def disable_outcome(agent: AgentId, detection: AgentDetection | None) -> DisableOutcome:
    """How `disable-model-invocation: true` reaches `agent` (5.6); an unknown OpenCode is V1."""
    row = capabilities_for(agent).disable_model_invocation
    if row == "native":
        return "native"
    if row == "overlay":
        return "overlay"
    if row == "v2-only" and _major(detection) == OPENCODE_V2:
        return "native"
    return "warn"


def _strict_refusal(agent: AgentId, item: str, traits: SkillTraits) -> None:
    for name in STRICT_FIELDS:
        if name in traits.fields:
            raise install_error(
                "E_UNENFORCED_CONTROL",
                f"{name} of {printable(item)!r} cannot be enforced on {agent}",
                {"agent": agent, "field": name, "item": item},
            )


def degrade_skill(
    agent: AgentId,
    item: str,
    traits: SkillTraits,
    detection: AgentDetection | None,
    *,
    strict: bool,
) -> SkillDegrade:
    """The warnings and plan notes of one skill for one agent; raises under `--strict`."""
    capability = capabilities_for(agent)
    warnings: list[PlanWarning] = []
    notes: list[str] = []
    if not capability.honours_claude_frontmatter:
        if strict:
            _strict_refusal(agent, item, traits)
        ignored: list[str] = [name for name in CLAUDE_ONLY_FIELDS if name in traits.fields]
        if PATHS_FIELD in traits.fields and agent not in PATHS_AGENTS:
            ignored.append(PATHS_FIELD)
        warnings += [PlanWarning(IGNORED_FIELD, agent, item, name) for name in ignored]
    if traits.disable_model_invocation:
        outcome = disable_outcome(agent, detection)
        if outcome == "overlay":
            notes.append(OVERLAY_NOTE)
        elif outcome == "warn":
            warnings.append(PlanWarning(IGNORED_FIELD, agent, item, DISABLE_FIELD))
    return SkillDegrade(tuple(warnings), tuple(notes))


def _root_segment(path: str) -> str:
    return path.strip("/").split("/", 1)[0]


def degrade_components(
    agent: AgentId, plugin: str, components: Sequence[str]
) -> tuple[PlanWarning, ...]:
    """One gap per plugin component that `agent` does not install (Claude installs them all)."""
    if capabilities_for(agent).honours_claude_frontmatter:
        return ()
    return tuple(
        PlanWarning(COMPONENT_GAP, agent, plugin, path)
        for path in components
        if _root_segment(path) in NON_PORTABLE_COMPONENTS
    )
