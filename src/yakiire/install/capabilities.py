"""The per-agent capability table (spec 3.2): the one table `adapters.capabilities()` and the
degrade policy both read. Sources: the matrix of spec 3.2 and D-S03-9, D-S03-10.
"""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from yakiire.install.seam import AgentId, InstallMode, ReloadKind

NativePlugin = Literal["cli", "cli-opt-in", "none"]
DisableInvocation = Literal["native", "overlay", "v2-only", "none"]
ListingCap = Literal["percent-of-window", "codex-budget", "undocumented", "none-found"]


@dataclass(frozen=True, slots=True)
class CapabilitySet:
    """What one agent reads, supports and needs; `install_modes` is the preferred order."""

    agent: AgentId
    reads_agents_skills: bool
    reads_claude_skills: bool
    native_plugin: NativePlugin
    install_modes: tuple[InstallMode, ...]
    disable_model_invocation: DisableInvocation
    honours_claude_frontmatter: bool
    listing_cap: ListingCap
    reload: ReloadKind
    detect_binaries: tuple[str, ...]


CAPABILITIES: Final = MappingProxyType(
    {
        "claude-code": CapabilitySet(
            "claude-code",
            False,
            True,
            "cli",
            ("native", "symlink"),
            "native",
            True,
            "percent-of-window",
            "new-session",
            ("claude",),
        ),
        "codex": CapabilitySet(
            "codex",
            True,
            False,
            "cli-opt-in",
            ("skills-dir",),
            "overlay",
            False,
            "codex-budget",
            "hot",
            ("codex",),
        ),
        "opencode": CapabilitySet(
            "opencode",
            True,
            True,
            "none",
            ("skills-dir",),
            "v2-only",
            False,
            "none-found",
            "unverified",
            ("opencode",),
        ),
        "cursor": CapabilitySet(
            "cursor",
            True,
            True,
            "none",
            ("skills-dir",),
            "native",
            False,
            "undocumented",
            "restart",
            ("cursor-agent", "agent"),
        ),
        "gemini": CapabilitySet(
            "gemini",
            True,
            False,
            "none",
            ("skills-dir",),
            "none",
            False,
            "none-found",
            "skills-reload",
            ("gemini",),
        ),
    }
)


def capabilities_for(agent: AgentId) -> CapabilitySet:
    """The capability set of one agent."""
    return CAPABILITIES[agent]
