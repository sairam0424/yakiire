"""The agent adapters (S03): `base` (the protocol and the shared helpers), `skills_dir` (real
directories under `.agents/skills`, links for Claude), `claude` (native plugins through the
`claude plugin` CLI), `codex` and `opencode`; and the one table that maps the five agent ids to
their adapters. A later adapter registers through that table (`registered`) and never edits
another adapter's module."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import ClaudeAdapter
from yakiire.install.adapters.codex import CodexAdapter
from yakiire.install.adapters.opencode import OpenCodeAdapter
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import AGENT_IDS, AgentDetection, AgentId


@dataclass(frozen=True, slots=True)
class AdapterDeps:
    """What a factory may build an adapter from: the runner, the marketplace lookup, the applier."""

    runner: CommandRunner
    marketplace_current: Callable[[str], Path]
    applier: DirectoryApplier | None = None


AdapterFactory = Callable[[AdapterDeps], AgentAdapter]


def _claude(deps: AdapterDeps) -> AgentAdapter:
    return ClaudeAdapter(
        deps.runner, marketplace_current=deps.marketplace_current, applier=deps.applier
    )


def _codex(deps: AdapterDeps) -> AgentAdapter:
    return CodexAdapter(deps.runner, applier=deps.applier)


def _opencode(deps: AdapterDeps) -> AgentAdapter:
    return OpenCodeAdapter(deps.runner, applier=deps.applier)


def _cursor(deps: AdapterDeps) -> AgentAdapter:
    return SkillsDirAdapter("cursor", deps.runner, applier=deps.applier)


def _gemini(deps: AdapterDeps) -> AgentAdapter:
    return SkillsDirAdapter("gemini", deps.runner, applier=deps.applier)


ADAPTER_FACTORIES: Final[Mapping[AgentId, AdapterFactory]] = MappingProxyType(
    {
        "claude-code": _claude,
        "codex": _codex,
        "opencode": _opencode,
        "cursor": _cursor,
        "gemini": _gemini,
    }
)


def registered(
    table: Mapping[AgentId, AdapterFactory], agent: AgentId, factory: AdapterFactory
) -> Mapping[AgentId, AdapterFactory]:
    """A new table with `factory` for `agent`; the given table is never changed."""
    return MappingProxyType({**table, agent: factory})


def build_adapters(
    deps: AdapterDeps, table: Mapping[AgentId, AdapterFactory] = ADAPTER_FACTORIES
) -> dict[AgentId, AgentAdapter]:
    """One adapter per agent id, in the order of `AGENT_IDS`."""
    return {agent: table[agent](deps) for agent in AGENT_IDS}


def detect_all(
    adapters: Mapping[AgentId, AgentAdapter], env: Mapping[str, str]
) -> dict[AgentId, AgentDetection]:
    """`agent detect`: what each adapter's binary says on the PATH of `env`."""
    return {agent: adapter.detect(env) for agent, adapter in adapters.items()}
