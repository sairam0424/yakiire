"""The skills_dir adapter: real directories under `.agents/skills` (spec 3.2, D-S03-9, D-S03-10).

A bare skill is one real directory under `<scope_root>/.agents/skills/<name>` for every agent
that reads it, and for Claude (which does not) one relative symlink under `.claude/skills` to that
shared directory. A plugin is flattened into one op per skill. The adapter plans; the directory
and link ops are applied by an injected `DirectoryApplier` (the jail, stage and swap of the skill
store), so planning never touches the disk.
"""

import os
from collections.abc import Iterator, Mapping
from pathlib import Path

from yakiire.core.errors import ConfigError
from yakiire.install.adapters.base import (
    AGENTS_SKILLS,
    CLAUDE_SKILLS,
    DirectoryApplier,
    isolate_env_for,
    reload_hint_for,
    require_skill_name,
)
from yakiire.install.capabilities import CapabilitySet, capabilities_for
from yakiire.install.detect import detect_agent
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    CatalogItem,
    InstalledItem,
    InstallMode,
    McpServerRecord,
    NativeMcpEdit,
    OpResult,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ScopeRef,
)
from yakiire.install.skillstore.links import link_text


class SkillsDirAdapter:
    """Plans and lists skills for an agent that reads a skills folder (no native plugin)."""

    def __init__(
        self, agent_id: AgentId, runner: CommandRunner, *, applier: DirectoryApplier | None = None
    ) -> None:
        self.agent_id: AgentId = agent_id
        self._runner = runner
        self._applier = applier

    def detect(self, env: Mapping[str, str]) -> AgentDetection:
        return detect_agent(self.agent_id, env, self._runner)

    def capabilities(self) -> CapabilitySet:
        return capabilities_for(self.agent_id)

    def plan_item(
        self, item: CatalogItem, scope: ScopeRef, roots: Roots, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]:
        if item.kind == "skill":
            return (self._dir_op(item, scope, require_skill_name(item.name), None, ()),)
        return self._flatten(item, scope, opts)

    def apply(self, op: PlannedOp) -> OpResult:
        if self._applier is None:
            raise ConfigError(f"the {self.agent_id} adapter has no directory applier to write with")
        return self._applier.apply(op)

    def list_installed(self, roots: Roots) -> tuple[InstalledItem, ...]:
        caps = self.capabilities()
        folders = [AGENTS_SKILLS] if caps.reads_agents_skills else []
        folders += [CLAUDE_SKILLS] if caps.reads_claude_skills else []
        scope_roots = [roots.home, *([roots.project] if roots.project is not None else [])]
        found: list[InstalledItem] = []
        for scope_root in scope_roots:
            for folder in folders:
                found.extend(self._scan(scope_root / folder))
        return tuple(found)

    def reload_hint(self, op: PlannedOp) -> ReloadHint:
        return reload_hint_for(self.agent_id, op)

    def mcp_entry(
        self, server: McpServerRecord, scope: ScopeRef, roots: Roots
    ) -> NativeMcpEdit | None:
        return None

    def isolate_env(self, tmp: Path) -> dict[str, str]:
        return isolate_env_for(self.agent_id, tmp)

    def _skill_mode(self) -> InstallMode:
        return "symlink" if "symlink" in self.capabilities().install_modes else "skills-dir"

    def _flatten(
        self, item: CatalogItem, scope: ScopeRef, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]:
        names = tuple(require_skill_name(skill) for skill in item.skills)
        notes = ("native-unavailable",) if opts.mode == "native" else ()
        if not names:
            return (self._skip_op(item, scope),)
        return tuple(self._dir_op(item, scope, name, item.name, notes) for name in names)

    def _skip_op(self, item: CatalogItem, scope: ScopeRef) -> PlannedOp:
        return PlannedOp(
            "skip",
            self.agent_id,
            item.kind,
            item.name,
            item.marketplace,
            item.version,
            self._skill_mode(),
            scope.scope,
            scope.scope_root,
            plugin=item.name,
            notes=("no-skills",),
        )

    def _dir_op(
        self,
        item: CatalogItem,
        scope: ScopeRef,
        skill: str,
        plugin: str | None,
        notes: tuple[str, ...],
    ) -> PlannedOp:
        mode = self._skill_mode()
        canonical = scope.scope_root / AGENTS_SKILLS / skill
        targets: tuple[Path, ...]
        if mode == "symlink":
            targets = (scope.scope_root / CLAUDE_SKILLS / skill, canonical)
            notes = (*notes, "link:" + link_text(CLAUDE_SKILLS, AGENTS_SKILLS, skill))
        else:
            targets = (canonical,)
        return PlannedOp(
            "install",
            self.agent_id,
            item.kind,
            item.name,
            item.marketplace,
            item.version,
            mode,
            scope.scope,
            scope.scope_root,
            targets=targets,
            plugin=plugin,
            skill=skill,
            notes=notes,
        )

    def _scan(self, folder: Path) -> Iterator[InstalledItem]:
        try:
            entries = sorted(os.scandir(folder), key=lambda entry: entry.name)
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return
        for entry in entries:
            if entry.is_symlink():
                mode: InstallMode = "symlink"
            elif entry.is_dir(follow_symlinks=False):
                mode = "skills-dir"
            else:
                continue
            yield InstalledItem(
                self.agent_id, "skill", entry.name, Path(entry.path), mode, skill=entry.name
            )
