"""Builders for the reconcile planner tests: a catalog from parts, configs, detections, and an
in-memory 'fully applied' state (no disk, no database)."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support.env import TempWorld
from tests.install.support.skills import write_tree
from yakiire.core.arms import ArmDecision
from yakiire.core.folderhash import folder_hash
from yakiire.install.catalog import load_catalog
from yakiire.install.catalog_model import Catalog, SkillHasher
from yakiire.install.degrade import Traits
from yakiire.install.layers import EffectiveConfig, MarketplaceRef, McpConfig, SyncConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    AgentId,
    InstalledRow,
    InstalledState,
    ItemKind,
    ItemRequest,
    PlannedOp,
    PlanOptions,
    RowStatus,
)

COMPANY_REF: Final = "company:config/company.yaml"
REPO_REF: Final = "repo:.yakiire/yakiire.yaml"
DIR_REF: Final = "dir:services/api/.yakiire/yakiire.yaml"
VERSION: Final = "1.4.0"
PLUGINS: Final = {
    "data-analyst": ("analyze", "sql-explain"),
    "tracing": ("trace",),
    "misc-utils": ("slugify",),
    "core-pr": ("pr-review",),
}


def skill_md(name: str) -> str:
    return f"---\nname: {name}\ndescription: {name} fixture.\n---\nbody of {name}\n"


def build_catalog(
    root: Path,
    plugins: Mapping[str, Sequence[str]] | None = None,
    *,
    dependencies: Mapping[str, object] | None = None,
    hasher: SkillHasher = folder_hash,
) -> Catalog:
    """Write a release under `root` (one folder per plugin) and load it."""
    entries: list[dict[str, object]] = []
    files: dict[str, str] = {}
    for name, skills in (PLUGINS if plugins is None else plugins).items():
        entry: dict[str, object] = {
            "name": name,
            "source": f"./plugins/{name}",
            "version": VERSION,
            "metadata": {"tier": "standard", "area": "fixtures", "owners": ["acme"]},
        }
        if dependencies is not None and name in dependencies:
            entry["dependencies"] = dependencies[name]
        entries.append(entry)
        files[f"plugins/{name}/.claude-plugin/plugin.json"] = json.dumps(
            {"name": name, "version": VERSION}
        )
        for skill in skills:
            files[f"plugins/{name}/skills/{skill}/SKILL.md"] = skill_md(skill)
    document = {"name": "acme", "owner": {"name": "Acme"}, "plugins": entries}
    files[".claude-plugin/marketplace.json"] = json.dumps(document)
    write_tree(root, files)
    return load_catalog(root, hasher=hasher)


def want(
    kind: ItemKind,
    name: str,
    *,
    version: str | None = None,
    agents: tuple[AgentId, ...] | None = None,
    declared_by: tuple[str, ...] = (COMPANY_REF,),
    marketplace: str | None = None,
) -> ItemRequest:
    return ItemRequest(kind, name, marketplace, version, agents, declared_by)


def build_config(
    *,
    agents: Sequence[AgentId] = (),
    plugins: Sequence[ItemRequest] = (),
    skills: Sequence[ItemRequest] = (),
) -> EffectiveConfig:
    return EffectiveConfig(
        group=None,
        personas=(),
        agents=tuple(agents),
        plugins=tuple(plugins),
        skills=tuple(skills),
        marketplace=MarketplaceRef(),
        sync=SyncConfig(),
        mcp=McpConfig(),
    )


def hosts_for(
    *agents: AgentId, versions: Mapping[AgentId, str] | None = None
) -> dict[AgentId, AgentDetection]:
    found = {}
    for agent in agents:
        version = (versions or {}).get(agent, "1.0.0")
        found[agent] = AgentDetection(True, Path(f"/stub/{agent}"), version, True)
    return found


def run_plan(
    catalog: Catalog,
    roots: Roots,
    cfg: EffectiveConfig,
    *,
    hosts: Mapping[AgentId, AgentDetection] | None = None,
    state: InstalledState | None = None,
    opts: PlanOptions | None = None,
    arms: Mapping[str, ArmDecision] | None = None,
    traits: Traits | None = None,
    disk: Mapping[Path, str | None] | None = None,
) -> InstallPlan:
    seen = hosts_for(*(cfg.agents or AGENT_IDS)) if hosts is None else hosts
    return plan_reconcile(
        cfg,
        catalog,
        seen,
        InstalledState() if state is None else state,
        PlanOptions() if opts is None else opts,
        arms,
        roots=roots,
        traits=traits,
        disk=disk,
    )


def installed_hash(op: PlannedOp) -> str:
    """A stand-in installed hash that is never equal to the source hash."""
    return hashlib.sha256(f"installed:{op.source_sha256}".encode()).hexdigest()


def applied_state(plan: InstallPlan, *, status: str = "installed") -> InstalledState:
    """The rows a fully applied `plan` would leave (skip and remove ops leave none)."""
    rows = []
    for index, op in enumerate(plan.ops):
        if op.op not in ("install", "update", "repair", "noop"):
            continue
        target = op.targets[0] if op.targets else op.scope_root / ".native" / op.name
        rows.append(
            InstalledRow(
                id=f"ins{index:03d}",
                scope=op.scope,
                scope_root=op.scope_root,
                agent=op.agent,
                kind=op.kind,
                marketplace=op.marketplace,
                version=op.version or "",
                source_sha256=op.source_sha256 or "",
                installed_sha256=installed_hash(op),
                mode=op.mode,
                target_path=target,
                status="drifted" if status == "drifted" else "installed",
                declared_by=op.declared_by,
                plugin=op.plugin,
                skill=op.skill,
            )
        )
    return InstalledState(tuple(rows))


def state_with(
    state: InstalledState,
    *,
    status: RowStatus | None = None,
    version: str | None = None,
    source_sha256: str | None = None,
    declared_by: tuple[str, ...] | None = None,
) -> InstalledState:
    return InstalledState(
        tuple(
            replace(
                row,
                status=row.status if status is None else status,
                version=row.version if version is None else version,
                source_sha256=row.source_sha256 if source_sha256 is None else source_sha256,
                declared_by=row.declared_by if declared_by is None else declared_by,
            )
            for row in state.rows
        )
    )


def disk_of(state: InstalledState) -> dict[Path, str | None]:
    return {row.target_path: row.installed_sha256 for row in state.rows}


def decision(skill_key: str, *, arm: str = "candidate", digest: str = "c" * 64) -> ArmDecision:
    return ArmDecision(
        exp_id="01JEXP",
        skill_key=skill_key,
        arm="candidate" if arm == "candidate" else "control",
        bucket=1,
        step_idx=0,
        hash=digest,
        subject="s" * 32,
    )


@pytest.fixture
def market(world: TempWorld) -> Catalog:
    """The default four-plugin release under the temp world."""
    return build_catalog(world.root / "market")


@pytest.fixture
def roots(world: TempWorld) -> Roots:
    return Roots(home=world.home, project=world.root / "repo")
