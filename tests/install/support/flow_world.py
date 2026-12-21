"""The chain behind the S03 acceptance flows (W8-U10): plan, gate, apply and remove over a catalog.

A flow test binds the temp world with the three lines of `fixtures`, then builds a `Chain`: the
real planner (`plan_reconcile`, with the disk hashes read from the real folders), the real
`gate_plan` over a recording gate, the real `apply_plan` over the real directory adapters, the real
recorder and the real schema. The doubles are the seams the code offers: the gate, the exclude
writer, the Claude plugin cache (a fake runner stands in for `claude`; AT-S03-21 is human-run) and
the withdraw sinks.
"""

import json
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final

from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import pure_reconcile as pr
from tests.install.support.runner import FakeRunner
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import RegistryRead, read_installed_plugins
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.add_skill import InstallDeps
from yakiire.install.apply import ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.catalog_model import Catalog
from yakiire.install.gate import CandidateLike, GateOutcome, InstallGate, installer_source_hash
from yakiire.install.gate_plan import GateKey, gate_plan
from yakiire.install.gate_token import GateToken
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import MANUAL, plan_reconcile
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    AgentId,
    InstalledState,
    OpResult,
    PlannedOp,
    PlanOptions,
)

APPENDED: Final = "\nrelease two\n"


class HashGate:
    """An InstallGate that allows every candidate at the installer hash of its tree."""

    def __init__(self) -> None:
        self.seen: list[CandidateLike] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.seen.append(candidate)
        return GateOutcome("allow", "scanned", scanned_hash=installer_source_hash(candidate))


class ApprovalGate:
    """A gate double that asks until a subject is approved; a withdrawal takes the approval away.

    It is both the gate and the withdraw sink, so the flows prove "a later install asks again"
    against a recording double (D-7a, writer side: nothing on main reads a `remove` event yet).
    """

    def __init__(self, approved: set[tuple[str, str]]) -> None:
        self.approved = approved
        self.withdrawn: list[tuple[str, str]] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        key = (
            f"{candidate.kind}:{candidate.name}@{candidate.origin}",
            installer_source_hash(candidate),
        )
        if key in self.approved:
            return GateOutcome("allow", "scanned", scanned_hash=key[1])
        return GateOutcome(
            "ask", "approval_required", required={"approval": "approve"}, observed={}
        )

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        self.withdrawn.append((subject_key, source_sha256))
        self.approved.discard((subject_key, source_sha256))


class LeakySink:
    """A withdraw sink that notes the call and takes nothing away (the mutant of the writer)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        self.calls.append((subject_key, source_sha256))


class NativeCache:
    """The folder Claude would copy a plugin into and the registry file that names the copy."""

    def __init__(self, source: Path, root: Path, plugin: str) -> None:
        self.source = source
        self.root = root
        self.key = f"{plugin}@{aw.MARKETPLACE}"
        self.registry = root / "plugins" / "installed_plugins.json"
        self.copies: list[Path] = []
        self.removed: list[PlannedOp] = []

    def land(self, op: PlannedOp) -> None:
        """What `claude plugin install|uninstall` leaves behind for `op`."""
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        if op.op == "remove":
            self.removed.append(op)
            self._publish([])
            return
        copy = self.root / "cache" / f"{pr.VERSION}-{len(self.copies)}"
        shutil.copytree(self.source, copy)
        self.copies.append(copy)
        self._publish([{"scope": "user", "installPath": str(copy), "version": pr.VERSION}])

    def _publish(self, entries: list[dict[str, str]]) -> None:
        document = json.dumps({"version": 2, "plugins": {self.key: entries}})
        self.registry.write_text(document, encoding="utf-8")

    def read(self, roots: Roots) -> RegistryRead:
        return read_installed_plugins(self.registry)


class FlowAdapter(SkillsDirAdapter):
    """The real directory adapter; a native op lands in the cache instead of starting claude."""

    def __init__(
        self, agent: AgentId, applier: DirectoryApplier, cache: NativeCache | None
    ) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._cache = cache

    def apply(self, op: PlannedOp) -> OpResult:
        if op.mode != "native":
            return super().apply(op)
        if self._cache is None:
            raise AssertionError("a native op reached a chain that has no plugin cache")
        self._cache.land(op)
        return OpResult(op, True)


def disk_now(state: InstalledState) -> dict[Path, str | None]:
    """The hash each live row's folder has on the disk now (None when it is gone)."""
    return {
        row.target_path: sc.hash_of_dir(row.target_path) if row.target_path.is_dir() else None
        for row in state.rows
        if row.status != "removed"
    }


@dataclass(frozen=True, slots=True)
class Facts:
    """The whole temp tree and the row counts of both tables, as plain data."""

    tree: tuple[tuple[str, int, bytes], ...]
    installs: int
    events: int


def facts_of(apply_world: aw.ApplyWorld) -> Facts:
    conn = apply_world.db.conn
    return Facts(
        sc.snapshot_of(apply_world.world.root),
        sc.count_rows(conn, "ins_install"),
        sc.count_rows(conn, "ins_event"),
    )


@dataclass(frozen=True, slots=True)
class Chain:
    """The real chain of one test: catalog, hosts, gate, doubles and the temp world."""

    apply_world: aw.ApplyWorld
    catalog: Catalog
    hosts: Mapping[AgentId, AgentDetection]
    exclude: aw.ExcludeRecorder
    gate: InstallGate
    cache: NativeCache | None = None
    loads: list[str | None] = field(default_factory=list)

    @property
    def seen(self) -> list[CandidateLike]:
        """The candidates the recording gate was asked about (the chain's gate must be one)."""
        gate = self.gate
        assert isinstance(gate, HashGate)
        return gate.seen

    def state(self) -> InstalledState:
        return InstalledState(self.apply_world.db.store.installs())

    def plan(self, cfg: EffectiveConfig, *, force: bool = False) -> InstallPlan:
        state = self.state()
        return plan_reconcile(
            cfg,
            self.catalog,
            self.hosts,
            state,
            PlanOptions(force=force),
            roots=self.apply_world.roots,
            disk=disk_now(state),
        )

    def tokens(self, plan: InstallPlan) -> dict[GateKey, GateToken]:
        return gate_plan(plan, self.catalog, self.gate, None)

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        return {agent: FlowAdapter(agent, applier, self.cache) for agent in AGENT_IDS}

    def ctx(self, tokens: Mapping[GateKey, GateToken], **changes: Any) -> ApplyContext:
        base = ApplyContext(
            roots=self.apply_world.roots,
            tokens=tokens,
            store=self.apply_world.db.store,
            recorder=sc.make_recorder(self.apply_world),
            ids=self.apply_world.ids,
            jail_for=aw.jail_factory(self.apply_world.audit),
            registry_for=None if self.cache is None else self.cache.read,
            exclude_writer=self.exclude,
        )
        return replace(base, **changes)

    def apply(
        self, plan: InstallPlan, tokens: Mapping[GateKey, GateToken], **changes: Any
    ) -> ApplyReport:
        conn = self.apply_world.db.conn
        return apply_plan(plan, self.adapters_for, conn, ctx=self.ctx(tokens, **changes))

    def install(
        self, cfg: EffectiveConfig, *, force: bool = False, **changes: Any
    ) -> tuple[InstallPlan, ApplyReport]:
        plan = self.plan(cfg, force=force)
        return plan, self.apply(plan, self.tokens(plan), **changes)

    def load(self, marketplace: str | None) -> Catalog:
        self.loads.append(marketplace)
        return self.catalog

    def skill_dir(self, plugin: str, skill: str) -> Path:
        owner = self.catalog.plugin(plugin)
        assert owner is not None
        return owner.path / "skills" / skill


def build_chain(
    apply_world: aw.ApplyWorld,
    *agents: AgentId,
    native: str | None = None,
    label: str = "market",
) -> Chain:
    """A chain over the acme catalog; `native` names the plugin whose Claude cache is faked."""
    catalog = pr.build_catalog(apply_world.world.root / label)
    cache: NativeCache | None = None
    if native is not None:
        plugin = catalog.plugin(native)
        assert plugin is not None
        cache = NativeCache(plugin.path, apply_world.world.root / "claude", native)
    return Chain(apply_world, catalog, pr.hosts_for(*agents), aw.new_recorder(), HashGate(), cache)


def with_edited_skill(chain: Chain, label: str, plugin: str, skill: str) -> Chain:
    """The chain over a second release of the catalog in which one skill has new content."""
    edited = replace(chain, catalog=pr.build_catalog(chain.apply_world.world.root / label))
    path = edited.skill_dir(plugin, skill) / "SKILL.md"
    path.write_text(path.read_text(encoding="utf-8") + APPENDED, encoding="utf-8")
    return edited


def skill_cfg(name: str, scope: Scope, *agents: AgentId) -> EffectiveConfig:
    ref = f"{MANUAL}:{scope}"
    return pr.build_config(skills=[pr.want("skill", name, agents=agents, declared_by=(ref,))])


def plugin_cfg(name: str, scope: Scope, *agents: AgentId) -> EffectiveConfig:
    ref = f"{MANUAL}:{scope}"
    return pr.build_config(plugins=[pr.want("plugin", name, agents=agents, declared_by=(ref,))])


def deps_of(chain: Chain) -> InstallDeps:
    """The deps of `add_skill` around the chain (the loader notes each call in `chain.loads`)."""
    return InstallDeps(
        catalog_for=chain.load,
        configured_marketplace=chain.catalog.name,
        base_cfg=pr.build_config(),
        hosts=chain.hosts,
        state_for=chain.state,
        disk_for=lambda: disk_now(chain.state()),
        adapters_for=chain.adapters_for,
        db=chain.apply_world.db.conn,
        gate=chain.gate,
        asker=None,
        override=None,
        ctx_for=chain.ctx,
    )
