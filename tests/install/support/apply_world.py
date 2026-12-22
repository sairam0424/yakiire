"""The shared world of the gated apply tests (W8): roots, a database, ops, tokens, an applier.

A test module binds the temp world with the three lines of `fixtures` and imports this support
module explicitly (no `conftest.py`). Everything is built under the temp tree: a user scope (the
temp home), a project scope (a folder next to it), the real schema in memory, a jail factory that
reports every write to the session audit, and tokens issued by `gate_to_tokens` over a recording
allow-gate, so a token is never built by hand.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.install.skillstore import helpers
from tests.install.skillstore.persist_helpers import Db, make_db, row
from tests.install.skillstore.write_helpers import make_scope
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
from yakiire.install.dir_applier import (
    LOCK_TIMEOUT_S,
    NO_HOOKS,
    ApplyHooks,
    ExcludeWriter,
    GatedDirectoryApplier,
    JailFor,
)
from yakiire.install.fsjail import FsJail
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import (
    AgentId,
    InstalledRow,
    InstallMode,
    ItemKind,
    OpKind,
    OpResult,
    PlannedOp,
)
from yakiire.install.skillstore.exclude_block import ExcludeResult
from yakiire.install.skillstore.hashroles import strict_folder_hash

MARKETPLACE: Final = "acme"
VERSION: Final = "1.0.0"


@dataclass(frozen=True, slots=True)
class ApplyWorld:
    """The temp tree, the roots built on it, the database and the id source of one test."""

    world: TempWorld
    roots: Roots
    db: Db
    audit: WriteAudit
    ids: UlidGenerator
    work: Path


class AllowGate:
    """An InstallGate that allows every candidate at the strict hash of its tree."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome("allow", "scanned", scanned_hash=strict_folder_hash(candidate.tree))


@dataclass(slots=True)
class ExcludeRecorder:
    """An injected exclude writer that records each call (a recorder is mutable by nature)."""

    calls: list[tuple[Path, tuple[str, ...]]]
    failure: Exception | None = None

    def __call__(self, scope_root: Path, names: Sequence[str]) -> ExcludeResult:
        self.calls.append((scope_root, tuple(names)))
        if self.failure is not None:
            raise self.failure
        return ExcludeResult(None, "written", tuple(names))


def new_recorder(failure: Exception | None = None) -> ExcludeRecorder:
    return ExcludeRecorder([], failure)


def build_apply_world(world: TempWorld, audit: WriteAudit) -> ApplyWorld:
    """Roots on the temp home and a fresh project folder, and the in-memory schema."""
    world.home.chmod(0o755)
    project = make_scope(world.root, "project")
    db = make_db()
    return ApplyWorld(
        world=world,
        roots=Roots(home=world.home, project=project),
        db=db,
        audit=audit,
        ids=UlidGenerator(db.clock),
        work=world.root / "work",
    )


def jail_factory(
    audit: WriteAudit, probes: Mapping[Scope, Callable[[int], int]] | None = None
) -> JailFor:
    """A jail per scope root over the two skills folders; `probes` fakes a device per scope."""
    chosen = probes or {}

    def make(scope: Scope, scope_root: Path) -> FsJail:
        return FsJail(
            scope_root,
            (AGENTS_SKILLS, CLAUDE_SKILLS),
            audit=audit,
            device_probe=chosen.get(scope),
        )

    return make


def skill_op(
    apply_world: ApplyWorld,
    agent: AgentId,
    skill: str,
    *,
    scope: Scope = "project",
    op: OpKind = "install",
    mode: InstallMode = "skills-dir",
    plugin: str | None = None,
    targets: tuple[Path, ...] | None = None,
    scope_root: Path | None = None,
    source_sha256: str | None = None,
) -> PlannedOp:
    """One planned skill op the way the adapter plans it (the canonical folder as its target)."""
    root = scope_root if scope_root is not None else apply_world.roots.scope_root(scope)
    kind: ItemKind = "plugin" if plugin else "skill"
    return PlannedOp(
        op,
        agent,
        kind,
        plugin or skill,
        MARKETPLACE,
        VERSION,
        mode,
        scope,
        root,
        targets=targets if targets is not None else (root / AGENTS_SKILLS / skill,),
        plugin=plugin,
        skill=skill,
        source_sha256=source_sha256,
    )


def gate_tokens(apply_world: ApplyWorld, ops: Sequence[PlannedOp]) -> dict[GateKey, GateToken]:
    """One token per distinct gate key of `ops`, over a tree built for that skill."""
    keys = list(dict.fromkeys(key_of(op) for op in ops))
    candidates = [
        GateCandidate(
            kind="skill",
            name=key.name,
            origin="market",
            tier="domain",
            tree=helpers.build_good(apply_world.work / f"gate-{index}", key.name),
            version=None,
        )
        for index, key in enumerate(keys)
    ]
    return dict(zip(keys, gate_to_tokens(AllowGate(), candidates), strict=True))


def build_applier(
    apply_world: ApplyWorld,
    tokens: Mapping[GateKey, GateToken],
    *,
    jail_for: JailFor | None = None,
    exclude_writer: ExcludeWriter | None = None,
    hooks: ApplyHooks = NO_HOOKS,
    force: bool = False,
    lock_timeout_s: float = LOCK_TIMEOUT_S,
) -> GatedDirectoryApplier:
    """The applier of the world (an exclude recorder is injected unless one is given)."""
    return GatedDirectoryApplier(
        apply_world.roots,
        tokens,
        jail_for if jail_for is not None else jail_factory(apply_world.audit),
        apply_world.ids,
        apply_world.db.store,
        exclude_writer=exclude_writer if exclude_writer is not None else new_recorder(),
        hooks=hooks,
        force=force,
        lock_timeout_s=lock_timeout_s,
    )


def record_row(
    apply_world: ApplyWorld, op: PlannedOp, result: OpResult, token: GateToken
) -> InstalledRow:
    """Store the row `apply_plan` would record after the op (the next op reads it back)."""
    assert result.installed_sha256 is not None
    canonical = apply_world.roots.scope_root(op.scope) / AGENTS_SKILLS / (op.skill or op.name)
    return apply_world.db.store.upsert_install(
        row(
            id=apply_world.ids.new(),
            scope=op.scope,
            scope_root=op.scope_root,
            agent=op.agent,
            kind=op.kind,
            marketplace=op.marketplace,
            version=op.version or VERSION,
            source_sha256=token.source_sha256,
            installed_sha256=result.installed_sha256,
            mode=op.mode,
            target_path=canonical,
            status="installed",
            plugin=op.plugin,
            skill=op.skill,
        )
    )
