"""add_skill: install one named skill, a thin wrapper over the apply path (W8-U9).

Library code: nothing registers it in the root CLI and nothing here reads the process environment,
the home folder or a catalog file. Every collaborator arrives in `InstallDeps`, which the later CLI
wiring builds (there is no `build_deps` in this wave: detection needs the environment and a
runner, and library code may read neither).

ORDER. Everything that can refuse the call runs before the first write, in this order:

1. the skill name is a valid skill name (E_SKILL_INVALID);
2. a `marketplace` that is set and is not the configured one is E_UNKNOWN_SKILL, and the catalog
   loader is not called yet;
3. `deps.catalog_for(None)` loads the catalog; a skill it does not hold is E_UNKNOWN_SKILL;
4. the planner (`plan_reconcile`) runs over the base config plus ONE request for the skill. The
   planner derives the scope from the layer reference of the request and rejects a bare `manual`,
   so the request is declared by `manual:user` or `manual:project`. Only the item is kept: the
   plan holds the ops of this skill in the requested scope and agent and nothing else, so no other
   item of the config is gated, applied or approved by this call (the approval of step 5 covers
   exactly the ops that run). An op that came from the request itself is marked
   `declared_by == ("manual",)`, the one value the planner's prune step spares (PROPOSAL), unless a
   layer already declares the same row: then the manual duplicate is dropped and the layer's op
   keeps its layer references, so the row is pruned when the layer drops it. A project scope
   without a project root is the planner's own refusal;
5. `expect_sha256`, when given, must be 64 lowercase hex characters (E_APPROVAL_MISMATCH reason
   `bad_format`) and equal the planned `source_sha256` of EVERY op of the item, noop ops included,
   else E_APPROVAL_MISMATCH with details `expected` and `planned`. The check also runs on a dry run
   and always before a stage dir exists (an op that carries no hash cannot confirm an approval:
   a plan with one unhashed op, or none hashed at all, refuses too, PROPOSAL);
6. a dry run returns `InstallResult(plan, None, ...)` having written nothing and gated nothing
   (PROPOSAL: a dry run is the plan, not a scan);
7. otherwise `gate_plan` (one token per distinct item, E_SECURITY_GATE before any write) and then
   `apply_plan`.

`add_skill` never stages, never deletes and never calls an adapter itself: the gate and the apply
path own every write.
"""

import re
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier, require_skill_name
from yakiire.install.apply import ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError, install_error, scrub_text
from yakiire.install.gate import Asker, InstallGate
from yakiire.install.gate_plan import GateKey, gate_plan
from yakiire.install.gate_token import GateToken
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import MANUAL, plan_reconcile
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledState,
    ItemRequest,
    PlannedOp,
    PlanOptions,
)

NEEDS_DEPS: Final = "add_skill needs deps until the CLI wiring builds them"
APPROVAL_MESSAGE: Final = (
    "approved content differs from what the installer resolved; "
    'run "yakiire find refresh --catalog" and search again'
)
BAD_FORMAT_MESSAGE: Final = "the approved hash is not 64 lowercase hex characters"
REASON_BAD_FORMAT: Final = "bad_format"
USER_REF: Final = f"{MANUAL}:user"
PROJECT_REF: Final = f"{MANUAL}:project"
SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class InstallResult:
    """What `add_skill` returns: the plan, the apply report (None on a dry run) and the hash.

    `source_sha256` is the one hash every hashed op of the item was planned with, None when the
    plan holds none or ops that disagree.
    """

    plan: InstallPlan
    report: ApplyReport | None
    source_sha256: str | None
    dry_run: bool


@dataclass(frozen=True, slots=True)
class InstallDeps:
    """The collaborators of `add_skill`, all injected (the CLI wiring builds them later).

    CONTRACT: `catalog_for` MUST return the CAPPED catalog, the one `layers.merge_layers_capped`
    produced for the local tier cap. `add_skill` hands that very object to the planner and to the
    gate, so every item is built, hashed and gated from it and never from a raw catalog.
    `gate` is already wrapped in the member-revocation gate by the caller. `disk_for` maps each
    installed target to the installed hash seen on disk now (None when gone), the planner's input
    for noop, repair and drift. `ctx_for` builds the apply context around the tokens that
    `gate_plan` issued.
    """

    catalog_for: Callable[[str | None], Catalog]
    configured_marketplace: str
    base_cfg: EffectiveConfig
    hosts: Mapping[AgentId, AgentDetection]
    state_for: Callable[[], InstalledState]
    disk_for: Callable[[], Mapping[Path, str | None]]
    adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]]
    db: sqlite3.Connection
    gate: InstallGate
    asker: Asker | None
    override: Asker | None
    ctx_for: Callable[[Mapping[GateKey, GateToken]], ApplyContext]


def add_skill(
    skill_key: str,
    *,
    scope: Scope,
    agent: AgentId | None,
    dry_run: bool,
    roots: Roots,
    marketplace: str | None = None,
    expect_sha256: str | None = None,
    deps: InstallDeps | None = None,
) -> InstallResult:
    """Install the skill `skill_key` (see the module text for the order of the checks)."""
    if deps is None:
        raise ValueError(NEEDS_DEPS)
    name = require_skill_name(skill_key)
    _require_configured(marketplace, deps.configured_marketplace, name)
    catalog = deps.catalog_for(None)
    if not catalog.skills_named(name):
        raise _unknown(name)
    plan = _item_plan(
        plan_reconcile(
            _config_with(deps.base_cfg, name, scope, agent),
            catalog,
            deps.hosts,
            deps.state_for(),
            PlanOptions(dry_run=dry_run),
            roots=roots,
            disk=deps.disk_for(),
        ),
        name,
        scope,
        agent,
    )
    planned = _planned_hash(plan, expect_sha256)
    if dry_run:
        return InstallResult(plan, None, planned, True)
    tokens = gate_plan(plan, catalog, deps.gate, deps.asker, override=deps.override)
    report = apply_plan(plan, deps.adapters_for, deps.db, ctx=deps.ctx_for(tokens))
    return InstallResult(plan, report, planned, False)


def _unknown(name: str, **details: object) -> InstallError:
    return install_error("E_UNKNOWN_SKILL", f"unknown skill {name!r}", {"name": name, **details})


def _require_configured(marketplace: str | None, configured: str, name: str) -> None:
    """A marketplace other than the configured one is unknown: the loader is never asked."""
    if marketplace is not None and marketplace != configured:
        raise _unknown(name, marketplace=scrub_text(marketplace))


def _ref_of(scope: Scope) -> str:
    return USER_REF if scope == "user" else PROJECT_REF


def _config_with(
    base: EffectiveConfig, name: str, scope: Scope, agent: AgentId | None
) -> EffectiveConfig:
    request = ItemRequest(
        "skill", name, agents=None if agent is None else (agent,), declared_by=(_ref_of(scope),)
    )
    return replace(base, skills=(*base.skills, request))


def _is_item_op(op: PlannedOp, name: str) -> bool:
    return op.kind == "skill" and op.skill == name


def _row_key(op: PlannedOp) -> tuple[object, ...]:
    return (op.agent, op.scope_root, op.kind, op.marketplace, op.plugin, op.skill)


def _item_plan(plan: InstallPlan, name: str, scope: Scope, agent: AgentId | None) -> InstallPlan:
    """The plan reduced to the requested item, in the requested scope and agent.

    The planner plans the whole config, but this call was asked for one skill: another item of the
    config is never gated, applied or covered by the approval of this call. Of the kept ops, one
    that the request itself produced is declared by `manual` (the row of a hand-made install is
    the one kind the planner's prune step leaves alone), unless a layer declares the same row too:
    then the duplicate is dropped and the layer's op stays, with its layer references.
    """
    ref = _ref_of(scope)
    ops = tuple(
        op
        for op in plan.ops
        if _is_item_op(op, name) and op.scope == scope and (agent is None or op.agent == agent)
    )
    layered = {_row_key(op) for op in ops if op.declared_by != (ref,)}
    kept = tuple(
        replace(op, declared_by=(MANUAL,)) if op.declared_by == (ref,) else op
        for op in ops
        if op.declared_by != (ref,) or _row_key(op) not in layered
    )
    return replace(plan, ops=kept)


def _planned_hash(plan: InstallPlan, expect_sha256: str | None) -> str | None:
    """The one hash of the item's ops (None when there is none or they differ); the approved
    hash, when given, must be exactly it, so a mismatch raises before any stage dir exists."""
    hashes = tuple(sorted({op.source_sha256 for op in plan.ops if op.source_sha256 is not None}))
    unhashed = any(op.source_sha256 is None for op in plan.ops if op.op != "skip")
    if expect_sha256 is not None:
        _require_approved(expect_sha256, hashes, unhashed)
    return hashes[0] if len(hashes) == 1 else None


def _require_approved(expected: str, hashes: tuple[str, ...], unhashed: bool) -> None:
    if SHA256_PATTERN.fullmatch(expected) is None:
        raise install_error(
            "E_APPROVAL_MISMATCH", BAD_FORMAT_MESSAGE, {"reason": REASON_BAD_FORMAT}
        )
    if unhashed or hashes != (expected,):
        planned: object = hashes[0] if len(hashes) == 1 else list(hashes)
        raise install_error(
            "E_APPROVAL_MISMATCH",
            APPROVAL_MESSAGE,
            {"expected": expected, "planned": planned, "unhashed": unhashed},
        )
