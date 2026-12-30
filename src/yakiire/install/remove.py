"""remove, prune and purge: the destructive verbs of the installer, through `apply_plan` only.

Library code: nothing registers it in the root CLI. Each verb builds a plan of `remove` ops and
hands it to `apply_plan`, so the folder is re-derived from `Roots`, scope, agent and name (never
read from a stored `target_path`, MISSED-seam), `targets.refuse_poisoned` refuses a poisoned row
before the first write, a native Claude remove is skipped when the plugin registry cannot be read
(`W_REGISTRY_VERSION`), a shared folder is deleted only with its last live row, and every delete
runs through `FsJail`. This module deletes nothing itself.

WITHDRAW FIRST (D-7a). For each removed row the approval is withdrawn through the
`WithdrawSink` BEFORE anything is deleted: `apply_plan` runs the hook before the adapter, outside
every transaction. A sink that raises leaves that row installed and its folder present (fail
closed: a removal must be able to say so in the ledger or it does not happen). The converse can
happen and is accepted: a withdraw followed by a delete that then fails leaves the item installed
with its approvals withdrawn, so the next install that needs an approval asks again, unless an
approval of the same hash and tier stands under another name.
`Ledger.approvals_for` reads the withdrawal (see `withdraw`): removing an item from one agent
withdraws its approvals, from every origin, for all agents.

- `remove_items` removes what the caller named (`plan_remove`: `E_REQUIRED_BY_LAYER` for an item a
  layer asks for, `E_UNKNOWN_*` for an item that is not installed, both before any write).
- `prune_items` runs the planner with `prune` and executes ONLY its remove ops: rows not declared
  by `manual` that no current layer asks for. Its install ops and their warnings are dropped
  (nothing is installed or gated by a prune).
- `purge_scope` (PROPOSAL: the spec says only that `remove --purge` drops the lock entry, which
  needs the lock-file writer and is not in this wave) removes every live row of one scope through
  the same path, then sweeps the stage leftovers of a crash. A failed sweep is a note
  `sweep-incomplete:<code>` on the last outcome, the way the directory applier reports it; with no
  outcome to carry it the failure is raised, never dropped.
"""

import sqlite3
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.apply import ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.events import Actor
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import _remove_op, plan_reconcile, plan_remove
from yakiire.install.roots import Scope
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledState,
    ItemRequest,
    PlannedOp,
    PlanOptions,
)
from yakiire.install.skillstore.swap import sweep_leftovers
from yakiire.install.withdraw import WithdrawSink, subject_key_of

type AdaptersFor = Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]]

PURGED_NOTE = "purged"
SWEEP_INCOMPLETE = "sweep-incomplete:"


@dataclass(frozen=True, slots=True)
class RemoveOptions:
    """The flags of one removal run."""

    actor: Actor = "user"
    dry_run: bool = False


def remove_items(
    requests: Sequence[ItemRequest],
    *,
    cfg: EffectiveConfig,
    state: InstalledState,
    adapters_for: AdaptersFor,
    db: sqlite3.Connection,
    ctx: ApplyContext,
    withdraw: WithdrawSink,
    options: RemoveOptions = RemoveOptions(),
) -> ApplyReport:
    """Remove the named items: plan, withdraw each approval, delete, record (see the module)."""
    plan = plan_remove(cfg, state, requests, roots=ctx.roots)
    return _apply_removals(plan, adapters_for, db, ctx, withdraw, options)


def prune_items(
    cfg: EffectiveConfig,
    catalog: Catalog,
    hosts: Mapping[AgentId, AgentDetection],
    state: InstalledState,
    adapters_for: AdaptersFor,
    db: sqlite3.Connection,
    ctx: ApplyContext,
    withdraw: WithdrawSink,
    options: RemoveOptions = RemoveOptions(),
) -> ApplyReport:
    """Remove the rows no current layer asks for and `manual` did not declare (see the module)."""
    planned = plan_reconcile(cfg, catalog, hosts, state, PlanOptions(prune=True), roots=ctx.roots)
    removals = InstallPlan(tuple(op for op in planned.ops if op.op == "remove"))
    return _apply_removals(removals, adapters_for, db, ctx, withdraw, options)


def purge_scope(
    scope: Scope,
    *,
    state: InstalledState,
    adapters_for: AdaptersFor,
    db: sqlite3.Connection,
    ctx: ApplyContext,
    withdraw: WithdrawSink,
    options: RemoveOptions = RemoveOptions(),
    now: Callable[[], float] = time.time,
) -> ApplyReport:
    """Remove every live row of `scope`, then sweep its stage leftovers (see the module).

    Raises `ConfigError` for a project scope on a run without a project root.
    """
    root = ctx.roots.scope_root(scope)
    rows = (r for r in state.rows if r.scope == scope and r.scope_root == root)
    plan = InstallPlan(tuple(_remove_op(r, (PURGED_NOTE,)) for r in rows if r.status != "removed"))
    report = _apply_removals(plan, adapters_for, db, ctx, withdraw, options)
    if options.dry_run:
        return report
    return _swept(report, scope, ctx, now)


def _apply_removals(
    plan: InstallPlan,
    adapters_for: AdaptersFor,
    db: sqlite3.Connection,
    ctx: ApplyContext,
    withdraw: WithdrawSink,
    options: RemoveOptions,
) -> ApplyReport:
    if ctx.before_remove is not None:
        raise ValueError("the removal verbs own ctx.before_remove: pass a context without one")
    hooked = replace(
        ctx,
        before_remove=_withdraw_hook(withdraw, options.actor),
        options=replace(ctx.options, actor=options.actor, dry_run=options.dry_run),
    )
    return apply_plan(plan, adapters_for, db, ctx=hooked)


def _withdraw_hook(withdraw: WithdrawSink, actor: Actor) -> Callable[[PlannedOp], None]:
    def hook(op: PlannedOp) -> None:
        if op.source_sha256 is None:
            raise ValueError("a remove op has no source hash, so its approval cannot be named")
        withdraw.withdraw(subject_key_of(op), op.source_sha256, None, actor, agent=op.agent)

    return hook


def _swept(
    report: ApplyReport, scope: Scope, ctx: ApplyContext, now: Callable[[], float]
) -> ApplyReport:
    """`report` after the leftover sweep; a failed sweep is a note on the last outcome."""
    try:
        sweep_leftovers(ctx.jail_for(scope, ctx.roots.scope_root(scope)), now=now())
    except InstallError as error:
        carriers = [i for i, outcome in enumerate(report.outcomes) if outcome.result is not None]
        if not carriers:
            raise
        last = carriers[-1]
        outcome = report.outcomes[last]
        result = outcome.result
        if result is None:  # unreachable: `carriers` lists outcomes with a result
            raise
        noted = replace(result, notes=(*result.notes, f"{SWEEP_INCOMPLETE}{error.code}"))
        outcomes = (
            *report.outcomes[:last],
            replace(outcome, result=noted),
            *report.outcomes[last + 1 :],
        )
        return replace(report, outcomes=outcomes)
    return report
