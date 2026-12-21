"""apply_plan: the one write driver of an InstallPlan (S03 step 16, part 1 of 2: W8-U6a).

Library code: nothing registers it in the root CLI. It starts no process of its own and reads no
environment or home folder; every collaborator arrives in the `ApplyContext`.

PREFLIGHT. Everything that can refuse a plan runs before the first adapter call, stage dir, row or
event, so a refusal leaves the disk exactly as it was:

1. every install, update and repair op (a native one too) has the gate token of its key, else
   E_SECURITY_GATE `no_gate_evidence`;
2. that token proves the hash the planner put on the op, else `plan_gate_mismatch`;
3. an item whose token says the scan was skipped (`--no-scan`) needs a ledger sink in the context,
   else `skip_not_recorded` (the sink is appended to in W8-U6b);
4. `targets.refuse_poisoned(plan.ops, roots)` checks every remove op (E_PATH_ESCAPE) and returns the
   folders that may be deleted; a remove op is run only when its folder is a MEMBER of that set, the
   result is never zipped with the plan by position (a native remove has no folder, so a positional
   zip would shift every later op);
5. `registry_guard.guard_destructive` replaces the native Claude removes by skips with
   `W_REGISTRY_VERSION` when the plugin registry is unknown or unreadable (a plan with a native
   remove needs `ctx.registry_for`, else ValueError).

Not here yet (W8-U6b, each raises before any write): the dry-run branch, the native install
verification and rollback, the `native_policy` refusal, the append to the skipped-gate sink and
the handling of an interrupt. This part therefore refuses a native install, update or repair with
NotImplementedError and a dry run with NotImplementedError, both in the preflight.

EXECUTION runs the ops in plan order. `adapters_for(applier)` is called AFTER the preflight with the
`GatedDirectoryApplier` built from the context, and each op goes through the public
`adapter.apply(op)`; noop and skip ops are never handed to an adapter. Every op is independent: a
typed failure of one agent does not stop the others (the report then exits 4), except a security
failure (`apply_report.is_security_failure`), after which the remaining ops are reported as skipped
with the note `halted_after_security_failure`; the report keeps exit 3 or 1 (`ApplyReport`).

RECORDING happens per op, before the next op runs, through `InstallRecorder.record` (one
transaction per op): the second agent of a shared folder reads the first agent's row and finds the
folder alone. A database failure after the swap leaves the directory and reports the op as failed
with the reason `record_failed` (exit 1); the rerun adopts the folder. A refused local edit
(E_LOCAL_MODIFICATION) marks the stored row drifted. A row never takes a hash from the plan: the
source hash is the token's and the installed hash is the adapter's.

`before_remove` is the withdraw hook of a remove (D-7a, writer side, W8-U8): it runs before the
adapter deletes anything and fails the op to refuse, with its own `InstallError` or, for any other
`Exception` (a ledger sink raising a store error), with `E_TARGET_NOT_MANAGED` and the reason
`withdraw_failed`: nothing of that op is deleted, the row stays installed and the run goes on.

An undeletable leftover (E_PATH_ESCAPE with the reason `not_writable` or `write_failed`) is the
failure of its one op: the adapter result carries `reason`, `path` and `errno` as notes and
`_error_of` puts them back into the error details, so the report exits 4 beside completed ops and
the later ops still run. A database error while recording a noop or skip op is kept as a
`record-failed:<type>` note on that op.
"""

import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, Literal

from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import RegistryRead
from yakiire.install.apply_report import (
    LOCK_BUSY,
    REASON_RECORD_FAILED,
    ApplyReport,
    OpOutcome,
    details_of,
    is_security_failure,
)
from yakiire.install.dir_applier import (
    NO_HOOKS,
    REASON_NO_EVIDENCE,
    REASON_PLAN_GATE_MISMATCH,
    ApplyHooks,
    ExcludeWriter,
    GatedDirectoryApplier,
    JailFor,
    canonical_dir_of,
)
from yakiire.install.dir_links import DIR_MODES
from yakiire.install.errors import InstallError, install_error
from yakiire.install.events import Actor
from yakiire.install.gate_plan import GATED_OPS, GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.native_gate import NativePolicy
from yakiire.install.op_rows import row_for, row_id_for
from yakiire.install.plan_model import InstallPlan, PlanWarning, op_key
from yakiire.install.reconcile import CLAUDE_DIR
from yakiire.install.registry_guard import guard_destructive
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledRow, OpResult, PlannedOp
from yakiire.install.store import InstallRecorder, InstallStore, RecordOutcome
from yakiire.install.targets import refuse_poisoned

# The event the ledger sink receives lives in `supplychain`; `install` does not import that package.
type SkippedGateSink = Callable[..., object]

PASSIVE_OPS: Final = frozenset({"noop", "skip"})
REASON_SKIP_NOT_RECORDED: Final = "skip_not_recorded"
REASON_POISONED_TARGET: Final = "poisoned_target"
REASON_WITHDRAW_FAILED: Final = "withdraw_failed"
NOTE_HALTED: Final = "halted_after_security_failure"
CODE_LOCAL_MODIFICATION: Final = "E_LOCAL_MODIFICATION"
CODE_NO_CODE: Final = "E_AGENT_CMD_FAILED"  # a failed result that names no code of its own


@dataclass(frozen=True, slots=True)
class ApplyOptions:
    """The flags of one apply run."""

    actor: Actor = "user"
    force: bool = False
    dry_run: bool = False
    native_policy: NativePolicy = "verify"


@dataclass(frozen=True, slots=True)
class ApplyContext:
    """Everything `apply_plan` needs besides the plan and the adapters."""

    roots: Roots
    tokens: Mapping[GateKey, GateToken]
    store: InstallStore
    recorder: InstallRecorder
    ids: UlidGenerator
    jail_for: JailFor
    registry_for: Callable[[Roots], RegistryRead] | None = None
    skipped_gate: SkippedGateSink | None = None
    before_remove: Callable[[PlannedOp], None] | None = None
    exclude_writer: ExcludeWriter | None = None
    hooks: ApplyHooks = NO_HOOKS
    options: ApplyOptions = field(default_factory=ApplyOptions)


@dataclass(frozen=True, slots=True)
class _Checked:
    """A plan that passed the preflight: its ops, the warnings so far and the folders to delete."""

    ops: tuple[PlannedOp, ...]
    warnings: tuple[PlanWarning, ...]
    folders: frozenset[Path]


@dataclass(frozen=True, slots=True)
class _Step:
    """One op's outcome and what recording it produced."""

    outcome: OpOutcome
    event_ids: tuple[str, ...] = ()
    refreshed: bool | None = None


def apply_plan(
    plan: InstallPlan,
    adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]],
    db: sqlite3.Connection,
    *,
    ctx: ApplyContext,
) -> ApplyReport:
    """Apply `plan` op by op (see the module text); the preflight raises before any write."""
    checked = _preflight(plan, db, ctx)
    applier = GatedDirectoryApplier(
        ctx.roots,
        ctx.tokens,
        ctx.jail_for,
        ctx.ids,
        ctx.store,
        hooks=ctx.hooks,
        force=ctx.options.force,
        exclude_writer=ctx.exclude_writer,
    )
    adapters = adapters_for(applier)
    _require_adapters(checked.ops, adapters)
    return _execute(checked, adapters, ctx)


# --- preflight --------------------------------------------------------------------------------


def _preflight(plan: InstallPlan, db: sqlite3.Connection, ctx: ApplyContext) -> _Checked:
    if db.in_transaction:
        raise ValueError("apply_plan records one transaction per op: it cannot run inside one")
    if ctx.options.dry_run:
        raise NotImplementedError("the dry-run branch lands in W8-U6b")
    changes = tuple(op for op in plan.ops if op.op in GATED_OPS)
    for op in changes:
        _require_evidence(op, ctx)
    if ctx.skipped_gate is None:
        _require_no_skipped_gate(changes, ctx)
    if any(op.mode == "native" for op in changes):
        raise NotImplementedError("the native install verification lands in W8-U6b")
    folders = frozenset(refuse_poisoned(plan.ops, ctx.roots))
    ops, warnings = _guard_registry(plan, ctx)
    return _Checked(ops, (*plan.warnings, *warnings), folders)


def _item_of(op: PlannedOp) -> str:
    return op.skill if op.mode != "native" and op.skill else op.plugin or op.name


def _require_evidence(op: PlannedOp, ctx: ApplyContext) -> None:
    token = ctx.tokens.get(key_of(op))
    if token is None:
        raise install_error(
            "E_SECURITY_GATE",
            f"{op.name} has no gate evidence: nothing was written",
            {"reason": REASON_NO_EVIDENCE, "item": _item_of(op)},
        )
    if token.source_sha256 != op.source_sha256:
        raise install_error(
            "E_SECURITY_GATE",
            f"{op.name} was planned for another tree than the one the gate scanned",
            {
                "reason": REASON_PLAN_GATE_MISMATCH,
                "item": _item_of(op),
                "planned": op.source_sha256,
                "scanned": token.source_sha256,
            },
        )


def _require_no_skipped_gate(changes: tuple[PlannedOp, ...], ctx: ApplyContext) -> None:
    """Without a ledger sink a skipped gate would leave no trace: refuse before any write."""
    for op in changes:
        if ctx.tokens[key_of(op)].skipped_gate:
            raise install_error(
                "E_SECURITY_GATE",
                f"{op.name} skipped the scan and the run has no ledger to record that",
                {"reason": REASON_SKIP_NOT_RECORDED, "item": _item_of(op)},
            )


def _guard_registry(
    plan: InstallPlan, ctx: ApplyContext
) -> tuple[tuple[PlannedOp, ...], tuple[PlanWarning, ...]]:
    if not any(op.op == "remove" and op.mode == "native" for op in plan.ops):
        return plan.ops, ()
    if ctx.registry_for is None:
        raise ValueError("a plan with a native remove needs ctx.registry_for to read the registry")
    return guard_destructive(plan.ops, ctx.registry_for(ctx.roots))


def _require_adapters(ops: tuple[PlannedOp, ...], adapters: Mapping[AgentId, AgentAdapter]) -> None:
    missing = sorted({op.agent for op in ops if op.op not in PASSIVE_OPS} - set(adapters))
    if missing:
        raise ValueError(f"adapters_for returned no adapter for {', '.join(missing)}")


# --- execution --------------------------------------------------------------------------------


def _execute(
    checked: _Checked, adapters: Mapping[AgentId, AgentAdapter], ctx: ApplyContext
) -> ApplyReport:
    outcomes: list[OpOutcome] = []
    event_ids: list[str] = []
    refreshed = False
    halted = False
    for op in checked.ops:
        if halted:
            outcomes.append(_halted(op))
            continue
        step = _run_op(op, adapters, ctx, checked.folders)
        outcomes.append(step.outcome)
        event_ids.extend(step.event_ids)
        refreshed = refreshed if step.refreshed is None else step.refreshed
        halted = _is_security_halt(step.outcome)
    return ApplyReport(tuple(outcomes), checked.warnings, tuple(event_ids), refreshed)


def _is_security_halt(outcome: OpOutcome) -> bool:
    return (
        outcome.status == "failed"
        and outcome.error is not None
        and is_security_failure(outcome.error)
    )


def _halted(op: PlannedOp) -> OpOutcome:
    return OpOutcome(op, "skipped", result=OpResult(op, False, notes=(NOTE_HALTED,)))


def _run_op(
    op: PlannedOp,
    adapters: Mapping[AgentId, AgentAdapter],
    ctx: ApplyContext,
    folders: frozenset[Path],
) -> _Step:
    if op.op in PASSIVE_OPS:
        return _passive(op, ctx)
    adapter = adapters[op.agent]
    try:
        _require_listed_folder(op, folders)
        if op.op == "remove" and ctx.before_remove is not None:
            _withdraw(op, ctx.before_remove)
        result = adapter.apply(op)
    except InstallError as error:
        return _Step(OpOutcome(op, "failed", error=error))
    if not result.ok:
        return _failed_result(op, result, ctx)
    return _applied(op, result, adapter, ctx)


def _require_listed_folder(op: PlannedOp, folders: frozenset[Path]) -> None:
    """A directory remove runs only on a folder `refuse_poisoned` returned (a membership test)."""
    if op.op != "remove" or op.mode not in DIR_MODES:
        return
    if not op.targets or op.targets[0] not in folders:
        raise install_error(
            "E_PATH_ESCAPE",
            f"{op.name} names a folder that the plan check did not verify: nothing was deleted",
            {"reason": REASON_POISONED_TARGET, "scope": op.scope},
        )


def _withdraw(op: PlannedOp, hook: Callable[[PlannedOp], None]) -> None:
    """Run the withdraw hook; its failure of any kind fails this op and leaves the folder alone."""
    try:
        hook(op)
    except InstallError:
        raise
    except Exception as error:  # caller code (a ledger sink): fail the op, never the whole run
        raise install_error(
            "E_TARGET_NOT_MANAGED",
            f"{op.name}: the approval could not be withdrawn ({type(error).__name__}): "
            "nothing was deleted",
            {"reason": REASON_WITHDRAW_FAILED, "item": _item_of(op), "error": type(error).__name__},
        ) from error


def _passive(op: PlannedOp, ctx: ApplyContext) -> _Step:
    """A noop or skip op: no adapter call, but one record call so the state files refresh."""
    result = OpResult(op, True)
    recorded = _record(op, result, (), ctx)
    status: Literal["noop", "skipped"] = "noop" if op.op == "noop" else "skipped"
    if isinstance(recorded, str):  # the op stands, but the failed refresh must leave a trace
        noted = replace(result, notes=(f"record-failed:{recorded}",))
        return _Step(OpOutcome(op, status, result=noted))
    return _Step(OpOutcome(op, status, result=result), refreshed=recorded.state_refreshed)


def _record(
    op: PlannedOp, result: OpResult, rows: tuple[InstalledRow, ...], ctx: ApplyContext
) -> RecordOutcome | str:
    """What the recorder did, or the type name of the database error that stopped it."""
    try:
        return ctx.recorder.record(op, result, rows, actor=ctx.options.actor)
    except sqlite3.Error as error:
        return type(error).__name__


def _existing_row(store: InstallStore, op: PlannedOp) -> InstalledRow | None:
    return next((row for row in store.installs() if row.key == op_key(op)), None)


def _derived_target(op: PlannedOp, roots: Roots) -> Path:
    """The folder the row records, derived from the roots (`op.targets` is never trusted)."""
    canonical = canonical_dir_of(op, roots)
    if op.mode != "symlink":
        return canonical
    return roots.scope_root(op.scope).joinpath(*CLAUDE_DIR, canonical.name)


def _rows_to_record(op: PlannedOp, result: OpResult, ctx: ApplyContext) -> tuple[InstalledRow, ...]:
    existing = _existing_row(ctx.store, op)
    if op.op == "remove":
        return () if existing is None else (existing,)
    token = ctx.tokens[key_of(op)]
    row = row_for(
        op,
        result,
        source_sha256=token.source_sha256,
        installed_sha256=result.installed_sha256,
        target_path=_derived_target(op, ctx.roots),
        row_id=row_id_for(existing, "" if existing is not None else ctx.ids.new()),
        existing=existing,
    )
    return (row,)


def _applied(op: PlannedOp, result: OpResult, adapter: AgentAdapter, ctx: ApplyContext) -> _Step:
    try:
        rows = _rows_to_record(op, result, ctx)
    except (InstallError, ValueError) as error:
        return _record_failed(op, result, f"{type(error).__name__}: {error}")
    recorded = _record(op, result, rows, ctx)
    if isinstance(recorded, str):
        return _record_failed(op, result, recorded)
    outcome = OpOutcome(
        op, "applied", result=result, rows=recorded.rows, reload=adapter.reload_hint(op)
    )
    return _Step(outcome, recorded.event_ids, recorded.state_refreshed)


def _record_failed(op: PlannedOp, result: OpResult, detail: str) -> _Step:
    """The directory is placed and kept; the row is not recorded, so a rerun adopts the folder."""
    noted = replace(result, notes=(*result.notes, f"record-failed:{detail}"))
    return _Step(OpOutcome(op, "failed", result=noted, reason=REASON_RECORD_FAILED))


def _failed_result(op: PlannedOp, result: OpResult, ctx: ApplyContext) -> _Step:
    error = _error_of(op, result)
    failed = OpOutcome(op, "failed", result=result, error=error)
    if error.code != CODE_LOCAL_MODIFICATION:
        return _Step(failed)
    existing = _existing_row(ctx.store, op)
    if existing is None:
        return _Step(failed)
    try:
        drift = ctx.recorder.record_drift(existing.id, actor=ctx.options.actor)
    except sqlite3.Error as db_error:
        note = f"drift-not-recorded:{type(db_error).__name__}"
        return _Step(replace(failed, result=replace(result, notes=(*result.notes, note))))
    return _Step(replace(failed, rows=drift.rows), drift.event_ids, drift.state_refreshed)


def _error_of(op: PlannedOp, result: OpResult) -> InstallError:
    """The typed error of a failed result, with the `reason`, `path` and `errno` its notes carry."""
    code = result.error_code or CODE_NO_CODE
    details: dict[str, object] = {"item": _item_of(op), "agent": op.agent}
    details.update(details_of(result.notes))
    if LOCK_BUSY in result.notes:
        details["reason"] = LOCK_BUSY
    message = result.notes[-1] if result.notes else f"{op.name} was not applied"
    return install_error(code, message, details)
