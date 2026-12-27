"""apply_plan: the one write driver of an InstallPlan (S03 step 16, W8-U6a and W8-U6b).

Library code: nothing registers it in the root CLI. It starts no process of its own and reads no
environment or home folder; every collaborator arrives in the `ApplyContext`.

PREFLIGHT. Everything that can refuse a plan runs before the first adapter call, stage dir, row or
event, so a refusal leaves the disk exactly as it was:

1. every install, update and repair op (a native one too) has the gate token of its key, else
   E_SECURITY_GATE `no_gate_evidence`;
2. that token proves the hash the planner put on the op, else `plan_gate_mismatch`;
3. an item whose token says the scan was skipped (`--no-scan`) needs a ledger sink in the context,
   else `skip_not_recorded`; a native install, update or repair needs `ctx.registry_for` (it
   verifies the registered copy: ValueError without it) and is refused with
   `native_installs_refused` when `options.native_policy` is `refuse`, before any CLI call;
4. `targets.refuse_poisoned(plan.ops, roots)` checks every remove op (E_PATH_ESCAPE) and returns the
   folders that may be deleted; a remove op is run only when its folder is a MEMBER of that set, the
   result is never zipped with the plan by position (a native remove has no folder, so a positional
   zip would shift every later op);
5. `registry_guard.guard_destructive` replaces the native Claude removes by skips with
   `W_REGISTRY_VERSION` when the plugin registry is unknown or unreadable (a plan with a native
   remove needs `ctx.registry_for`, else ValueError).

A DRY RUN runs that same preflight (so it refuses what the real run would refuse) and then returns
one outcome per op: `would_apply` for a change or remove, `noop` and `skipped` as planned. It never
calls `adapters_for`, builds no applier, stages nothing, opens no database transaction and records
nothing, so it creates neither the database nor a state file nor a skills folder.

NATIVE CLAUDE (D-2 option 1, fail closed). After `ClaudeAdapter.apply` of a native install, update
or repair, `native_gate.verify_native` hashes the folder the registry names and the row stores that
path and hash. When the verdict is a refusal the failure is E_SECURITY_GATE (exit 3, later ops
halted) and the plugin is treated by what the op was:

- an INSTALL is rolled back by the matching native remove, run through `guard_destructive` (a
  registry that is unknown or unreadable skips the rollback and warns `W_REGISTRY_VERSION`); nothing
  is recorded;
- an UPDATE or REPAIR keeps the plugin (an uninstall would take away what the user had before),
  marks the stored row drifted and warns `W_UNSCANNED` that the registered copy is unverified.

An INSTALL never takes over a plugin: with a trusted registry (ok or absent) it fails with
E_TARGET_NOT_MANAGED `foreign_native_install`, before the publish and any CLI call, when Claude has
a plugin of that marketplace that no live row names. When it then fails in the CLI or the verify,
what it added to the registry, a dependency too, is uninstalled (`native_apply`). A dry run does
not run this check.

THE PUBLISHED FOLDER (lead-1). With `ctx.native_root` set, a native install, update or repair runs
under the publish lock (`native_apply`): the gated tree is published BEFORE the CLI call (a publish
that fails fails the op with no CLI call), the verify also gets `result.read_from`, `result.listed`
and the published folder, and the new copy is kept only once the op is recorded. Every other exit
restores the previous one. After a recorded native remove a plugin with no live native row left is
unpublished. A dry run publishes nothing.

`MemberCandidate.member_hashes` holds hashes without skill names, so no name-to-hash map is built
here: the recorder's own `native_skills` callback reads the verified folder (`row.target_path`).

The SKIPPED-GATE TRACE: an item whose token says the scan was skipped appends one event through
`ctx.skipped_gate(kind=, name=, origin=, folder_hash=, tier=, actor=)`, once per item and only after
the op that carried it was recorded (a failed record appends nothing). `install` does not import
`supplychain`: the caller passes a sink that builds `skipped_gate_event(**fields)` and appends it to
its ledger. A sink that raises fails that op with E_SECURITY_GATE `skip_not_recorded` (the row stays
recorded; PROPOSAL: a skipped gate without its trace is a security failure, so it halts the run).

`KeyboardInterrupt` and `SystemExit` are never swallowed: every op that finished was recorded before
the next one ran, so the rerun finds them as they were left.

EXECUTION runs the ops in plan order. `adapters_for(applier)` is called AFTER the preflight with the
`GatedDirectoryApplier` built from the context, and each op goes through the public
`adapter.apply(op)`; noop and skip ops are never handed to an adapter. Every op is independent: a
typed failure of one agent does not stop the others (the report then exits 4), except a security
failure (`apply_report.is_security_failure`), after which the remaining ops are reported as skipped
with the note `halted_after_security_failure`; the report keeps exit 3 or 1 (`ApplyReport`).

THE APPLY LOCK (S03 exec-1 and jail-6). Every op that changes something, folder or native, runs
under `<scope_root>/.yakiire/apply.lock`, record included, so a remove cannot slip in before the
record; publish.lock and install.lock are separate files, only ever taken inside it. A busy lock
fails that one op with `lock_busy`. With `options.require_live_row` (the updater) an update whose
row is gone fails with E_TARGET_NOT_MANAGED `removed_meanwhile` before anything is published or
written.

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
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.core.errors import ConfigError
from yakiire.core.ids import UlidGenerator
from yakiire.install import native_apply
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import RegisteredPlugin, RegistryRead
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
from yakiire.install.errors import InstallError, install_error, scrub_text
from yakiire.install.events import Actor
from yakiire.install.gate import UNSCANNED_WARNING
from yakiire.install.gate_plan import GATED_OPS, GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.native_gate import (
    REASON_REFUSED,
    VERIFIED_OPS,
    NativePolicy,
    NativeVerdict,
    verify_native,
)
from yakiire.install.op_rows import row_for, row_id_for
from yakiire.install.plan_model import InstallPlan, PlanWarning, op_key
from yakiire.install.reconcile import CLAUDE_DIR
from yakiire.install.registry_guard import guard_destructive
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledRow, OpResult, PlannedOp
from yakiire.install.skillstore.locks import acquire_lock
from yakiire.install.store import InstallRecorder, InstallStore, RecordOutcome
from yakiire.install.targets import refuse_poisoned


class SkippedGateSink(Protocol):
    """Appends the ledger event of an install whose scan was skipped (`--no-scan`, R-6).

    The fields are those of `supplychain.gate_skipped.skipped_gate_event`; the caller's sink builds
    that event and appends it, because `install` does not import `supplychain`.
    """

    def __call__(
        self,
        *,
        kind: str,
        name: str,
        origin: str,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
    ) -> object: ...


PASSIVE_OPS: Final = frozenset({"noop", "skip"})
APPLY_LOCK_REL: Final = ".yakiire/apply.lock"
APPLY_LOCK_TIMEOUT_S: Final = 30.0
REASON_REMOVED_MEANWHILE: Final = "removed_meanwhile"
REASON_SKIP_NOT_RECORDED: Final = "skip_not_recorded"
REASON_POISONED_TARGET: Final = "poisoned_target"
REASON_WITHDRAW_FAILED: Final = "withdraw_failed"
NOTE_HALTED: Final = "halted_after_security_failure"
NOTE_DRY_RUN: Final = "dry_run"
NOTE_ROLLED_BACK: Final = "native_rolled_back"
NOTE_ROLLBACK_SKIPPED: Final = "native_rollback_skipped"
NOTE_ROLLBACK_FAILED: Final = "native_rollback_failed"
NOTE_KEPT_UNVERIFIED: Final = "native_kept_unverified"
CODE_LOCAL_MODIFICATION: Final = "E_LOCAL_MODIFICATION"
CODE_NO_CODE: Final = "E_AGENT_CMD_FAILED"  # a failed result that names no code of its own


@dataclass(frozen=True, slots=True)
class ApplyOptions:
    """The flags of one apply run."""

    actor: Actor = "user"
    force: bool = False
    dry_run: bool = False
    native_policy: NativePolicy = "verify"
    require_live_row: bool = False  # an update of a removed item is refused (the updater)
    lock_timeout_s: float = APPLY_LOCK_TIMEOUT_S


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
    native_root: Path | None = None  # the published plugin folder (`native_source`)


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
    warnings: tuple[PlanWarning, ...] = ()


def apply_plan(
    plan: InstallPlan,
    adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]],
    db: sqlite3.Connection,
    *,
    ctx: ApplyContext,
) -> ApplyReport:
    """Apply `plan` op by op (see the module text); the preflight raises before any write."""
    checked = _preflight(plan, db, ctx)
    if ctx.options.dry_run:
        return ApplyReport(tuple(_would(op) for op in checked.ops), checked.warnings)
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
    changes = tuple(op for op in plan.ops if op.op in GATED_OPS)
    for op in changes:
        _require_evidence(op, ctx)
    if ctx.skipped_gate is None:
        _require_no_skipped_gate(changes, ctx)
    _require_native_ready(tuple(op for op in changes if op.mode == "native"), ctx)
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


def _require_native_ready(natives: tuple[PlannedOp, ...], ctx: ApplyContext) -> None:
    """A native change op needs the policy to allow it and a registry reader to verify its copy."""
    if not natives:
        return
    if ctx.options.native_policy == "refuse":
        op = natives[0]
        raise install_error(
            "E_SECURITY_GATE",
            f"{op.name}: native installs are refused by the run's policy: nothing was written",
            {"reason": REASON_REFUSED, "plugin": op.plugin or op.name, "item": _item_of(op)},
        )
    if ctx.registry_for is None:
        raise ValueError("a native install, update or repair needs ctx.registry_for to verify it")


def _would(op: PlannedOp) -> OpOutcome:
    """What a dry run reports for `op`: the plan's own noop and skip, `would_apply` otherwise."""
    result = OpResult(op, True, notes=(NOTE_DRY_RUN,))
    if op.op == "noop":
        return OpOutcome(op, "noop", result=result)
    if op.op == "skip":
        return OpOutcome(op, "skipped", result=result)
    return OpOutcome(op, "would_apply", result=result)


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
    warnings: list[PlanWarning] = []
    traced: frozenset[GateKey] = frozenset()
    refreshed = False
    halted = False
    for op in checked.ops:
        if halted:
            outcomes.append(_halted(op))
            continue
        step = _run_op(op, adapters, ctx, checked.folders)
        key = _untraced_key(step, ctx, traced)
        if key is not None:
            step = _trace_skipped_gate(step, key, ctx)
            traced = traced | {key}
        outcomes.append(step.outcome)
        event_ids.extend(step.event_ids)
        warnings.extend(step.warnings)
        refreshed = refreshed if step.refreshed is None else step.refreshed
        halted = _is_security_halt(step.outcome)
    return ApplyReport(tuple(outcomes), (*checked.warnings, *warnings), tuple(event_ids), refreshed)


def _untraced_key(step: _Step, ctx: ApplyContext, traced: frozenset[GateKey]) -> GateKey | None:
    """The key of an item that was just applied with a skipped scan and has no trace yet."""
    op = step.outcome.op
    if step.outcome.status != "applied" or op.op not in GATED_OPS or ctx.skipped_gate is None:
        return None
    key = key_of(op)
    return key if ctx.tokens[key].skipped_gate and key not in traced else None


def _trace_skipped_gate(step: _Step, key: GateKey, ctx: ApplyContext) -> _Step:
    """Append the skipped-gate event after the record; a failing sink fails that op."""
    sink = ctx.skipped_gate
    if sink is None:  # unreachable: _untraced_key returned a key only with a sink
        return step
    token = ctx.tokens[key]
    outcome = step.outcome
    try:
        sink(
            kind=key.kind,
            name=key.name,
            origin=key.marketplace,
            folder_hash=token.source_sha256,
            tier=token.candidate.tier,
            actor=ctx.options.actor,
        )
    except Exception as error:  # caller code (a ledger): the op is recorded, so fail it loudly
        failure = install_error(
            "E_SECURITY_GATE",
            f"{outcome.op.name} was installed but its skipped-gate event could not be written "
            f"({type(error).__name__})",
            {"reason": REASON_SKIP_NOT_RECORDED, "item": _item_of(outcome.op)},
        )
        failure.__cause__ = error
        failed = OpOutcome(
            outcome.op,
            "failed",
            result=outcome.result,
            error=failure,
            rows=outcome.rows,
            reload=outcome.reload,
        )
        return replace(step, outcome=failed)
    return step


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
    """One op; a changing one runs under the apply lock of its scope, record included."""
    if op.op in PASSIVE_OPS:
        return _passive(op, ctx)
    adapter = adapters[op.agent]
    try:
        lock = _take_apply_lock(op, ctx)
    except InstallError as error:
        if error.details.get("reason") != LOCK_BUSY:
            return _Step(OpOutcome(op, "failed", error=error))
        busy = OpResult(op, False, error_code=error.code, notes=(LOCK_BUSY,))
        return _failed_result(op, busy, ctx)
    with lock:
        gone = _removed_meanwhile(op, ctx)
        if gone is not None:
            return _Step(OpOutcome(op, "failed", error=gone))
        return _locked_op(op, adapter, ctx, folders)


def _take_apply_lock(op: PlannedOp, ctx: ApplyContext) -> AbstractContextManager[object]:
    """The held apply lock of the scope of `op`; a busy one is InstallError reason `lock_busy`.

    Roots without that scope take no lock: the applier refuses such an op itself.
    """
    try:
        scope_root = ctx.roots.scope_root(op.scope)
    except ConfigError:
        return nullcontext()
    jail = ctx.jail_for(op.scope, scope_root)
    return acquire_lock(jail, rel=APPLY_LOCK_REL, timeout_s=ctx.options.lock_timeout_s)


def _removed_meanwhile(op: PlannedOp, ctx: ApplyContext) -> InstallError | None:
    """The refusal of an update whose item has no live row any more (`require_live_row`), else
    None. Ask under the apply lock only."""
    if not ctx.options.require_live_row or op.op != "update":
        return None
    row = _existing_row(ctx.store, op)
    if row is not None and row.status != "removed":
        return None
    return install_error(
        "E_TARGET_NOT_MANAGED",
        f"{op.name} was removed after this update was planned: nothing was written",
        {"reason": REASON_REMOVED_MEANWHILE, "item": _item_of(op)},
    )


def _locked_op(
    op: PlannedOp, adapter: AgentAdapter, ctx: ApplyContext, folders: frozenset[Path]
) -> _Step:
    """The changing op itself; only `_run_op`, which holds the apply lock, calls it."""
    if op.mode == "native" and op.op in VERIFIED_OPS:
        return _published_native(op, adapter, ctx)
    step = _changed(op, adapter, ctx, folders)
    native_root = ctx.native_root if op.mode == "native" else None
    if native_root is None or op.op != "remove" or step.outcome.status != "applied":
        return step
    note = native_apply.unpublish_unused(native_root, op, ctx.store.installs)
    return step if note is None else _noted(step, note)


def _changed(
    op: PlannedOp,
    adapter: AgentAdapter,
    ctx: ApplyContext,
    folders: frozenset[Path],
    published: Path | None = None,
) -> _Step:
    """The adapter call of one op, then the verify (native) and the record."""
    try:
        _require_listed_folder(op, folders)
        if op.op == "remove" and ctx.before_remove is not None:
            _withdraw(op, ctx.before_remove)
        result = adapter.apply(op)
    except InstallError as error:
        return _Step(OpOutcome(op, "failed", error=error))
    if not result.ok:
        return _failed_result(op, result, ctx)
    if op.mode == "native" and op.op in VERIFIED_OPS:
        return _verified_native(op, result, adapter, ctx, published)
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


def _published_native(op: PlannedOp, adapter: AgentAdapter, ctx: ApplyContext) -> _Step:
    """A native install, update or repair: check, publish, CLI, verify, record, keep or restore.

    With `ctx.native_root` all of it runs under the publish lock, else nothing is published. Only
    an install is checked against the registry and cleared of what it added when it fails.
    """

    def check() -> RegistryRead | None:
        if op.op != "install":
            return None
        return native_apply.vetted_registry(op, _registry(ctx), ctx.store.installs())

    def change(published: Path | None, before: RegistryRead | None) -> _Step:
        step = _changed(op, adapter, ctx, frozenset(), published)
        if before is None or step.outcome.error is None:  # applied, or placed but not recorded
            return step
        added = native_apply.added_by(op, before, _registry(ctx))
        return _without_added(step, op, adapter, added)

    try:
        if ctx.native_root is None:
            return change(None, check())
        return native_apply.change_published(
            ctx.native_root,
            op,
            ctx.tokens[key_of(op)],
            check,
            change,
            lambda step: step.outcome.status == "applied",
            _noted,
        )
    except InstallError as error:
        return _Step(OpOutcome(op, "failed", error=error))


def _registry(ctx: ApplyContext) -> RegistryRead:
    if ctx.registry_for is None:  # unreachable: the preflight refused a native op without it
        raise ValueError("a native install, update or repair needs ctx.registry_for to verify it")
    return ctx.registry_for(ctx.roots)


def _noted(step: _Step, note: str) -> _Step:
    """`step` with one more note on its result (made when the op failed without one)."""
    result = step.outcome.result or OpResult(step.outcome.op, False)
    noted = replace(result, notes=(*result.notes, note))
    return replace(step, outcome=replace(step.outcome, result=noted))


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


def _rows_to_record(
    op: PlannedOp, result: OpResult, ctx: ApplyContext, verdict: NativeVerdict | None
) -> tuple[InstalledRow, ...]:
    existing = _existing_row(ctx.store, op)
    if op.op == "remove":
        return () if existing is None else (existing,)
    token = ctx.tokens[key_of(op)]
    row = row_for(
        op,
        result,
        source_sha256=token.source_sha256,
        installed_sha256=result.installed_sha256 if verdict is None else verdict.installed_sha256,
        target_path=_derived_target(op, ctx.roots) if verdict is None else verdict.install_path,
        row_id=row_id_for(existing, "" if existing is not None else ctx.ids.new()),
        existing=existing,
    )
    return (row,)


def _applied(
    op: PlannedOp,
    result: OpResult,
    adapter: AgentAdapter,
    ctx: ApplyContext,
    verdict: NativeVerdict | None = None,
) -> _Step:
    try:
        rows = _rows_to_record(op, result, ctx, verdict)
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
    return _drifted(failed, result, op, ctx)


def _drifted(failed: OpOutcome, result: OpResult, op: PlannedOp, ctx: ApplyContext) -> _Step:
    """`failed` plus the stored row marked drifted (when there is one and the database allows)."""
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


# --- native Claude: verify the registered copy -------------------------------------------------


def _verified_native(
    op: PlannedOp,
    result: OpResult,
    adapter: AgentAdapter,
    ctx: ApplyContext,
    published: Path | None,
) -> _Step:
    """Hash the folder that runs after the CLI; record it, or fail closed (D-2, lead-1).

    With a `published` folder the plugin list is heard too (`read_from`, `listed`). Without one
    (no `ctx.native_root`) only the folder the registry names is checked.
    """
    registry = _registry(ctx)
    try:
        verdict = verify_native(
            op,
            ctx.tokens[key_of(op)],
            registry,
            policy=ctx.options.native_policy,
            read_from=None if published is None else result.read_from,
            listed=None if published is None else result.listed,
            published=published,
        )
    except InstallError as error:
        if op.op == "install":
            return _rolled_back(op, adapter, error, registry)
        return _kept_unverified(op, result, error, ctx)
    return _applied(op, result, adapter, ctx, verdict)


def _unverified_warning(op: PlannedOp, error: InstallError) -> PlanWarning:
    reason = error.details.get("reason", "unknown")
    item = scrub_text(f"{op.plugin or op.name}@{op.marketplace}")
    return PlanWarning(
        UNSCANNED_WARNING,
        op.agent,
        item,
        scrub_text(f"the registered copy is unverified ({reason})"),
    )


def _rolled_back(
    op: PlannedOp, adapter: AgentAdapter, error: InstallError, registry: RegistryRead
) -> _Step:
    """A failed INSTALL is undone by the matching remove; nothing is recorded."""
    removal = replace(
        op,
        op="remove",
        source_sha256=None,
        installed_sha256=None,
        notes=(*op.notes, NOTE_ROLLED_BACK),
    )
    (guarded,), warnings = guard_destructive((removal,), registry)
    note = _uninstall(guarded, adapter) if guarded.op == "remove" else NOTE_ROLLBACK_SKIPPED
    remains = (_unverified_warning(op, error),) if note != NOTE_ROLLED_BACK else ()
    result = OpResult(op, False, error_code=error.code, notes=(error.message, note))
    return _Step(
        OpOutcome(op, "failed", result=result, error=error), warnings=(*warnings, *remains)
    )


def _without_added(
    step: _Step, op: PlannedOp, adapter: AgentAdapter, added: tuple[RegisteredPlugin, ...]
) -> _Step:
    """`step` once the plugins its failed install added are uninstalled (S03 gate-2)."""
    for entry in added:
        removal = replace(
            op,
            op="remove",
            name=entry.plugin,
            plugin=entry.plugin,
            source_sha256=None,
            installed_sha256=None,
        )
        note = _uninstall(removal, adapter)
        step = _noted(step, f"{note}:{entry.plugin}")
        if note != NOTE_ROLLED_BACK:
            left = PlanWarning(
                UNSCANNED_WARNING,
                op.agent,
                scrub_text(entry.key),
                f"the failed install added it: run `claude plugin uninstall "
                f"{scrub_text(entry.key)} -s {entry.scope}`",
            )
            step = replace(step, warnings=(*step.warnings, left))
    return step


def _uninstall(removal: PlannedOp, adapter: AgentAdapter) -> str:
    try:
        undone = adapter.apply(removal)
    except InstallError:
        return NOTE_ROLLBACK_FAILED
    return NOTE_ROLLED_BACK if undone.ok else NOTE_ROLLBACK_FAILED


def _kept_unverified(
    op: PlannedOp, result: OpResult, error: InstallError, ctx: ApplyContext
) -> _Step:
    """A failed UPDATE or REPAIR keeps the plugin, marks the row drifted and warns."""
    kept = replace(
        result, ok=False, error_code=error.code, notes=(*result.notes, NOTE_KEPT_UNVERIFIED)
    )
    step = _drifted(OpOutcome(op, "failed", result=kept, error=error), kept, op, ctx)
    return replace(step, warnings=(*step.warnings, _unverified_warning(op, error)))
