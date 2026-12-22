"""The updater of a sync: plan a reconcile per recorded scope root and apply its updates (W10-U9b).

`ReconcileUpdates` implements `UpdateBridge` over the W8 lanes (`reconcile.plan_reconcile`,
`gate_plan.gate_plan`, `apply.apply_plan`). After a sync it does, for each scope root that holds a
row of THIS marketplace (`updates.scopes_of`), in this order:

1. the effective configuration of that scope (`load_config`, the W8 config path) and one plan,
   `plan(cfg, catalog, hosts, state, PlanOptions(prune=False, force=False), decisions, roots=...)`;
   the arm decisions of the feed ride in the planner's `arms`, so a candidate arm plans from the
   candidate tree and keeps its `experiment:<exp_id>:candidate` note;
2. `updates.update_ops_only`: only `update` ops of this marketplace in this scope root go on;
   an install, a repair, a remove, a noop, another marketplace and any other scope root never do;
3. the gate, one `gate_plan` call per gate key (one skill folder, whatever the agents): a key the
   gate refuses (a deny, an `ask` that a run which cannot ask has no answer for, a planned hash that
   is not the hash the gate scanned) drops ITS ops only and is reported; the other keys go on. The
   gate is the one the caller injected; the bridge has no asker, so an `ask` is a refusal;
4. one `apply_plan` call with the tokens of the passed keys. The context comes from the injected
   `apply_context(scope_root)`; the bridge replaces its `tokens` and forces `options.force` off.

Nothing here prunes, forces, installs, repairs or removes, and nothing runs a reload hint: the
hints of the ops that landed are returned for the caller to show (an op that landed and then failed,
for example on its skipped-gate event, still needs its reload, so a failed outcome that carries a
hint keeps it). A refusal or a failed op is never an exception: it is a code in `ApplyOutcome`. That
holds for each step of one scope root (its config, its plan, its gate, its context, its apply): the
code goes to `errors`, the roots before and after it still run, and what the earlier roots applied
is kept. The failed op of a candidate arm that the feed decided goes to `failures[exp_id]` (through
`updates.failure_map`), any other failure to `errors`; a failure that has a reason and no code
(`record_failed`) is reported with `CODE_NO_CODE`. An error that is not an `InstallError` is not
caught.

Known limit of this wave (documented in `gate_plan`): a candidate op carries the candidate hash and
the gate scans the release tree of the catalog, so `gate_plan` refuses it with `plan_gate_mismatch`
until the experiment-aware gate (plan step 22, CT-08) exists. The candidate is then reported in
`failures` and the release stays installed; no candidate tree is ever applied without a token.
"""

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.arms import ArmDecision
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.apply import CODE_NO_CODE, ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport, OpOutcome
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.gate import InstallGate
from yakiire.install.gate_plan import GateKey, gate_plan, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import InstallPlan
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    InstalledState,
    PlannedOp,
    PlanOptions,
    ReloadHint,
)
from yakiire.install.store import InstallStore
from yakiire.install.sync.bridge import ApplyOutcome, require_marketplace
from yakiire.install.sync.updates import failure_map, scopes_of, update_ops_only

__all__ = ["UPDATE_PLAN_OPTIONS", "ReconcileUpdates"]

# An update sync never prunes and never forces: this is the one place that says so.
UPDATE_PLAN_OPTIONS: Final = PlanOptions(prune=False, force=False)
APPLIED: Final = "applied"
FAILED: Final = "failed"


@dataclass(frozen=True, slots=True)
class _Part:
    """What one scope root produced; `_join` folds the parts into the `ApplyOutcome`."""

    items_updated: int = 0
    hints: tuple[ReloadHint, ...] = ()
    failures: Mapping[str, str] = field(default_factory=dict)
    errors: tuple[str, ...] = ()


def _join(parts: Sequence[_Part]) -> ApplyOutcome:
    failures: dict[str, str] = {}
    for part in parts:
        for exp_id, code in part.failures.items():
            failures.setdefault(exp_id, code)
    return ApplyOutcome(
        items_updated=sum(part.items_updated for part in parts),
        hints=tuple(dict.fromkeys(hint for part in parts for hint in part.hints)),
        failures=MappingProxyType(failures),
        errors=tuple(dict.fromkeys(code for part in parts for code in part.errors)),
    )


def _code_of(outcome: OpOutcome) -> str:
    return outcome.error.code if outcome.error is not None else CODE_NO_CODE


def _sorted_failures(
    outcomes: Sequence[OpOutcome], decisions: Mapping[str, ArmDecision]
) -> tuple[Mapping[str, str], tuple[str, ...]]:
    """The failed outcomes as (`{exp_id: code}` of the decided candidates, codes of the rest)."""
    failures: dict[str, str] = {}
    errors: list[str] = []
    for outcome in outcomes:
        if outcome.status != FAILED:
            continue
        named = failure_map(ApplyReport((outcome,)), decisions)
        if not named:
            errors.append(_code_of(outcome))
        for exp_id, code in named.items():
            failures.setdefault(exp_id, code)
    return MappingProxyType(failures), tuple(errors)


def _hints_of(report: ApplyReport) -> tuple[ReloadHint, ...]:
    """The reload hints of the ops that were written: `apply_plan` sets `reload` only on an op that
    landed, and keeps it when that op then fails (its skipped-gate event could not be written)."""
    return tuple(outcome.reload for outcome in report.outcomes if outcome.reload is not None)


def _failed(ops: Sequence[PlannedOp], error: InstallError) -> tuple[OpOutcome, ...]:
    return tuple(OpOutcome(op, FAILED, error=error) for op in ops)


class ReconcileUpdates:
    """The `UpdateBridge` of the installer (see the module text for the order and the limits).

    `gate`, `adapters_for` and `db` are the seams of `gate_plan` and `apply_plan` that the
    published signature leaves open (PROPOSAL, recorded in the notes of the unit): the same three
    values `add_skill.InstallDeps` carries. `apply_context(scope_root)` builds the context of one
    scope root around EMPTY tokens; the bridge puts in the tokens its own gate issued.
    """

    def __init__(
        self,
        *,
        store: InstallStore,
        roots: Roots,
        hosts: Callable[[], Mapping[AgentId, AgentDetection]],
        load_config: Callable[[Path], EffectiveConfig],
        apply_context: Callable[[Path], ApplyContext],
        gate: InstallGate,
        adapters_for: Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]],
        db: sqlite3.Connection,
        plan: Callable[..., InstallPlan] = plan_reconcile,
        apply: Callable[..., ApplyReport] = apply_plan,
    ) -> None:
        self._store = store
        self._roots = roots
        self._hosts = hosts
        self._load_config = load_config
        self._apply_context = apply_context
        self._gate = gate
        self._adapters_for = adapters_for
        self._db = db
        self._plan = plan
        self._apply = apply

    def apply_updates(
        self,
        name: str,
        catalog: Catalog,
        release_dir: Path,
        decisions: Mapping[str, ArmDecision],
    ) -> ApplyOutcome:
        """Apply the updates of `catalog` (the CAPPED catalog of this release) in every recorded
        scope root of its marketplace; `release_dir` is already inside `catalog`'s paths."""
        require_marketplace(name, catalog)
        rows = self._store.installs(include_removed=False)
        state = InstalledState(rows)
        hosts = self._hosts()
        parts = [
            self._update_scope(scope_root, catalog, decisions, state, hosts)
            for scope_root in scopes_of(rows, name)
        ]
        return _join(parts)

    def _update_scope(
        self,
        scope_root: Path,
        catalog: Catalog,
        decisions: Mapping[str, ArmDecision],
        state: InstalledState,
        hosts: Mapping[AgentId, AgentDetection],
    ) -> _Part:
        try:
            plan = self._plan(
                self._load_config(scope_root),
                catalog,
                hosts,
                state,
                UPDATE_PLAN_OPTIONS,
                decisions,
                roots=self._roots,
            )
        except InstallError as error:  # a config or plan refusal of THIS root only
            return _Part(errors=(error.code,))
        updates = update_ops_only(plan, catalog.name, (scope_root,))
        tokens, refused = self._gated(updates, catalog)
        passed = tuple(op for op in updates.ops if key_of(op) in tokens)
        report = ApplyReport()
        if passed:
            report, refused = self._applied(scope_root, updates, passed, tokens, refused)
        failures, errors = _sorted_failures((*refused, *report.outcomes), decisions)
        return _Part(
            items_updated=sum(1 for o in report.outcomes if o.status == APPLIED),
            hints=_hints_of(report),
            failures=failures,
            errors=errors,
        )

    def _gated(
        self, updates: InstallPlan, catalog: Catalog
    ) -> tuple[dict[GateKey, GateToken], tuple[OpOutcome, ...]]:
        """One `gate_plan` call per gate key: the tokens of the keys that passed and one failed
        outcome for each op of a key that was refused (a refusal is a report, never a raise)."""
        by_key: dict[GateKey, list[PlannedOp]] = {}
        for op in updates.ops:
            by_key.setdefault(key_of(op), []).append(op)
        tokens: dict[GateKey, GateToken] = {}
        refused: list[OpOutcome] = []
        for ops in by_key.values():
            try:
                tokens.update(gate_plan(replace(updates, ops=tuple(ops)), catalog, self._gate))
            except InstallError as error:
                refused.extend(_failed(ops, error))
        return {key: tokens[key] for key in by_key if key in tokens}, tuple(refused)

    def _applied(
        self,
        scope_root: Path,
        updates: InstallPlan,
        passed: tuple[PlannedOp, ...],
        tokens: Mapping[GateKey, GateToken],
        refused: tuple[OpOutcome, ...],
    ) -> tuple[ApplyReport, tuple[OpOutcome, ...]]:
        """One `apply_plan` call for the passed ops; a refusal of the context or of the apply
        preflight fails those ops."""
        try:
            base = self._apply_context(scope_root)
            ctx = replace(
                base,
                tokens=MappingProxyType(dict(tokens)),
                options=replace(base.options, force=False),
            )
            report = self._apply(
                replace(updates, ops=passed), self._adapters_for, self._db, ctx=ctx
            )
        except InstallError as error:
            return ApplyReport(), (*refused, *_failed(passed, error))
        return report, refused
