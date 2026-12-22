"""The updater of a sync: plan a reconcile per recorded scope root and apply its updates (W10-U9b).

`ReconcileUpdates` implements `UpdateBridge` over the W8 lanes (`reconcile.plan_reconcile`,
`gate_plan.gate_plan`, `apply.apply_plan`). After a sync it does, for each scope root that holds a
row of THIS marketplace (`updates.scopes_of`), in this order:

1. the effective configuration of that scope (`load_config`, the W8 config path) and one plan,
   `plan(cfg, catalog, hosts, state, PlanOptions(prune=False, force=False), decisions, roots=...)`
   with the roots OF THAT SCOPE ROOT (`_roots_for`: the run's roots for the home, the same roots
   with `project` set to the recorded root for any other root; the planner and the apply
   context get the same value, because the apply refuses an op whose root is not the root of
   its scope);
   the arm decisions of the feed ride in the planner's `arms`, so a candidate arm plans from the
   candidate tree and keeps its `experiment:<exp_id>:candidate` note;
2. `updates.update_ops_only`: only `update` ops of this marketplace in this scope root go on;
   an install, a repair, a remove, a noop, another marketplace and any other scope root never do;
   then `_without_pinned`: an item whose request pins a version other than the one the release
   carries is NOT updated (the pin is the owner's say, an unattended sync never overrides it):
   its ops are dropped and reported with `E_VERSION_CONFLICT`, the other items go on;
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
holds for each step of one scope root (its roots, its config, its plan, its gate, its context, its
apply): the code goes to `errors`, the roots before and after it still run, and what the earlier
roots applied is kept. A `ConfigError` (a root that is not absolute, a missing project root, a
config the loader cannot use) is reported as `E_CONFIG_PARSE`, the closest code that exists. The
failed op of a candidate arm that the feed decided goes to `failures[exp_id]` (through
`updates.failure_map`), any other failure to `errors`; a failure that has a reason and no code
(`record_failed`) is reported with `CODE_NO_CODE`. An error that is neither an `InstallError` nor a
`ConfigError` is not caught.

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
from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.apply import CODE_NO_CODE, ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport, OpOutcome
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError, install_error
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
# A `ConfigError` has no code of its own: this is the closest existing one (no row adds a new
# code in this wave).
CODE_CONFIG: Final = "E_CONFIG_PARSE"
# An item pinned to a version the release does not carry: the code the layer merge uses for a
# version that cannot be satisfied.
CODE_PIN: Final = "E_VERSION_CONFLICT"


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


def _typed(error: InstallError | ConfigError) -> InstallError:
    """`error` itself, or the typed error a `ConfigError` is reported as (its text is dropped)."""
    if isinstance(error, InstallError):
        return error
    return install_error(CODE_CONFIG, "the scope root could not be planned", {"reason": "config"})


@dataclass(frozen=True, slots=True)
class _Scope:
    """One recorded scope root and the roots it is planned AND applied with."""

    root: Path
    roots: Roots


def _roots_for(roots: Roots, scope_root: Path) -> Roots:
    """The roots of one recorded scope root: the run's roots for the home (the user scope), the
    same roots with `project` set to the recorded root for any other root. Without this a project
    root other than the run's (or any root when the run has no project) gets no update planned."""
    if scope_root == roots.home:
        return roots
    return replace(roots, project=scope_root)


def _release_version_of(op: PlannedOp, catalog: Catalog) -> str | None:
    """The version the release gives the plugin that carries the item `op` is about."""
    plugin_name = op.plugin
    if plugin_name is None and op.skill is not None:
        named = catalog.skills_named(op.skill)
        plugin_name = named[0].plugin if named else None
    plugin = None if plugin_name is None else catalog.plugin(plugin_name)
    return None if plugin is None else plugin.version


def _pin_refusal(op: PlannedOp, release_version: str | None) -> InstallError:
    shown = "no version" if release_version is None else printable(release_version)
    return install_error(
        CODE_PIN,
        f"{op.kind} {printable(op.name)!r} is pinned to {printable(op.version or '')} "
        f"and the release carries {shown}",
        {"reason": "pin_differs_from_release"},
    )


def _without_pinned(
    updates: InstallPlan, catalog: Catalog
) -> tuple[InstallPlan, tuple[OpOutcome, ...]]:
    """`updates` without the ops of an item pinned to a version the release does not carry, and a
    failed outcome for each dropped op. The planner puts the request's pin in `op.version` (and
    the release's version when there is none), so a version that differs from the release's IS a
    pin, and the op would put the newer release's content under the pinned version."""
    kept: list[PlannedOp] = []
    refused: list[OpOutcome] = []
    for op in updates.ops:
        release_version = _release_version_of(op, catalog)
        if op.version is None or op.version == release_version:
            kept.append(op)
        else:
            refused.extend(_failed((op,), _pin_refusal(op, release_version)))
    return replace(updates, ops=tuple(kept)), tuple(refused)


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
            scope = _Scope(scope_root, _roots_for(self._roots, scope_root))
            plan = self._plan(
                self._load_config(scope_root),
                catalog,
                hosts,
                state,
                UPDATE_PLAN_OPTIONS,
                decisions,
                roots=scope.roots,
            )
        except (InstallError, ConfigError) as error:  # a roots, config or plan refusal of THIS root
            return _Part(errors=(_typed(error).code,))
        updates, pinned = _without_pinned(
            update_ops_only(plan, catalog.name, (scope_root,)), catalog
        )
        tokens, refused = self._gated(updates, catalog)
        passed = tuple(op for op in updates.ops if key_of(op) in tokens)
        report = ApplyReport()
        if passed:
            report, refused = self._applied(scope, updates, passed, tokens, refused)
        failures, errors = _sorted_failures((*pinned, *refused, *report.outcomes), decisions)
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
        scope: _Scope,
        updates: InstallPlan,
        passed: tuple[PlannedOp, ...],
        tokens: Mapping[GateKey, GateToken],
        refused: tuple[OpOutcome, ...],
    ) -> tuple[ApplyReport, tuple[OpOutcome, ...]]:
        """One `apply_plan` call for the passed ops; a refusal of the context or of the apply
        preflight fails those ops."""
        try:
            base = self._apply_context(scope.root)
            ctx = replace(
                base,
                roots=scope.roots,
                tokens=MappingProxyType(dict(tokens)),
                options=replace(base.options, force=False),
            )
            report = self._apply(
                replace(updates, ops=passed), self._adapters_for, self._db, ctx=ctx
            )
        except (InstallError, ConfigError) as error:
            return ApplyReport(), (*refused, *_failed(passed, _typed(error)))
        return report, refused
