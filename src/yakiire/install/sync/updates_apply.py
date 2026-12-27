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
   then `_without_pinned`, which fails closed: the pin is the owner's say and an unattended sync
   never overrides it. The pins are read from the EFFECTIVE config of the scope root, never from
   the ops (the plugin op that provides a pinned skill carries the release's version, the pin sits
   on the skill request). An op goes on only when no item it writes is pinned to a version other
   than the one the release carries; every other op is dropped and reported with
   `E_VERSION_CONFLICT`, and the ops that remain go on. The items an op writes are its plugin, its
   skill, the plugin the catalog gives that skill (a pinned plugin holds back its skill ops even
   when it has no op in this run), every skill of a native install and the folders it targets.
   An op that writes the same (scope root, skill folder) as a dropped op is dropped too, whatever
   it is about (agents that share `.agents/skills` share its folders), until no more are dropped.
   A native install is dropped while the scope root pins a skill that its plugin does not provide
   in the new catalog: the skill set of the installed plugin is unknown, so it may still carry a
   skill that moved to another plugin or left the catalog;
3. the gate, one `gate_plan` call per gate key (one skill folder, whatever the agents): a key the
   gate refuses (a deny, an `ask` that a run which cannot ask has no answer for, a planned hash that
   is not the hash the gate scanned) drops ITS ops only and is reported; the other keys go on. The
   gate is the one the caller injected; the bridge has no asker, so an `ask` is a refusal;
4. one `apply_plan` call with the tokens of the passed keys. The context comes from the injected
   `apply_context(scope_root)`; the bridge replaces its `tokens`, forces `options.force` off and
   sets `options.require_live_row`: the rows were read before the plan and the scan, so an item
   the user removed since then is not updated (and so not brought back), it is reported with
   `E_TARGET_NOT_MANAGED`.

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

Known limit of the in-flight checks: a remove that lands during a run is seen, a pin ADDED during
a run is not (the pins are read when the scope root is planned); the next sync honours it.

Known limits of the pin check (the design of this check is closed; later findings are listed here):
it holds back more than it must, never less. A pinned skill holds back every native install of its
scope root that does not provide the skill, a skill name that two plugins ship ties an op to both
plugins, and folders are compared by name and not by the target path of each agent. It reads only
the effective config of ONE scope root and the new catalog: the pins of another scope root, and
what the installed copy of a native plugin really carries, are not seen. A held-back update is
reported again on every sync until the owner changes the pin; nothing here lifts it.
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
    ItemKind,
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


# One plugin or skill: (kind, name).
_ItemKey = tuple[ItemKind, str]


@dataclass(frozen=True, slots=True)
class _Pin:
    """A version the owner pinned one item to."""

    item: _ItemKey
    version: str


def _pins_of(cfg: EffectiveConfig) -> Mapping[_ItemKey, tuple[str, ...]]:
    """Every version a request of the EFFECTIVE config of one scope root pins, by item. The pins
    come from the config and never from the ops: a plugin op that provides a pinned skill carries
    the release's version, the pin sits on the skill request."""
    found: dict[_ItemKey, list[str]] = {}
    for request in (*cfg.plugins, *cfg.skills):
        if request.version is not None:
            found.setdefault((request.kind, request.name), []).append(request.version)
    return {item: tuple(dict.fromkeys(versions)) for item, versions in found.items()}


# One skill folder of one scope root: (scope root, folder name). The shared `.agents/skills` store
# and the `.claude/skills` link of a skill are one folder, so the name is what is compared.
_Folder = tuple[Path, str]


@dataclass(frozen=True, slots=True)
class _Cause:
    """Why an op is held back: the pin and the version the release carries."""

    pin: _Pin
    release_version: str | None


def _carries_whole_plugin(op: PlannedOp) -> bool:
    """A plugin op without a skill (a native install) carries every skill of its plugin."""
    return op.kind == "plugin" and op.skill is None


def _skill_of(op: PlannedOp) -> str | None:
    """The skill an op is about: its `skill`, or its own name for a bare skill op."""
    if op.skill is not None:
        return op.skill
    return op.name if op.kind == "skill" else None


def _items_written_by(op: PlannedOp, catalog: Catalog) -> tuple[_ItemKey, ...]:
    """The items whose content `op` writes: its plugin, its skill, the plugin(s) the catalog gives
    that skill (a skill op writes content of its parent, so the pin of a parent plugin holds it
    back even when that plugin has no op in this run), every skill of a native plugin install (it
    carries the whole plugin) and the skill folders it targets."""
    items: list[_ItemKey] = []
    if op.kind == "plugin":
        plugin_name = op.plugin or op.name
        items.append(("plugin", plugin_name))
        if _carries_whole_plugin(op):
            plugin = catalog.plugin(plugin_name)
            items.extend(
                ("skill", skill.name) for skill in (() if plugin is None else plugin.skills)
            )
    skill_name = _skill_of(op)
    if skill_name is not None:
        items.append(("skill", skill_name))
        items.extend(("plugin", parent.plugin) for parent in catalog.skills_named(skill_name))
    items.extend(("skill", target.name) for target in op.targets)
    return tuple(dict.fromkeys(items))


def _unprovided_pin(
    op: PlannedOp, catalog: Catalog, pins: Mapping[_ItemKey, tuple[str, ...]]
) -> tuple[_Pin, str | None] | None:
    """For a native install: the first pin on a skill that the plugin does not provide in this
    catalog, with the version the release gives the plugin that does (None when none does). The
    skill set of the INSTALLED plugin is unknown, so the install may still carry that skill (it
    moved to another plugin or left the catalog) and the update could change it under its pin."""
    if not _carries_whole_plugin(op):
        return None
    own = op.plugin or op.name
    for (kind, name), versions in pins.items():
        parents = catalog.skills_named(name)
        if kind != "skill" or any(parent.plugin == own for parent in parents):
            continue
        provider = catalog.plugin(parents[0].plugin) if parents else None
        return _Pin((kind, name), versions[0]), None if provider is None else provider.version
    return None


def _covering_pin(
    op: PlannedOp, catalog: Catalog, pins: Mapping[_ItemKey, tuple[str, ...]]
) -> tuple[_Pin, str | None] | None:
    """The first pin that differs from the release among the items `op` writes (with the version
    the release carries), the first pin of a skill that a native install may still carry, or the
    version `op` itself claims when that differs; None for no pin."""
    release_version = _release_version_of(op, catalog)
    for item in _items_written_by(op, catalog):
        for version in pins.get(item, ()):
            if version != release_version:
                return _Pin(item, version), release_version
    moved = _unprovided_pin(op, catalog, pins)
    if moved is not None:
        return moved
    if op.version is not None and op.version != release_version:
        return _Pin((op.kind, op.name), op.version), release_version
    return None


def _pin_refusal(op: PlannedOp, pin: _Pin, release_version: str | None) -> InstallError:
    kind, name = pin.item
    shown = "no version" if release_version is None else printable(release_version)
    return install_error(
        CODE_PIN,
        f"{kind} {printable(name)!r} is pinned to {printable(pin.version)} and the release "
        f"carries {shown}; updating {op.kind} {printable(op.name)!r} would change it",
        {"reason": "pin_differs_from_release"},
    )


def _folder_refusal(op: PlannedOp, cause: _Cause) -> InstallError:
    kind, name = cause.pin.item
    return install_error(
        CODE_PIN,
        f"{op.kind} {printable(op.name)!r} writes a skill folder that an update held back for the "
        f"pin of {kind} {printable(name)!r} also writes",
        {"reason": "shares_folder_with_pinned"},
    )


def _folders_of(op: PlannedOp) -> frozenset[_Folder]:
    return frozenset((op.scope_root, target.name) for target in op.targets)


def _cause_of(op: PlannedOp, known: Mapping[_Folder, _Cause]) -> _Cause | None:
    """The cause of the first folder of `op` that a held-back op writes, else None."""
    return next((known[folder] for folder in sorted(_folders_of(op)) if folder in known), None)


def _first_sharing(
    live: Sequence[PlannedOp], known: Mapping[_Folder, _Cause]
) -> tuple[PlannedOp, _Cause] | None:
    for op in live:
        cause = _cause_of(op, known)
        if cause is not None:
            return op, cause
    return None


def _hold_shared_folders(
    kept: Sequence[PlannedOp], causes: Mapping[_Folder, _Cause]
) -> tuple[tuple[PlannedOp, ...], tuple[OpOutcome, ...]]:
    """The ops of `kept` that share no folder with a held-back op, and a failed outcome for each
    op held back for sharing one. An op held back for a folder holds its other folders too, so the
    check runs again until no more ops are held, whatever the order of the ops."""
    live = list(kept)
    known = dict(causes)
    held: list[OpOutcome] = []
    while (hit := _first_sharing(live, known)) is not None:
        op, cause = hit
        live = [other for other in live if other is not op]
        held.extend(_failed((op,), _folder_refusal(op, cause)))
        for folder in _folders_of(op):
            known.setdefault(folder, cause)
    return tuple(live), tuple(held)


def _without_pinned(
    updates: InstallPlan, catalog: Catalog, pins: Mapping[_ItemKey, tuple[str, ...]]
) -> tuple[InstallPlan, tuple[OpOutcome, ...]]:
    """`updates` without the ops that the pins hold back, and a failed outcome for each dropped op.
    An op is dropped when it writes an item pinned to a version the release does not carry (such
    an op would put the newer release's content under the pinned version), when a native install
    may still carry a pinned skill that its plugin no longer provides, and when it writes a skill
    folder that a dropped op writes (agents share `.agents/skills`)."""
    kept: list[PlannedOp] = []
    refused: list[OpOutcome] = []
    causes: dict[_Folder, _Cause] = {}
    for op in updates.ops:
        found = _covering_pin(op, catalog, pins)
        if found is None:
            kept.append(op)
            continue
        refused.extend(_failed((op,), _pin_refusal(op, *found)))
        for folder in _folders_of(op):
            causes.setdefault(folder, _Cause(*found))
    live, shared = _hold_shared_folders(kept, causes)
    return replace(updates, ops=live), (*refused, *shared)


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
            cfg = self._load_config(scope_root)
            plan = self._plan(
                cfg,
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
            update_ops_only(plan, catalog.name, (scope_root,)), catalog, _pins_of(cfg)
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
                options=replace(base.options, force=False, require_live_row=True),
            )
            report = self._apply(
                replace(updates, ops=passed), self._adapters_for, self._db, ctx=ctx
            )
        except (InstallError, ConfigError) as error:
            return ApplyReport(), (*refused, *_failed(passed, _typed(error)))
        return report, refused
