"""run_items: plan, gate and apply exactly what a command asked for (W9-U4).

Library code over the W8 public API (`plan_reconcile`, `gate_plan`, `apply_plan`, `prune_items`,
`frozen.verify_frozen`, `InstallDeps`, `InstallResult`). Nothing here reads the process
environment, the home folder or a catalog file, and no module of this file is registered in the
root CLI. SKILLS NEVER GO THROUGH THIS MODULE: every skill request uses `add_skill.add_skill`, so
the item filter, the unknown-skill check, the marketplace check, the name check and the approval
hash exist once. No function here calls `candidate_of`, `skill_item` or `plugin_item`.

`install_plugin` is a request for ONE plugin. The checks run in this order and each failure is
typed and raised before the planner runs (`E_UNKNOWN_PLUGIN`, details `reason`):

1. the name is a layer name (`layer_schema.LAYER_NAME_RE`, reason `bad_name`);
2. a `marketplace` that is set and is not the configured one (the catalog loader is not called);
3. the catalog holds the plugin;
4. a `==VERSION` pin has the shape of a layer pin (`layer_schema.VERSION_RE`, reason
   `bad_version`);
5. a well-formed pin equals the version the catalog carries for the plugin (`E_VERSION_CONFLICT`,
   reason `pin_differs`, `require_pin_matches`). The planner records the requested version in
   the row, so a pin that differs would record a version the content does not carry; it is
   refused before the planner runs, for a dry run too. PROPOSAL: the spec text (`version = pin
   or entry.version`) does not compare a pin with the catalog; refusing is the smaller choice.
6. the same comparison for a pin that a LAYER declares for this plugin and agent
   (`require_layer_pins`): the layers' own row of the plugin is the one that is applied, and it
   records the layer's pin. A layer pin of another plugin or of another agent is not this
   request's and is not looked at;
7. once the item plan is built (below), the same comparison for every plugin row that will be
   applied (`require_planned_pins`), before the dry-run return and before the gate. A plugin
   installs the plugins it depends on, and a layer that declares a dependency supplies its row
   with the layer's pin, so a pin on a dependency that the catalog does not carry is refused
   here (`E_VERSION_CONFLICT`, naming the dependency) with nothing written. The check reads the
   rows of the plan, not the names of the request, so it covers a dependency of a dependency.

Then the request is planned ALONE (a config of this one request: no other item of the base config
is planned, hashed, gated or applied) and the plan is reduced to the requested scope and agent.
A plugin has ONE entry per name in the planner (the first declaration wins), so a layer that
declares the same plugin would hide a manual request for another scope or agent. The layers' own
plugin entries are therefore planned apart, and a requested row that a layer declares too
(the same `op_key`) is taken from the layers' plan with its layer references, never relabelled and
never duplicated by `manual`, so the row stays prunable when the layer drops it. Every other
requested row is declared by `manual`, the one value the prune step spares (PROPOSAL, as for
skills). The plugins a plugin depends on are part of the request (PROPOSAL: the planner installs
them before the plugin; leaving them out would install a plugin without what it needs) and are
gated and applied with it.

`reconcile_config` is the request that IS the whole effective config (`yakiire install` with no
REF). Before anything is planned, every plugin pin of the layers that concerns the run (all of
them, or those that name `only_agent`) is compared with the catalog as a REF pin is
(`require_layer_pins`, `E_VERSION_CONFLICT`). `dry_run` plans only. `frozen` verifies the plan
against `lock.json` and `skills.lock` before the gate, so a mismatch is `E_FROZEN_MISMATCH`
(exit 5) with nothing written. `only_agent`
drops the ops and warnings of every other agent before the gate and before the apply. `prune`
applies the additions, then `prune_items`, which plans its own removals and withdraws each approval
first; it is skipped when an addition failed. The gate ALWAYS runs: `gate_plan` is called with the
asker and the override of the `GateChoice` and nothing bypasses it (`no_scan` is a plan option and
an override asker, never a skip).

LIMITS of `prune_items` (a W8 file with no owner row here): it plans with the default mode and for
every agent, so `prune` combined with a mode other than `auto` is refused (`E_MODE_UNSUPPORTED`,
reason `prune_mode`) and `prune` combined with `only_agent` is a `ValueError` (no command builds
that pair). Both are raised before anything is planned.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Final

from yakiire.install.add_skill import InstallDeps, InstallResult
from yakiire.install.apply import apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError, install_error, scrub_text
from yakiire.install.frozen import verify_frozen
from yakiire.install.gate_plan import gate_plan
from yakiire.install.layer_schema import LAYER_NAME_RE, VERSION_RE
from yakiire.install.plan_model import InstallPlan, RowKey, op_key
from yakiire.install.reconcile import MANUAL, plan_reconcile
from yakiire.install.remove import RemoveOptions, prune_items
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import AgentId, ItemRequest, ModeRequest, PlannedOp, PlanOptions

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from yakiire.install.apply import ApplyContext
    from yakiire.install.catalog_model import Catalog, CatalogPlugin
    from yakiire.install.cli_ask import GateChoice
    from yakiire.install.cli_deps import EngineParts
    from yakiire.install.gate_plan import GateKey
    from yakiire.install.gate_token import GateToken
    from yakiire.install.layers import EffectiveConfig
    from yakiire.install.seam import InstalledState

USER_REF: Final = f"{MANUAL}:user"
PROJECT_REF: Final = f"{MANUAL}:project"
REASON_BAD_NAME: Final = "bad_name"
REASON_BAD_VERSION: Final = "bad_version"
REASON_PIN_DIFFERS: Final = "pin_differs"
REASON_PRUNE_MODE: Final = "prune_mode"
MAX_SHOWN_CHARS: Final = 40
PRUNE_MODE_MESSAGE: Final = (
    "prune plans with the default mode, so it cannot be combined with --mode"
)
PRUNE_ONLY_AGENT_MESSAGE: Final = "prune removes rows of every agent: it cannot run for one agent"


@dataclass(frozen=True, slots=True)
class ReconcileOptions:
    """The flags of one whole-config run (the fields are those of `yakiire install`)."""

    prune: bool = False
    force: bool = False
    frozen: bool = False
    dry_run: bool = False
    only_agent: AgentId | None = None
    mode: ModeRequest = "auto"
    strict: bool = False


# --- one plugin --------------------------------------------------------------------------------


def install_plugin(
    name: str,
    *,
    scope: Scope,
    agent: AgentId | None,
    dry_run: bool,
    roots: Roots,
    marketplace: str | None = None,
    version: str | None = None,
    mode: ModeRequest = "auto",
    strict: bool = False,
    force: bool = False,
    deps: InstallDeps,
    choice: GateChoice,
) -> InstallResult:
    """Install the plugin `name` and what it depends on, and nothing else (see the module)."""
    _require_name(name)
    _require_configured(marketplace, deps.configured_marketplace, name)
    catalog = deps.catalog_for(None)
    found = catalog.plugin(name)
    if found is None:
        raise _unknown(name)
    _require_version(version, name)
    _require_pinned(found, version)
    require_layer_pins(deps.base_cfg, catalog, agent=agent, name=name)
    options = PlanOptions(
        mode=mode, strict=strict, force=force, dry_run=dry_run, no_scan=choice.no_scan
    )
    request = ItemRequest(
        "plugin",
        name,
        None,
        version,
        None if agent is None else (agent,),
        (_ref_of(scope),),
    )
    state = deps.state_for()
    disk = deps.disk_for()
    asked = plan_reconcile(
        replace(deps.base_cfg, plugins=(request,), skills=()),
        catalog,
        deps.hosts,
        state,
        options,
        roots=roots,
        disk=disk,
    )
    layered = _layered_ops(deps, catalog, state, disk, options, roots)
    plan = _item_plan(asked, layered, scope, agent)
    require_planned_pins(plan, catalog)
    planned = _single_hash(plan)
    if dry_run:
        return InstallResult(plan, None, planned, True)
    tokens = gate_plan(plan, catalog, deps.gate, choice.asker, override=choice.override)
    report = apply_plan(plan, deps.adapters_for, deps.db, ctx=_apply_ctx(deps, tokens, force))
    return InstallResult(plan, report, planned, False)


def _unknown(name: str, **details: object) -> InstallError:
    shown = scrub_text(str(name)[:MAX_SHOWN_CHARS])
    return install_error(
        "E_UNKNOWN_PLUGIN", f"unknown plugin {shown!r}", {"name": shown, **details}
    )


def _require_name(name: str) -> None:
    if not isinstance(name, str) or LAYER_NAME_RE.fullmatch(name) is None:
        raise _unknown(name, reason=REASON_BAD_NAME)


def _require_configured(marketplace: str | None, configured: str, name: str) -> None:
    """A marketplace other than the configured one is unknown: the loader is never asked."""
    if marketplace is not None and marketplace != configured:
        raise _unknown(name, marketplace=scrub_text(marketplace[:MAX_SHOWN_CHARS]))


def _require_version(version: str | None, name: str) -> None:
    if version is not None and VERSION_RE.fullmatch(version) is None:
        raise _unknown(name, reason=REASON_BAD_VERSION)


def require_pin_matches(name: str, version: str | None, catalog: Catalog) -> None:
    """Refuse a `==VERSION` pin that differs from the version the catalog carries for `name`.

    A request without a pin passes, and so does a plugin the catalog lacks (`install_plugin`
    raises the unknown-plugin error for it). Nothing is planned or written before this check.
    """
    found = catalog.plugin(name)
    if found is not None:
        _require_pinned(found, version)


def require_layer_pins(
    cfg: EffectiveConfig, catalog: Catalog, *, agent: AgentId | None, name: str | None = None
) -> None:
    """Refuse a plugin pin declared by a layer that differs from the version the catalog carries.

    The planner records the layer's pin in the row, as it does a REF pin. `name` narrows the check
    to one plugin (a REF install), `agent` to the entries that name that agent or every agent (a
    run for one agent); an entry of another marketplace is the planner's error, not this one's.
    """
    for request in cfg.plugins:
        if request.version is None or (name is not None and request.name != name):
            continue
        if request.marketplace not in (None, catalog.name):
            continue
        if agent is not None and request.agents is not None and agent not in request.agents:
            continue
        require_pin_matches(request.name, request.version, catalog)


def require_planned_pins(plan: InstallPlan, catalog: Catalog) -> None:
    """Refuse a plugin row of the plan whose version differs from the catalog's for that plugin.

    This is the check of what will actually be applied: a plugin installs the plugins it depends
    on, and the row of a dependency is the layers' own when a layer declares it, so a layer pin
    on a dependency (or on a dependency of a dependency) reaches the row. A removal carries the
    version of the installed row, not a pin, and is not looked at. Nothing is written before this.
    """
    for op in plan.ops:
        if op.kind == "plugin" and op.op != "remove" and op.plugin is not None:
            require_pin_matches(op.plugin, op.version, catalog)


def _require_pinned(plugin: CatalogPlugin, version: str | None) -> None:
    if version is None or version == plugin.version:
        return
    shown = scrub_text(plugin.name[:MAX_SHOWN_CHARS])
    pinned = scrub_text(version[:MAX_SHOWN_CHARS])
    carried = scrub_text(plugin.version[:MAX_SHOWN_CHARS])
    raise install_error(
        "E_VERSION_CONFLICT",
        f"plugin {shown!r} is pinned to {pinned} but the catalog carries {carried}",
        {
            "kind": "plugin",
            "name": shown,
            "reason": REASON_PIN_DIFFERS,
            "versions": (pinned, carried),
        },
    )


def _ref_of(scope: Scope) -> str:
    return USER_REF if scope == "user" else PROJECT_REF


def _layered_ops(
    deps: InstallDeps,
    catalog: Catalog,
    state: InstalledState,
    disk: Mapping[Path, str | None],
    options: PlanOptions,
    roots: Roots,
) -> dict[RowKey, PlannedOp]:
    """The plugin rows the layers declare, planned apart from the request (see the module)."""
    if not deps.base_cfg.plugins:
        return {}
    plan = plan_reconcile(
        replace(deps.base_cfg, skills=()),
        catalog,
        deps.hosts,
        state,
        options,
        roots=roots,
        disk=disk,
    )
    return {op_key(op): op for op in plan.ops}


def _item_plan(
    asked: InstallPlan, layered: Mapping[RowKey, PlannedOp], scope: Scope, agent: AgentId | None
) -> InstallPlan:
    """The plan of the request in the requested scope and agent, layer rows kept as they are."""
    ref = _ref_of(scope)
    kept: list[PlannedOp] = []
    for op in asked.ops:
        if op.kind != "plugin" or op.scope != scope or (agent is not None and op.agent != agent):
            continue
        declared = layered.get(op_key(op))
        if declared is not None:
            kept.append(declared)
        else:
            kept.append(replace(op, declared_by=(MANUAL,)) if op.declared_by == (ref,) else op)
    return replace(asked, ops=tuple(kept))


# --- the whole config --------------------------------------------------------------------------


def reconcile_config(
    *,
    deps: InstallDeps,
    engine: EngineParts,
    choice: GateChoice,
    options: ReconcileOptions,
    roots: Roots | None = None,
) -> InstallResult:
    """Bring the installed state to the effective config (see the module).

    `deps` is the install chain (normally `engine.install_deps`); `engine` supplies the withdraw
    sink of a prune and the two lock files of `frozen`. `roots` defaults to the roots of the apply
    context, which every context carries.
    """
    _require_compatible(options)
    catalog = deps.catalog_for(None)
    resolved = deps.ctx_for({}).roots if roots is None else roots
    require_layer_pins(deps.base_cfg, catalog, agent=options.only_agent)
    full = plan_reconcile(
        deps.base_cfg,
        catalog,
        deps.hosts,
        deps.state_for(),
        _plan_options(options, choice),
        roots=resolved,
        disk=deps.disk_for(),
    )
    plan = _only_agent(full, options.only_agent)
    if options.frozen:
        verify_frozen(plan, engine.lock, engine.skills_lock)
    planned = _single_hash(plan)
    if options.dry_run:
        return InstallResult(plan, None, planned, True)
    additions = InstallPlan(tuple(op for op in plan.ops if op.op != "remove"), plan.warnings)
    tokens = gate_plan(additions, catalog, deps.gate, choice.asker, override=choice.override)
    ctx = _apply_ctx(deps, tokens, options.force)
    report = apply_plan(additions, deps.adapters_for, deps.db, ctx=ctx)
    if options.prune and report.exit_status == 0:
        report = _merged(report, _pruned(deps, engine, catalog, ctx))
    return InstallResult(plan, report, planned, False)


def _require_compatible(options: ReconcileOptions) -> None:
    if options.prune and options.only_agent is not None:
        raise ValueError(PRUNE_ONLY_AGENT_MESSAGE)
    if options.prune and options.mode != "auto":
        raise install_error(
            "E_MODE_UNSUPPORTED",
            PRUNE_MODE_MESSAGE,
            {"reason": REASON_PRUNE_MODE, "mode": options.mode},
        )


def _plan_options(options: ReconcileOptions, choice: GateChoice) -> PlanOptions:
    return PlanOptions(
        mode=options.mode,
        strict=options.strict,
        force=options.force,
        prune=options.prune,
        frozen=options.frozen,
        dry_run=options.dry_run,
        no_scan=choice.no_scan,
    )


def _only_agent(plan: InstallPlan, agent: AgentId | None) -> InstallPlan:
    """The plan without the ops and the warnings of any other agent."""
    if agent is None:
        return plan
    return InstallPlan(
        tuple(op for op in plan.ops if op.agent == agent),
        tuple(w for w in plan.warnings if w.agent in (None, agent)),
    )


def _pruned(
    deps: InstallDeps, engine: EngineParts, catalog: Catalog, ctx: ApplyContext
) -> ApplyReport:
    """The removals no layer asks for, planned by `prune_items` over the state after the adds."""
    return prune_items(
        deps.base_cfg,
        catalog,
        deps.hosts,
        deps.state_for(),
        deps.adapters_for,
        deps.db,
        deps.ctx_for({}),
        engine.withdraw,
        RemoveOptions(actor=ctx.options.actor),
    )


def _merged(first: ApplyReport, second: ApplyReport) -> ApplyReport:
    return ApplyReport(
        (*first.outcomes, *second.outcomes),
        (*first.warnings, *second.warnings),
        (*first.event_ids, *second.event_ids),
        first.state_refreshed or second.state_refreshed,
    )


# --- shared ------------------------------------------------------------------------------------


def _single_hash(plan: InstallPlan) -> str | None:
    """The one source hash every hashed op of the plan carries (None when there is none or more)."""
    hashes = {op.source_sha256 for op in plan.ops if op.source_sha256 is not None}
    return next(iter(hashes)) if len(hashes) == 1 else None


def _apply_ctx(deps: InstallDeps, tokens: Mapping[GateKey, GateToken], force: bool) -> ApplyContext:
    """The apply context around `tokens`; `force` also reaches the directory applier."""
    ctx = deps.ctx_for(tokens)
    if not force or ctx.options.force:
        return ctx
    return replace(ctx, options=replace(ctx.options, force=True))
