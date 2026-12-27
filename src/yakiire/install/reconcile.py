"""The reconcile planner (spec 5.4): which ops bring the installed state to the effective config.

Pure: no file, process or clock is touched. The caller hands in the folded config, the catalog,
what was detected, the rows of `InstalledState`, optionally the on-disk hash of each recorded
target (`disk`, None = unmeasured, a missing key falls back to the row status) and the degrade
inputs (`traits`). Nothing is hashed for an item no layer asks for, and each requested tree once.

Order of the ops: user scope first, then project scopes in the order they were first seen; inside
a scope the agents in the order of that scope's list (detected agents in canonical order when it is
empty), then the items in config order, dependencies before their dependents.

A user-scope item is planned for `cfg.user_agents` (the layers no repository wrote), a project item
for `cfg.agents`. A plugin is planned once per scope folder, so a project request never feeds a
user-scope entry and no request moves another's. The requests that reach one entry give it all their
agents, down its dependencies: no parent narrows what another needs. A user-scope item that the
user-side layers ask for takes their agents and version, not those a project file adds.
A prune also keeps every row whose key planning the user-side view alone produces (`user_plugins`,
`user_skills`, `user_agents`): a project layer can move an item or replace the user's group, but it
cannot take the user's install away. A row that neither plan produces is removed (S03 gate-5).
Inside that project the user copy of a moved item stays as it is, neither installed nor updated.

Known limit (S03 gate-4): a repo, dir or local layer may name a persona or a group. Their items are
planned at user scope (D-S03-11), so a clone can change the user's global agent folders, which its
own `plugins:` list cannot do. It can pick only the personas and groups the marketplace ships (or
the shipped `engineer`), and each item is still gated. Such an item can depend on a user item and so
add agents to it, and a project's lists can add agents or a pin to an item that a picked persona or
group asks for and no user-side list names.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal

from yakiire.core.arms import ArmDecision
from yakiire.core.folderhash import HashRefused
from yakiire.core.terminal import printable
from yakiire.install.capabilities import capabilities_for
from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
from yakiire.install.degrade import SkillTraits, Traits, degrade_components, degrade_skill
from yakiire.install.errors import install_error
from yakiire.install.layers import LAYER_FILE, LOCAL_FILE, YAKIIRE_DIR, EffectiveConfig
from yakiire.install.plan_model import DRIFTED_NOTE, InstallPlan, PlanWarning, RowKey, op_key
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    AgentId,
    InstalledRow,
    InstalledState,
    InstallMode,
    ItemKind,
    ItemRequest,
    ModeRequest,
    OpKind,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)

USER_LAYERS: Final = frozenset({"company", "persona", "group", "user", "env"})
MANUAL: Final = "manual"
STORE_DIR: Final = (".agents", "skills")
CLAUDE_DIR: Final = (".claude", "skills")
CLAUDE_SCOPE_NOTE: Final = "claude-scope:local"
PRUNED_NOTE: Final = "pruned:no_layer"
NATIVE_SKIP_NOTE: Final = "experiment_skipped:native"
_DIR_SUFFIX: Final = f"/{YAKIIRE_DIR}/{LAYER_FILE}"
_BAD_SEGMENTS: Final = frozenset({"", ".", ".."})

type Condition = Literal["clean", "drifted", "gone"]


def _bad_ref(ref: str) -> Exception:
    return install_error(
        "E_CONFIG_PARSE", f"unknown layer reference {printable(ref)!r}", {"ref": printable(ref)}
    )


def _below(root: Path, relative: str, ref: str) -> Path:
    parts = relative.split("/")
    if not relative:
        return root
    if "\\" in relative or any(part in _BAD_SEGMENTS for part in parts):
        raise install_error(
            "E_PATH_ESCAPE",
            f"layer reference {printable(ref)!r} leaves the project",
            {"ref": printable(ref)},
        )
    return root.joinpath(*parts)


def scope_for_ref(ref: str, roots: Roots) -> ScopeRef:
    """The scope of the layer a `declared_by` reference names (D-S03-11)."""
    kind, sep, rest = ref.partition(":")
    if not sep:
        raise _bad_ref(ref)
    if kind in USER_LAYERS or (kind == MANUAL and rest != "project"):
        return ScopeRef("user", roots.home)
    project = roots.scope_root("project")
    if kind == "repo" or kind == MANUAL:
        return ScopeRef("project", project)
    if kind == "dir" and rest.endswith(_DIR_SUFFIX):
        return ScopeRef("project", _below(project, rest.removesuffix(_DIR_SUFFIX), ref))
    if kind == "local" and rest.endswith(LOCAL_FILE):
        folder = rest.removesuffix(LOCAL_FILE).removesuffix("/")
        return ScopeRef("project", _below(project, folder, ref))
    raise _bad_ref(ref)


@dataclass(frozen=True, slots=True)
class _Wanted:
    request: ItemRequest
    scope: ScopeRef
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Context:
    catalog: Catalog
    roots: Roots
    opts: PlanOptions
    state: InstalledState
    hosts: Mapping[AgentId, AgentDetection]
    arms: Mapping[str, ArmDecision] | None
    traits: Traits
    disk: Mapping[Path, str | None] | None
    plugins: tuple[_Wanted, ...]


@dataclass(frozen=True, slots=True)
class _Spec:
    kind: ItemKind
    name: str
    plugin: str | None
    skill: str | None
    node: CatalogSkill | CatalogPlugin
    version: str | None
    mode: InstallMode
    extra_notes: tuple[str, ...] = ()


# --- the items a config asks for ---------------------------------------------------------------


def _unknown(kind: ItemKind, name: str, **details: object) -> Exception:
    code = "E_UNKNOWN_PLUGIN" if kind == "plugin" else "E_UNKNOWN_SKILL"
    return install_error(code, f"unknown {kind} {printable(name)!r}", {"name": name, **details})


def _first_scope(request: ItemRequest, roots: Roots) -> ScopeRef:
    return scope_for_ref(request.declared_by[0] if request.declared_by else MANUAL, roots)


def _hand_made(request: ItemRequest) -> bool:
    return (request.declared_by or (MANUAL,))[0].partition(":")[0] == MANUAL


def _merged(first: _Wanted, second: _Wanted) -> _Wanted:
    """Two requests for one plugin in one scope folder: the agents of both. A direct request (no
    notes) keeps its name on the entry."""
    named = next((w for w in (first, second) if not w.notes), first)
    one, two = first.request.agents, second.request.agents
    agents = None if one is None or two is None else tuple(dict.fromkeys((*one, *two)))
    return _Wanted(replace(named.request, agents=agents), first.scope, named.notes)


type _Found = dict[tuple[str, ScopeRef], _Wanted]


def _visit(
    name: str,
    wanted: _Wanted,
    catalog: Catalog,
    stack: tuple[str, ...],
    found: _Found,
    warnings: list[PlanWarning],
) -> None:
    if name in stack:
        raise install_error(
            "E_MARKETPLACE_INVALID",
            f"plugin dependencies form a cycle at {printable(name)!r}",
            {"reason": "dependency_cycle", "chain": [*stack, name]},
        )
    key = (name, wanted.scope)
    seen = found.get(key)
    if seen is not None:
        wanted = _merged(seen, wanted)
        if wanted.request.agents == seen.request.agents:
            found[key] = wanted
            return  # else walk the dependencies again with the wider request
    plugin = catalog.plugin(name)
    if plugin is None:
        raise _unknown("plugin", name)
    for dep in plugin.dependencies:
        if dep.marketplace not in (None, catalog.name):
            raise _unknown("plugin", dep.name, reason="cross_marketplace", plugin=name)
        if catalog.plugin(dep.name) is None:
            raise _unknown("plugin", dep.name, reason="missing_dependency", plugin=name)
        if dep.version_range is not None:
            warnings.append(PlanWarning("W_DEP_RANGE_UNCHECKED", None, name, dep.name))
        asked = ItemRequest(
            "plugin",
            dep.name,
            catalog.name,
            None,
            wanted.request.agents,
            wanted.request.declared_by,
        )
        child = _Wanted(asked, wanted.scope, (f"dependency_of:{name}",))
        _visit(dep.name, child, catalog, (*stack, name), found, warnings)
    found[key] = wanted


def _check_marketplace(request: ItemRequest, catalog: Catalog) -> None:
    if request.marketplace not in (None, catalog.name):
        raise _unknown(request.kind, request.name, marketplace=request.marketplace)


def _walk(
    requests: Sequence[ItemRequest], catalog: Catalog, roots: Roots, warnings: list[PlanWarning]
) -> _Found:
    """The plugins `requests` lead to, one entry per plugin and scope folder, dependencies first."""
    found: _Found = {}
    for request in requests:
        _check_marketplace(request, catalog)
        wanted = _Wanted(request, _first_scope(request, roots))
        _visit(request.name, wanted, catalog, (), found, warnings)
    return found


def _as_user_asks(
    requests: Sequence[ItemRequest], own: Sequence[ItemRequest], roots: Roots
) -> tuple[ItemRequest, ...]:
    """`requests` with a layer's user-scope request for an item of `own` (the user-side view) given
    its agents and version. A hand-made request stays as typed."""
    mine = {item.name: item for item in own}
    return tuple(
        replace(r, agents=mine[r.name].agents, version=mine[r.name].version)
        if r.name in mine and not _hand_made(r) and _first_scope(r, roots).scope == "user"
        else r
        for r in requests
    )


def _apart(one: tuple[AgentId, ...] | None, two: tuple[AgentId, ...] | None) -> bool:
    return one is not None and two is not None and not set(one) & set(two)


def _require_view_pins(cfg: EffectiveConfig, catalog: Catalog, planned: Sequence[_Wanted]) -> None:
    """Refuse a planned plugin whose stale pin only the user-side view holds: a pin of the user's
    replaced group (see `layers`), which `run_items.require_layer_pins` does not read. It holds by
    name, so for a dependency and a hand-typed install too. A pin that is in `cfg.plugins` is left
    to that check."""
    declared = {(item.name, item.version) for item in cfg.plugins}
    pins = {item.name: item for item in cfg.user_plugins}
    for request in (entry.request for entry in planned):
        pin, found = pins.get(request.name), catalog.plugin(request.name)
        if pin is None or found is None or pin.version in (None, found.version):
            continue
        if (pin.name, pin.version) in declared or _apart(pin.agents, request.agents):
            continue
        pinned, by = printable(str(pin.version)), printable(", ".join(pin.declared_by))
        raise install_error(
            "E_VERSION_CONFLICT",
            f"plugin {printable(pin.name)!r} is pinned to {pinned} by {by} "
            f"but the catalog carries {printable(found.version)}",
            {"kind": "plugin", "name": pin.name, "versions": (pin.version, found.version)},
        )


def _wanted_items(
    cfg: EffectiveConfig, catalog: Catalog, roots: Roots
) -> tuple[tuple[_Wanted, ...], tuple[_Wanted, ...], list[PlanWarning]]:
    warnings: list[PlanWarning] = []
    asked = _as_user_asks(cfg.plugins, cfg.user_plugins, roots)
    found = _walk(asked, catalog, roots, warnings)
    # a user-scope entry also serves the user items that a project file moved to project scope
    own = _walk(cfg.user_plugins, catalog, roots, [])
    plugins = tuple(
        _merged(w, own[key]) if key in own and not _hand_made(w.request) else w
        for key, w in found.items()
    )
    _require_view_pins(cfg, catalog, plugins)
    skills: list[_Wanted] = []
    for request in _as_user_asks(cfg.skills, cfg.user_skills, roots):
        _check_marketplace(request, catalog)
        matches = catalog.skills_named(request.name)
        if not matches:
            raise _unknown("skill", request.name)
        if len(matches) > 1:
            raise install_error(
                "E_AMBIGUOUS_REF", f"skill {printable(request.name)!r} is in several plugins", {}
            )
        skills.append(_Wanted(request, _first_scope(request, roots)))
    return plugins, tuple(skills), warnings


# --- agents, modes, targets --------------------------------------------------------------------


def _candidate_agents(
    listed: tuple[AgentId, ...], hosts: Mapping[AgentId, AgentDetection]
) -> tuple[AgentId, ...]:
    if listed:
        return listed
    return tuple(a for a in AGENT_IDS if (d := hosts.get(a)) is not None and d.found)


def _user_agents(
    cfg: EffectiveConfig, hosts: Mapping[AgentId, AgentDetection]
) -> tuple[AgentId, ...]:
    listed = cfg.agents if cfg.user_agents is None else cfg.user_agents
    return _candidate_agents(listed, hosts)


def _unusable_reason(detection: AgentDetection | None) -> str | None:
    if detection is None or not detection.found:
        return "not_detected"
    if not detection.runnable:
        return f"not_runnable:{detection.reason or 'unknown'}"
    return None


def _mode(agent: AgentId, kind: ItemKind, requested: ModeRequest) -> InstallMode:
    capability = capabilities_for(agent)
    native_default = capability.native_plugin == "cli"
    if kind == "plugin" and (requested == "native" or (requested == "auto" and native_default)):
        if capability.native_plugin == "none":
            raise install_error(
                "E_MODE_UNSUPPORTED",
                f"{agent} has no native plugin install",
                {"agent": agent, "mode": "native"},
            )
        return "native"
    return "symlink" if "symlink" in capability.install_modes else "skills-dir"


def _targets(scope_root: Path, mode: InstallMode, skill: str | None) -> tuple[Path, ...]:
    if mode == "native" or skill is None:
        return ()
    folder = CLAUDE_DIR if mode == "symlink" else STORE_DIR
    return (scope_root.joinpath(*folder, skill),)


# --- one op ------------------------------------------------------------------------------------


def _hash(catalog: Catalog, node: CatalogSkill | CatalogPlugin) -> str:
    try:
        return catalog.source_sha256(node)
    except HashRefused as exc:
        raise install_error(
            "E_SKILL_TOO_LARGE",
            f"{printable(node.name)!r} cannot be hashed ({exc.reason.value})",
            {"name": node.name, "reason": exc.reason.value},
        ) from exc


def _arm(
    arms: Mapping[str, ArmDecision] | None, plugin: str | None, skill: str
) -> ArmDecision | None:
    if arms is None:
        return None
    for key in (f"{plugin}:{skill}", skill) if plugin is not None else (skill,):
        found = arms.get(key)
        if found is not None:
            return found if found.arm == "candidate" else None
    return None


def _condition(row: InstalledRow, disk: Mapping[Path, str | None] | None) -> Condition:
    if row.status == "missing":
        return "gone"
    if disk is not None and row.target_path in disk:
        measured = disk[row.target_path]
        if measured is None:
            return "gone"
        return "clean" if measured == row.installed_sha256 else "drifted"
    return "drifted" if row.status == "drifted" else "clean"


def _decide(ctx: _Context, proto: PlannedOp) -> PlannedOp:
    row = ctx.state.find(op_key(proto))
    if row is None or row.status == "removed":
        return proto
    if row.declared_by == (MANUAL,):
        # a hand-made install keeps its mark: a layer that asks for it today, which a repository
        # may have picked, must not get it pruned tomorrow
        proto = replace(proto, declared_by=row.declared_by)
    condition = _condition(row, ctx.disk)
    if condition == "gone":
        return proto
    changed = row.version != (proto.version or "") or row.source_sha256 != (
        proto.source_sha256 or ""
    )
    notes = (*proto.notes, DRIFTED_NOTE) if condition == "drifted" else proto.notes
    kind: OpKind
    if changed:
        kind = "update"
    elif condition == "drifted":
        kind = "repair" if ctx.opts.force else "noop"
    else:
        kind = "noop"
    return replace(proto, op=kind, notes=notes, installed_sha256=row.installed_sha256)


def _build_op(
    ctx: _Context,
    entry: _Wanted,
    agent: AgentId,
    spec: _Spec,
    detection: AgentDetection | None,
) -> tuple[PlannedOp, tuple[PlanWarning, ...]]:
    notes = list(entry.notes) + list(spec.extra_notes)
    warnings: tuple[PlanWarning, ...] = ()
    decision = None
    if spec.mode == "native":
        if entry.scope.scope == "project" and agent == "claude-code":
            notes.append(CLAUDE_SCOPE_NOTE)
    elif spec.skill is not None:
        decision = _arm(ctx.arms, spec.plugin, spec.skill)
        traits = ctx.traits.skills.get(spec.skill, SkillTraits())
        degraded = degrade_skill(agent, spec.skill, traits, detection, strict=ctx.opts.strict)
        warnings, notes = degraded.warnings, [*notes, *degraded.notes]
    if decision is not None:
        notes.append(f"experiment:{decision.exp_id}:candidate")
    source = _hash(ctx.catalog, spec.node) if decision is None else decision.hash
    proto = PlannedOp(
        op="install",
        agent=agent,
        kind=spec.kind,
        name=spec.name,
        marketplace=ctx.catalog.name,
        version=entry.request.version or spec.version,
        mode=spec.mode,
        scope=entry.scope.scope,
        scope_root=entry.scope.scope_root,
        targets=_targets(entry.scope.scope_root, spec.mode, spec.skill),
        plugin=spec.plugin,
        skill=spec.skill,
        source_sha256=source,
        declared_by=entry.request.declared_by,
        notes=tuple(notes),
    )
    return _decide(ctx, proto), warnings


def _skip(
    ctx: _Context, entry: _Wanted, agent: AgentId, reason: str, version: str | None
) -> PlannedOp:
    request = entry.request
    skill = request.name if request.kind == "skill" else None
    return PlannedOp(
        op="skip",
        agent=agent,
        kind=request.kind,
        name=request.name,
        marketplace=ctx.catalog.name,
        version=request.version or version,
        mode=capabilities_for(agent).install_modes[0],
        scope=entry.scope.scope,
        scope_root=entry.scope.scope_root,
        skill=skill,
        declared_by=request.declared_by,
        notes=(*entry.notes, reason),
    )


def _plugin_ops(
    ctx: _Context,
    entry: _Wanted,
    agent: AgentId,
    plugin: CatalogPlugin,
    detection: AgentDetection | None,
) -> tuple[list[PlannedOp], list[PlanWarning]]:
    mode = _mode(agent, "plugin", ctx.opts.mode)
    if mode == "native":
        flagged = any(_arm(ctx.arms, plugin.name, s.name) for s in plugin.skills)
        spec = _Spec("plugin", plugin.name, plugin.name, None, plugin, plugin.version, mode,
                     (NATIVE_SKIP_NOTE,) if flagged else ())  # fmt: skip
        native_op, native_warnings = _build_op(ctx, entry, agent, spec, detection)
        return [native_op], list(native_warnings)
    ops: list[PlannedOp] = []
    gaps = list(degrade_components(agent, plugin.name, ctx.traits.components.get(plugin.name, ())))
    for skill in plugin.skills:
        spec = _Spec("plugin", plugin.name, plugin.name, skill.name, skill, plugin.version, mode)
        op, found = _build_op(ctx, entry, agent, spec, detection)
        ops.append(op)
        gaps.extend(found)
    return ops, gaps


def _provided_by(ctx: _Context, entry: _Wanted, agent: AgentId, plugin: str) -> bool:
    for wanted in ctx.plugins:
        applies = wanted.request.agents is None or agent in wanted.request.agents
        if wanted.request.name == plugin and wanted.scope == entry.scope and applies:
            return True
    return False


def _agent_ops(
    ctx: _Context, entry: _Wanted, agent: AgentId
) -> tuple[list[PlannedOp], list[PlanWarning]]:
    request = entry.request
    detection = ctx.hosts.get(agent)
    if request.kind == "plugin":
        plugin = ctx.catalog.plugin(request.name)
        assert plugin is not None  # _visit checked it
        reason = _unusable_reason(detection)
        if reason is not None:
            return [_skip(ctx, entry, agent, reason, plugin.version)], []
        return _plugin_ops(ctx, entry, agent, plugin, detection)
    skill = ctx.catalog.skills_named(request.name)[0]
    parent = ctx.catalog.plugin(skill.plugin)
    version = None if parent is None else parent.version
    reason = _unusable_reason(detection)
    if reason is None and _provided_by(ctx, entry, agent, skill.plugin):
        reason = f"provided_by:{skill.plugin}"
    if reason is not None:
        return [_skip(ctx, entry, agent, reason, version)], []
    spec = _Spec(
        "skill", skill.name, None, skill.name, skill, version, _mode(agent, "skill", ctx.opts.mode)
    )
    op, warnings = _build_op(ctx, entry, agent, spec, detection)
    return [op], list(warnings)


# --- removal -----------------------------------------------------------------------------------


def _remove_op(row: InstalledRow, notes: tuple[str, ...]) -> PlannedOp:
    return PlannedOp(
        op="remove",
        agent=row.agent,
        kind=row.kind,
        name=(row.plugin if row.kind == "plugin" else row.skill) or "",
        marketplace=row.marketplace,
        version=row.version,
        mode=row.mode,
        scope=row.scope,
        scope_root=row.scope_root,
        targets=(row.target_path,),
        plugin=row.plugin,
        skill=row.skill,
        source_sha256=row.source_sha256,
        installed_sha256=row.installed_sha256,
        declared_by=row.declared_by,
        notes=notes,
    )


def _user_view_keys(ctx: _Context, cfg: EffectiveConfig) -> frozenset[RowKey]:
    """The row keys that planning the user-side view alone produces: all of them user scope."""
    alone = replace(cfg, plugins=cfg.user_plugins, skills=cfg.user_skills)
    plugins, skills, _ = _wanted_items(alone, ctx.catalog, ctx.roots)
    view = replace(ctx, plugins=plugins)
    ops, _ = _item_ops(view, (*plugins, *skills), _user_agents(cfg, ctx.hosts), ())
    return frozenset(op_key(op) for op in ops)


def _prune_ops(
    ctx: _Context,
    cfg: EffectiveConfig,
    planned: set[RowKey],
    entries: Sequence[_Wanted],
) -> list[PlannedOp]:
    if not ctx.opts.prune:
        return []
    kept = planned | _user_view_keys(ctx, cfg)
    scopes = {ctx.roots.home, *(e.scope.scope_root for e in entries)}
    if ctx.roots.project is not None:
        scopes.add(ctx.roots.project)
    usable = {a for a in AGENT_IDS if _unusable_reason(ctx.hosts.get(a)) is None}
    return [
        _remove_op(row, (PRUNED_NOTE,))
        for row in ctx.state.rows
        if row.key not in kept
        and row.declared_by != (MANUAL,)
        and row.status != "removed"
        and row.scope_root in scopes
        and row.agent in usable
    ]


def _matches(row: InstalledRow, request: ItemRequest) -> bool:
    named = row.plugin if request.kind == "plugin" else row.skill
    return (
        row.kind == request.kind
        and named == request.name
        and request.marketplace in (None, row.marketplace)
    )


def plan_remove(
    cfg: EffectiveConfig,
    state: InstalledState,
    requests: Sequence[ItemRequest],
    *,
    roots: Roots,
) -> InstallPlan:
    """Plan the explicit removal of items; a layer-required item refuses (`E_REQUIRED_BY_LAYER`)."""
    required = {(item.kind, item.name) for item in (*cfg.plugins, *cfg.skills)}
    for request in requests:
        if (request.kind, request.name) in required:
            raise install_error(
                "E_REQUIRED_BY_LAYER",
                f"{request.kind} {printable(request.name)!r} is asked for by a layer",
                {"kind": request.kind, "name": request.name},
            )
    scopes = {roots.home} if roots.project is None else {roots.home, roots.project}
    ops: list[PlannedOp] = []
    for request in requests:
        rows = [
            r
            for r in state.rows
            if _matches(r, request) and r.scope_root in scopes and r.status != "removed"
        ]
        if not rows:
            raise _unknown(request.kind, request.name)
        ops.extend(_remove_op(row, ()) for row in rows)
    return InstallPlan(ops=tuple(ops))


# --- the planner -------------------------------------------------------------------------------


def _item_ops(
    ctx: _Context,
    entries: Sequence[_Wanted],
    user_agents: tuple[AgentId, ...],
    project_agents: tuple[AgentId, ...],
) -> tuple[list[PlannedOp], list[PlanWarning]]:
    """The ops that write or skip `entries`, in plan order (see the module)."""
    warnings: list[PlanWarning] = []
    scope_rank: dict[Path, int] = {}
    built: list[tuple[tuple[int, int, int, int, int], PlannedOp]] = []
    for item_index, entry in enumerate(entries):
        scope_order = scope_rank.setdefault(entry.scope.scope_root, len(scope_rank))
        user_rank = 0 if entry.scope.scope == "user" else 1
        for agent_index, agent in enumerate(user_agents if user_rank == 0 else project_agents):
            if entry.request.agents is not None and agent not in entry.request.agents:
                continue
            ops, found = _agent_ops(ctx, entry, agent)
            warnings.extend(found)
            built.extend(
                ((user_rank, scope_order, agent_index, item_index, sub), op)
                for sub, op in enumerate(ops)
            )
    return [op for _, op in sorted(built, key=lambda pair: pair[0])], warnings


def plan_reconcile(
    cfg: EffectiveConfig,
    catalog: Catalog,
    hosts: Mapping[AgentId, AgentDetection],
    state: InstalledState,
    opts: PlanOptions,
    arms: Mapping[str, ArmDecision] | None = None,
    *,
    roots: Roots,
    traits: Traits | None = None,
    disk: Mapping[Path, str | None] | None = None,
) -> InstallPlan:
    """The plan that makes `state` match `cfg`; raises before returning on any refusal."""
    plugins, skills, warnings = _wanted_items(cfg, catalog, roots)
    ctx = _Context(
        catalog,
        roots,
        opts,
        state,
        hosts,
        arms,
        Traits() if traits is None else traits,
        disk,
        plugins,
    )
    project_agents = _candidate_agents(cfg.agents, hosts)
    ordered, found = _item_ops(ctx, (*plugins, *skills), _user_agents(cfg, hosts), project_agents)
    planned = {op_key(op) for op in ordered}
    removals = _prune_ops(ctx, cfg, planned, (*plugins, *skills))
    return InstallPlan((*ordered, *removals), tuple(dict.fromkeys((*warnings, *found))))
