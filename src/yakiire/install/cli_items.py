"""The plugin and skill apps: `add`, `remove`, `list` and `info` of one kind of item (W9-U5b).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `build_plugin_app(deps)` and
`build_skill_app(deps)` each return a Typer app of four commands over the injected dependencies
(`deps` None is the inert `default_deps()`, so every command ends in the refusal "not wired in this
build" until a later wave writes the composition root). Every command takes its own `--home`,
`--cwd`, `--json` or `--format` and `-q`.

ADD takes the flags of `yakiire install` minus `--prune` and `--frozen`, and it is the same call as
`install plugin:NAME` or `install skill:NAME`, not a copy of its rules: a skill goes through
`add_skill.add_skill` and a plugin through `run_items.install_plugin`, with the arguments the
install command passes, so the name check, the marketplace check, the unknown-item check, the
item filter, the gate and the exit status exist once, in those two functions. The NAME of `plugin
add` has the shape of the reference after `plugin:` (`NAME[@MARKETPLACE][==VERSION]`). A skill
request refuses `--strict`, `--force` and `--mode` with the fixed usage text of the install command
(`add_skill` has none of the three). `--no-scan` and `--yes` are bound by `cli_ask.gate_choice`,
the same helper as install: `--yes` answers an ordinary question and never the override. `--no-sync`
is accepted and inert: neither add command starts a sync (only install, agent run and sync do).

REMOVE removes ONLY the named item (`remove.remove_items` with one `ItemRequest`), in the scope
(default user) and for the agents given. It never calls `purge_scope`, which removes a whole scope.
PROPOSAL: the lock entry that `--purge` is meant to drop has no writer on main (`remove.py` says
the lock-file writer is outside the apply lane), so `--purge` removes the item as `remove` does and
prints one fixed notice on stderr that the lock entry is not touched. It is not refused, so a
script that passes it still works.

LIST shows the installed rows (those under the home and the project root of this run, as the
planner and `remove` read them: a row of another project is never shown; removed rows are not),
or with `--available` the capped catalog. A plugin appears once per agent and scope, whether it was
installed as one registration or as the skill folders of the agents without plugins; a skill
appears once per row with the plugin it came from. INFO shows what the catalog says about the item
and the installed rows of it. Both read ATTRIBUTES of the capped catalog and call none of
`candidate_of`, `skill_item` or `plugin_item`, so nothing here is a reviewed site of the tier cap.

Every line goes through `cli_out` (R-2) and a typed error ends in one `error:` line through
`cli_exit.guarded`. Engine modules are imported inside function bodies (IC-13).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.cli_common import OutputFormat
from yakiire.install import cli_report
from yakiire.install.cli_args import (
    CwdOption,
    HomeOption,
    InstallFormatOption,
    InstallJsonOption,
    ParsedRef,
    QuietOption,
    parse_agent,
    parse_mode,
    parse_ref,
    parse_scope,
    require_project_root,
    resolve_format,
)
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import InstallCliDeps, default_deps, engine_of
from yakiire.install.cli_exit import guarded, usage_error
from yakiire.install.cli_help import APP_HELP, ARGUMENT_HELP, COMMAND_HELP, OPTION_HELP
from yakiire.install.cli_install import (
    DEFAULT_MODE,
    DEFAULT_SCOPE,
    SKILL_OPTIONS_REFUSED,
    AgentOption,
    DryRunOption,
    ForceOption,
    ModeOption,
    NoScanOption,
    NoSyncOption,
    ScopeOption,
    StrictOption,
    YesOption,
)
from yakiire.install.cli_out import say, say_json
from yakiire.install.errors import install_error, scrub_text
from yakiire.install.roots import Scope
from yakiire.install.seam import AgentId, InstalledRow, InstalledState, ItemKind, ItemRequest

if TYPE_CHECKING:
    from collections.abc import Callable

    from yakiire.install.add_skill import InstallResult
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_ask import GateChoice
    from yakiire.install.cli_deps import EngineParts
    from yakiire.install.roots import Roots

__all__ = ["build_plugin_app", "build_skill_app"]

NAME_ONLY_REFUSED: Final = "the name must be a plain name, without @MARKETPLACE or ==VERSION"
PURGE_NOTICE: Final = (
    "note: --purge removed only the named item; its lock entry is not dropped in this build"
)
NOTHING_INSTALLED: Final = "nothing is installed"
NOTHING_AVAILABLE: Final = "the catalog offers nothing"
# The widest label (`depends_on`) has ten characters: one more column keeps a blank before a value.
TEXT_COLUMN: Final = 11

PluginNameArgument = Annotated[
    str, typer.Argument(metavar="PLUGIN", help=ARGUMENT_HELP["PLUGIN"], show_default=False)
]
SkillNameArgument = Annotated[
    str, typer.Argument(metavar="SKILL", help=ARGUMENT_HELP["SKILL"], show_default=False)
]
NAME_ARGUMENTS: Final = {"plugin": PluginNameArgument, "skill": SkillNameArgument}
PurgeOption = Annotated[bool, typer.Option("--purge", help=OPTION_HELP["--purge"])]
AvailableOption = Annotated[bool, typer.Option("--available", help=OPTION_HELP["--available"])]


@dataclass(frozen=True, slots=True)
class _Common:
    """What every command reads: the folders, the output choice and the quiet flag."""

    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool

    @property
    def json(self) -> bool:
        return resolve_format(self.fmt, self.as_json) is OutputFormat.JSON


@dataclass(frozen=True, slots=True)
class _AddFlags:
    name: str
    agents: tuple[str, ...]
    scope: str
    mode: str
    strict: bool
    force: bool
    dry_run: bool
    no_scan: bool
    yes: bool
    common: _Common


@dataclass(frozen=True, slots=True)
class _RemoveFlags:
    name: str
    agents: tuple[str, ...]
    scope: str
    dry_run: bool
    purge: bool
    common: _Common


def _plain_name(kind: ItemKind, text: str) -> str:
    ref = parse_ref(f"{kind}:{text}")
    if ref.marketplace is not None or ref.version is not None:
        usage_error(NAME_ONLY_REFUSED)
    return ref.name


# --- add ---------------------------------------------------------------------------------------


def _add_one(
    kind: ItemKind,
    ref: ParsedRef,
    agent: AgentId | None,
    flags: _AddFlags,
    scope: Scope,
    parts: EngineParts,
    roots: Roots,
    choice: GateChoice,
) -> InstallResult:
    """One item for one agent (None is every detected agent): the call `install` makes."""
    if kind == "skill":
        from yakiire.install.add_skill import add_skill

        return add_skill(
            ref.name,
            scope=scope,
            agent=agent,
            dry_run=flags.dry_run,
            roots=roots,
            deps=parts.install_deps,
        )
    from yakiire.install.run_items import install_plugin

    return install_plugin(
        ref.name,
        scope=scope,
        agent=agent,
        dry_run=flags.dry_run,
        roots=roots,
        marketplace=ref.marketplace,
        version=ref.version,
        mode=parse_mode(flags.mode),
        strict=flags.strict,
        force=flags.force,
        deps=parts.install_deps,
        choice=choice,
    )


def _show(results: list[InstallResult], roots: Roots, flags: _AddFlags) -> int:
    """Print the merged plan (dry run) or report and give the exit status of the run."""
    if not results:
        return 0
    as_json = flags.common.json
    if flags.dry_run:
        cli_report.print_plan(
            cli_report.merge_plans(result.plan for result in results), roots, as_json=as_json
        )
        return 0
    reports = [result.report for result in results if result.report is not None]
    return cli_report.print_report(
        cli_report.merge_reports(reports), as_json=as_json, quiet=flags.common.quiet
    )


def _add(deps: InstallCliDeps, kind: ItemKind, flags: _AddFlags) -> None:
    agents = tuple(dict.fromkeys(parse_agent(value) for value in flags.agents))
    scope = parse_scope(flags.scope)
    mode = parse_mode(flags.mode)
    ref = parse_ref(f"{kind}:{flags.name}")
    if kind == "skill" and (flags.strict or flags.force or mode != DEFAULT_MODE):
        usage_error(SKILL_OPTIONS_REFUSED)
    roots = deps.roots_for(flags.common.home, flags.common.cwd)
    require_project_root(scope, roots)
    choice = gate_choice(yes=flags.yes, no_scan=flags.no_scan, prompt=deps.prompt)
    parts = engine_of(deps, roots, choice)
    results: list[InstallResult] = []
    try:
        for agent in agents or (None,):
            results.append(_add_one(kind, ref, agent, flags, scope, parts, roots, choice))
    except Exception:
        _show(results, roots, flags)
        raise
    status = _show(results, roots, flags)
    if status:
        raise typer.Exit(status)


# --- remove ------------------------------------------------------------------------------------


def _in_roots(state: InstalledState, roots: Roots) -> InstalledState:
    """The rows under the roots of this run (home, and the project when there is one): the rows the
    planner and `plan_remove` read. A row of another project is never shown or removed here."""
    scopes = {roots.home} if roots.project is None else {roots.home, roots.project}
    return InstalledState(tuple(row for row in state.rows if row.scope_root in scopes))


def _scoped(state: InstalledState, scope: Scope, agents: tuple[AgentId, ...]) -> InstalledState:
    """The rows of `scope` (and of `agents`, when given): all that a removal may see."""
    rows = tuple(
        row for row in state.rows if row.scope == scope and (not agents or row.agent in agents)
    )
    return InstalledState(rows)


def _remove(deps: InstallCliDeps, kind: ItemKind, flags: _RemoveFlags) -> None:
    agents = tuple(dict.fromkeys(parse_agent(value) for value in flags.agents))
    scope = parse_scope(flags.scope)
    name = _plain_name(kind, flags.name)
    roots = deps.roots_for(flags.common.home, flags.common.cwd)
    require_project_root(scope, roots)
    parts = engine_of(deps, roots, gate_choice(yes=False, no_scan=False, prompt=deps.prompt))
    from yakiire.install.remove import RemoveOptions, remove_items

    built = parts.install_deps
    report = remove_items(
        [ItemRequest(kind, name)],
        cfg=built.base_cfg,
        state=_scoped(_in_roots(built.state_for(), roots), scope, agents),
        adapters_for=built.adapters_for,
        db=built.db,
        ctx=built.ctx_for({}),
        withdraw=parts.withdraw,
        options=RemoveOptions(dry_run=flags.dry_run),
    )
    status = cli_report.print_report(report, as_json=flags.common.json, quiet=flags.common.quiet)
    if flags.purge:
        say(PURGE_NOTICE, err=True)
    if status:
        raise typer.Exit(status)


# --- list and info -----------------------------------------------------------------------------


def _catalog(deps: InstallCliDeps, roots: Roots) -> Catalog:
    """The capped catalog of the configuration (a read: no engine, no database)."""
    return deps.config_for(roots, deps.environ()).catalog_for(None)


def _state(deps: InstallCliDeps, roots: Roots) -> InstalledState:
    parts = engine_of(deps, roots, gate_choice(yes=False, no_scan=False, prompt=deps.prompt))
    return _in_roots(parts.install_deps.state_for(), roots)


def _row_view(row: InstalledRow, name: str) -> dict[str, str | None]:
    return {
        "name": name,
        "plugin": row.plugin,
        "agent": row.agent,
        "scope": row.scope,
        "marketplace": row.marketplace,
        "version": row.version,
        "status": row.status,
    }


def _installed(kind: ItemKind, state: InstalledState) -> list[dict[str, str | None]]:
    """The live rows named by `kind`: a plugin once per agent and scope, a skill once per row."""
    seen: set[tuple[str, ...]] = set()
    views: list[dict[str, str | None]] = []
    for row in sorted(state.rows, key=lambda r: (r.plugin or "", r.skill or "", r.agent, r.scope)):
        name = row.plugin if kind == "plugin" else row.skill
        ident = (
            name or "",
            row.plugin or "",
            row.agent,
            row.scope,
            str(row.scope_root),
            row.marketplace,
        )
        if row.status == "removed" or name is None or ident in seen:
            continue
        seen.add(ident)
        views.append(_row_view(row, name))
    return views


def _available(kind: ItemKind, catalog: Catalog) -> list[dict[str, str | None]]:
    if kind == "plugin":
        return [
            {"name": plugin.name, "version": plugin.version, "tier": plugin.tier}
            for plugin in catalog.plugins
        ]
    return [
        {"name": skill.name, "plugin": plugin.name}
        for plugin in catalog.plugins
        for skill in plugin.skills
    ]


def _installed_line(view: dict[str, str | None], kind: ItemKind) -> str:
    origin = f" from {view['plugin']}" if kind == "skill" and view["plugin"] else ""
    return (
        f"{view['agent']:<8} {view['name']} {view['version']} ({view['scope']}) "
        f"{view['status']}{origin}"
    )


def _available_line(view: dict[str, str | None], kind: ItemKind) -> str:
    if kind == "plugin":
        return f"{view['name']} {view['version']} {view['tier'] or '-'}"
    return f"{view['name']} (plugin {view['plugin']})"


def _list(deps: InstallCliDeps, kind: ItemKind, available: bool, common: _Common) -> None:
    roots = deps.roots_for(common.home, common.cwd)
    views = (
        _available(kind, _catalog(deps, roots))
        if available
        else _installed(kind, _state(deps, roots))
    )
    if common.json:
        say_json({"kind": kind, "available": available, "items": views})
        return
    if not views:
        if not common.quiet:
            say(NOTHING_AVAILABLE if available else NOTHING_INSTALLED)
        return
    for view in views:
        say(_available_line(view, kind) if available else _installed_line(view, kind))


def _catalog_facts(kind: ItemKind, name: str, catalog: Catalog) -> list[dict[str, object]]:
    """What the catalog says about `name`: one entry per plugin or per skill of that name."""
    if kind == "plugin":
        plugin = catalog.plugin(name)
        if plugin is None:
            return []
        return [
            {
                "name": plugin.name,
                "version": plugin.version,
                "tier": plugin.tier,
                "area": plugin.area,
                "owners": list(plugin.owners),
                "skills": [skill.name for skill in plugin.skills],
                "depends_on": [dependency.name for dependency in plugin.dependencies],
                "path": plugin.rel_path,
            }
        ]
    return [
        {"name": skill.name, "plugin": skill.plugin, "path": skill.rel_path}
        for skill in catalog.skills_named(name)
    ]


def _fact_text(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) or "-"
    return "-" if value is None else str(value)


def _info(deps: InstallCliDeps, kind: ItemKind, name_text: str, common: _Common) -> None:
    name = _plain_name(kind, name_text)
    roots = deps.roots_for(common.home, common.cwd)
    facts = _catalog_facts(kind, name, _catalog(deps, roots))
    installed = [view for view in _installed(kind, _state(deps, roots)) if view["name"] == name]
    if not facts and not installed:
        shown = scrub_text(name)
        code = "E_UNKNOWN_PLUGIN" if kind == "plugin" else "E_UNKNOWN_SKILL"
        raise install_error(code, f"unknown {kind} {shown!r}", {"name": shown})
    if common.json:
        say_json({"kind": kind, "catalog": facts, "installed": installed})
        return
    for fact in facts:
        for label, value in fact.items():
            say(f"{label:<{TEXT_COLUMN}}{_fact_text(value)}")
    for view in installed:
        say(f"{'installed':<{TEXT_COLUMN}}{_installed_line(view, kind)}")


# --- the apps ----------------------------------------------------------------------------------


def _build_app(kind: ItemKind, deps: InstallCliDeps) -> typer.Typer:
    app = typer.Typer(add_completion=False, no_args_is_help=False, help=APP_HELP[kind])

    def add(
        name: PluginNameArgument,
        agent: AgentOption = None,
        scope: ScopeOption = DEFAULT_SCOPE,
        mode: ModeOption = DEFAULT_MODE,
        strict: StrictOption = False,
        force: ForceOption = False,
        dry_run: DryRunOption = False,
        no_sync: NoSyncOption = False,
        no_scan: NoScanOption = False,
        yes: YesOption = False,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        common = _Common(home, cwd, as_json, fmt, quiet)
        flags = _AddFlags(
            name, tuple(agent or ()), scope, mode, strict, force, dry_run, no_scan, yes, common
        )
        guarded(lambda: _add(deps, kind, flags))

    def remove(
        name: PluginNameArgument,
        agent: AgentOption = None,
        scope: ScopeOption = DEFAULT_SCOPE,
        dry_run: DryRunOption = False,
        purge: PurgeOption = False,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        common = _Common(home, cwd, as_json, fmt, quiet)
        flags = _RemoveFlags(name, tuple(agent or ()), scope, dry_run, purge, common)
        guarded(lambda: _remove(deps, kind, flags))

    def list_items(
        available: AvailableOption = False,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        common = _Common(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _list(deps, kind, available, common))

    def info(
        name: PluginNameArgument,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        common = _Common(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _info(deps, kind, name, common))

    # The NAME argument carries the help of its own kind (PLUGIN or SKILL): the annotation is
    # swapped for the one of `kind` before Typer reads the signature.
    commands: tuple[tuple[str, Callable[..., None]], ...] = (
        ("add", add),
        ("remove", remove),
        ("list", list_items),
        ("info", info),
    )
    for command_name, function in commands:
        if "name" in function.__annotations__:
            function.__annotations__["name"] = NAME_ARGUMENTS[kind]
        app.command(name=command_name, help=COMMAND_HELP[f"{kind} {command_name}"])(function)
    return app


def build_plugin_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The plugin app: `add NAME`, `remove NAME`, `list` and `info NAME` (`deps` None is inert)."""
    return _build_app("plugin", default_deps() if deps is None else deps)


def build_skill_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The skill app: `add NAME`, `remove NAME`, `list` and `info NAME` (`deps` None is inert)."""
    return _build_app("skill", default_deps() if deps is None else deps)
