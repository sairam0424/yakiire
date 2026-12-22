"""`yakiire install [REF...]`: the one command of the install app (W9-U5a).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `install_command` is the command function
over the inert `default_deps()`; wave 15 mounts it with `app.command("install")(install_command)`
or, with real dependencies, `app.command("install")(bind_install_command(deps))`.
`build_install_app(deps)` is the same command as a one-command Typer app.

WHAT A RUN DOES. With no REF the request IS the whole effective configuration
(`run_items.reconcile_config`). With REFs, each one is planned, gated and applied ALONE: a
`plugin:NAME[@MARKETPLACE][==VERSION]` goes through `run_items.install_plugin`, a `skill:NAME` goes
through `add_skill.add_skill`, and a bare name becomes one of the two in `cli_args.resolve_bare_ref`
(both is E_AMBIGUOUS_REF, neither is E_UNKNOWN_PLUGIN, exit 2). A run with several REFs or agents
is a loop over those calls, never a wider call, and the shown result is ONE merged plan or report,
so the exit status is decided once (`ApplyReport.exit_status`). A failure in the middle shows what
was done first, then the error line, with the exit status of that error.

THE GATE. `cli_ask.gate_choice(yes, no_scan, prompt)` is the one helper that makes the answerers
and `deps.engine_for` builds `InstallDeps` FROM them (`cli_deps.engine_of` checks it). `--yes`
answers an ordinary question only. `--no-scan` reaches the gate as the override asker and in
`PlanOptions`, it is answered by a prompt and nothing else, and the gate ALWAYS runs: with no prompt
a request that needs the override ends in E_SECURITY_GATE, exit 3. `--yes` is a PROPOSAL (spec 4.1
has no such option); deleting the option and its help line removes it.

SKILL REQUESTS take only `--agent`, `--scope`, `--dry-run`, `--no-scan` and `--yes`:
`add_skill.add_skill` has no strict, force or mode of its own, so `--strict`, `--force` and
`--mode` with a skill request are REFUSED (usage error, exit 2, before anything is planned) and
never dropped without a word. `--prune` and `--frozen` are the whole-config run's: with a REF they
are refused too, and `--prune` with `--agent` is refused (a prune removes rows of every agent).
`--scope` is the scope of the REFs: a run without a REF reconciles the whole effective
configuration (user and project rows alike, `ReconcileOptions` has no scope and `prune_items`
has no scope filter), so ANY explicit `--scope` there, `--scope user` too, is refused with a
fixed usage error before anything is planned (the parameter source of the command line tells an
explicit use from the default, so the frozen help keeps `[default: user]`; PROPOSAL, the spec
text does not say that `--scope` narrows a whole-config run). It is never dropped without a word.

A `plugin:NAME==VERSION` pin names the version of the row, so it must equal the version the
catalog carries: a different pin is `E_VERSION_CONFLICT` (exit 2). Every pin of the run is
compared before the first REF is planned, so a wrong pin in a later REF writes nothing. A pin
that a LAYER declares is compared the same way inside `run_items` (the whole-config run, and a
REF install of that plugin): the planner records a layer pin in the row too. PROPOSAL: the spec
text (`version = pin or entry.version`) does not compare a pin with the catalog.

`--strict` is passed in `PlanOptions`; the planner of this build is given no skill traits by
`run_items`, so the library's E_UNENFORCED_CONTROL (exit 3) has nothing to refuse on yet.

THE SYNC. After a run that was not a dry run, and unless `--no-sync`, the policy of
`auto_sync.maybe_spawn_sync("install", ...)` decides whether one background sync is started, always
through the injected `deps.spawn`. PROPOSAL: the policy runs after any apply that ran, also one
with failed ops (exit 3 or 4), because the freshness of the marketplace does not depend on one
failed op; it does not run after a typed error that stopped the run, after a dry run or with
`--no-sync`.

Every engine module is imported inside a function body (IC-13). Output goes through `cli_report`
and `cli_out` only; a typed error becomes one `error:` line through `cli_exit.guarded`.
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
    resolve_bare_ref,
    resolve_format,
)
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import InstallCliDeps, default_deps, engine_of
from yakiire.install.cli_exit import guarded, usage_error
from yakiire.install.cli_help import ARGUMENT_HELP, COMMAND_HELP, OPTION_HELP
from yakiire.install.roots import Scope
from yakiire.install.seam import AgentId, ItemKind, ModeRequest

if TYPE_CHECKING:
    from collections.abc import Callable

    from yakiire.install.add_skill import InstallResult
    from yakiire.install.cli_ask import GateChoice
    from yakiire.install.cli_deps import EngineParts
    from yakiire.install.roots import Roots

__all__ = ["bind_install_command", "build_install_app", "install_command"]

SKILL_OPTIONS_REFUSED: Final = "--strict, --force and --mode do not apply to a skill request"
WHOLE_CONFIG_OPTIONS_REFUSED: Final = "--prune and --frozen apply only to a run without references"
PRUNE_AGENT_REFUSED: Final = (
    "--prune removes the rows of every agent, so it cannot be combined with --agent"
)
SCOPE_NEEDS_REF: Final = (
    "--scope applies only to a run with references; the whole configuration names its own scopes"
)
DEFAULT_SCOPE: Final = "user"
DEFAULT_SOURCE: Final = "DEFAULT"
DEFAULT_MODE: Final = "auto"
MS_PER_SECOND: Final = 1000

RefsArgument = Annotated[
    list[str] | None, typer.Argument(metavar="REF", help=ARGUMENT_HELP["REF"], show_default=False)
]
AgentOption = Annotated[list[str] | None, typer.Option("--agent", help=OPTION_HELP["--agent"])]
ScopeOption = Annotated[str, typer.Option("--scope", help=OPTION_HELP["--scope"])]
ModeOption = Annotated[str, typer.Option("--mode", help=OPTION_HELP["--mode"])]
StrictOption = Annotated[bool, typer.Option("--strict", help=OPTION_HELP["--strict"])]
ForceOption = Annotated[bool, typer.Option("--force", help=OPTION_HELP["--force"])]
PruneOption = Annotated[bool, typer.Option("--prune", help=OPTION_HELP["--prune"])]
FrozenOption = Annotated[bool, typer.Option("--frozen", help=OPTION_HELP["--frozen"])]
DryRunOption = Annotated[bool, typer.Option("--dry-run", help=OPTION_HELP["--dry-run"])]
NoSyncOption = Annotated[bool, typer.Option("--no-sync", help=OPTION_HELP["--no-sync"])]
NoScanOption = Annotated[bool, typer.Option("--no-scan", help=OPTION_HELP["--no-scan"])]
YesOption = Annotated[bool, typer.Option("--yes", help=OPTION_HELP["--yes"])]


@dataclass(frozen=True, slots=True)
class _Target:
    """One item of the request: a plugin or a skill, after a bare name has been resolved."""

    kind: ItemKind
    name: str
    marketplace: str | None = None
    version: str | None = None


@dataclass(frozen=True, slots=True)
class _Work:
    """What was asked, parsed: the targets (none means the whole config) and the flags."""

    targets: tuple[_Target, ...]
    agents: tuple[AgentId, ...]
    scope: Scope
    mode: ModeRequest
    strict: bool
    force: bool
    prune: bool
    frozen: bool
    dry_run: bool


@dataclass(frozen=True, slots=True)
class _Flags:
    """The raw values of the command line, before they are parsed."""

    refs: tuple[str, ...]
    agents: tuple[str, ...]
    scope: str
    mode: str
    strict: bool
    force: bool
    prune: bool
    frozen: bool
    dry_run: bool
    no_sync: bool
    no_scan: bool
    yes: bool
    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool
    scope_explicit: bool


def _was_given(ctx: typer.Context, name: str) -> bool:
    """True when the option `name` was set by anything but its default value."""
    source = ctx.get_parameter_source(name)
    return source is not None and source.name != DEFAULT_SOURCE


def _refuse_conflicts(flags: _Flags, refs: tuple[ParsedRef, ...]) -> None:
    """Refuse the combinations that would plan or apply more than was asked, before any planning.

    Also refuses an option that would be dropped: an explicit `--scope` without a REF.
    """
    if refs and (flags.prune or flags.frozen):
        usage_error(WHOLE_CONFIG_OPTIONS_REFUSED)
    if not refs and flags.scope_explicit:
        usage_error(SCOPE_NEEDS_REF)
    if flags.prune and flags.agents:
        usage_error(PRUNE_AGENT_REFUSED)


def _targets(refs: tuple[ParsedRef, ...], parts: EngineParts) -> tuple[_Target, ...]:
    """The items of the request; a bare name is looked up once, in the catalog of the run."""
    found: list[_Target] = []
    for ref in refs:
        if ref.kind == "bare":
            item = resolve_bare_ref(ref.name, parts.install_deps.catalog_for(None))
            found.append(_Target(item.kind, item.name))
        else:
            found.append(_Target(ref.kind, ref.name, ref.marketplace, ref.version))
    return tuple(found)


def _refuse_wrong_pins(targets: tuple[_Target, ...], parts: EngineParts) -> None:
    """Compare every plugin pin with the catalog before any REF is planned or applied."""
    from yakiire.install.run_items import require_pin_matches

    deps = parts.install_deps
    pinned = [
        target
        for target in targets
        if target.kind == "plugin"
        and target.version is not None
        and target.marketplace in (None, deps.configured_marketplace)
    ]
    if not pinned:
        return
    catalog = deps.catalog_for(None)
    for target in pinned:
        require_pin_matches(target.name, target.version, catalog)


def _refuse_skill_options(work: _Work) -> None:
    has_skill = any(target.kind == "skill" for target in work.targets)
    if has_skill and (work.strict or work.force or work.mode != DEFAULT_MODE):
        usage_error(SKILL_OPTIONS_REFUSED)


def _install_target(
    target: _Target,
    agent: AgentId | None,
    work: _Work,
    parts: EngineParts,
    roots: Roots,
    choice: GateChoice,
) -> InstallResult:
    """One item for one agent (None is every detected agent), through its own library call."""
    if target.kind == "skill":
        from yakiire.install.add_skill import add_skill

        return add_skill(
            target.name,
            scope=work.scope,
            agent=agent,
            dry_run=work.dry_run,
            roots=roots,
            deps=parts.install_deps,
        )
    from yakiire.install.run_items import install_plugin

    return install_plugin(
        target.name,
        scope=work.scope,
        agent=agent,
        dry_run=work.dry_run,
        roots=roots,
        marketplace=target.marketplace,
        version=target.version,
        mode=work.mode,
        strict=work.strict,
        force=work.force,
        deps=parts.install_deps,
        choice=choice,
    )


def _reconcile(
    work: _Work, parts: EngineParts, roots: Roots, choice: GateChoice, results: list[InstallResult]
) -> None:
    from yakiire.install.run_items import ReconcileOptions, reconcile_config

    for only_agent in work.agents or (None,):
        options = ReconcileOptions(
            prune=work.prune,
            force=work.force,
            frozen=work.frozen,
            dry_run=work.dry_run,
            only_agent=only_agent,
            mode=work.mode,
            strict=work.strict,
        )
        results.append(
            reconcile_config(
                deps=parts.install_deps, engine=parts, choice=choice, options=options, roots=roots
            )
        )


def _execute(
    work: _Work, parts: EngineParts, roots: Roots, choice: GateChoice, results: list[InstallResult]
) -> None:
    if not work.targets:
        _reconcile(work, parts, roots, choice, results)
        return
    for target in work.targets:
        for agent in work.agents or (None,):
            results.append(_install_target(target, agent, work, parts, roots, choice))


def _show(
    results: list[InstallResult], roots: Roots, *, dry_run: bool, as_json: bool, quiet: bool
) -> int:
    """Print the merged plan (dry run) or report and give the exit status of the run."""
    if not results:
        return 0
    if dry_run:
        cli_report.print_plan(
            cli_report.merge_plans(result.plan for result in results), roots, as_json=as_json
        )
        return 0
    reports = [result.report for result in results if result.report is not None]
    return cli_report.print_report(cli_report.merge_reports(reports), as_json=as_json, quiet=quiet)


def _spawn_sync(deps: InstallCliDeps, roots: Roots) -> None:
    """Let the sync policy decide whether one background sync starts (never on its own)."""
    from yakiire.install import auto_sync

    environ = deps.environ()
    bundle = deps.config_for(roots, environ)
    state_dir = auto_sync.state_dir_of(roots)
    last_ok_at = (
        None if state_dir is None else auto_sync.read_trusted_last_ok_at(state_dir, bundle.docs)
    )
    auto_sync.maybe_spawn_sync(
        "install",
        docs=bundle.docs,
        cfg=bundle.cfg,
        roots=roots,
        no_sync=False,
        last_ok_at=last_ok_at,
        now=deps.clock.now_ms() / MS_PER_SECOND,
        spawn=deps.spawn,
        environ=environ,
    )


def _run(deps: InstallCliDeps, flags: _Flags) -> None:
    as_json = resolve_format(flags.fmt, flags.as_json) is OutputFormat.JSON
    agents = tuple(dict.fromkeys(parse_agent(value) for value in flags.agents))
    scope = parse_scope(flags.scope)
    mode = parse_mode(flags.mode)
    refs = tuple(parse_ref(text) for text in flags.refs)
    _refuse_conflicts(flags, refs)
    roots = deps.roots_for(flags.home, flags.cwd)
    require_project_root(scope, roots)
    choice = gate_choice(yes=flags.yes, no_scan=flags.no_scan, prompt=deps.prompt)
    parts = engine_of(deps, roots, choice)
    work = _Work(
        _targets(refs, parts),
        agents,
        scope,
        mode,
        flags.strict,
        flags.force,
        flags.prune,
        flags.frozen,
        flags.dry_run,
    )
    _refuse_skill_options(work)
    _refuse_wrong_pins(work.targets, parts)
    results: list[InstallResult] = []
    try:
        _execute(work, parts, roots, choice, results)
    except Exception:
        _show(results, roots, dry_run=work.dry_run, as_json=as_json, quiet=flags.quiet)
        raise
    status = _show(results, roots, dry_run=work.dry_run, as_json=as_json, quiet=flags.quiet)
    if not work.dry_run and not flags.no_sync:
        _spawn_sync(deps, roots)
    if status:
        raise typer.Exit(status)


def bind_install_command(deps: InstallCliDeps) -> Callable[..., None]:
    """The command function of `yakiire install`, bound to `deps`."""

    def install_command(
        ctx: typer.Context,
        refs: RefsArgument = None,
        agent: AgentOption = None,
        scope: ScopeOption = DEFAULT_SCOPE,
        mode: ModeOption = DEFAULT_MODE,
        strict: StrictOption = False,
        force: ForceOption = False,
        prune: PruneOption = False,
        frozen: FrozenOption = False,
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
        flags = _Flags(
            tuple(refs or ()),
            tuple(agent or ()),
            scope,
            mode,
            strict,
            force,
            prune,
            frozen,
            dry_run,
            no_sync,
            no_scan,
            yes,
            home,
            cwd,
            as_json,
            fmt,
            quiet,
            _was_given(ctx, "scope"),
        )
        guarded(lambda: _run(deps, flags))

    install_command.__doc__ = COMMAND_HELP["install"]
    return install_command


# The command over the inert dependencies; a later wave mounts it, or its bound twin.
install_command = bind_install_command(default_deps())


def build_install_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The install app: ONE command, `yakiire install [REF...]` (`deps` None is inert)."""
    app = typer.Typer(add_completion=False, no_args_is_help=False)
    app.command(name="install", help=COMMAND_HELP["install"])(
        bind_install_command(default_deps() if deps is None else deps)
    )
    return app
