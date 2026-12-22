"""The agent app: `list`, `detect` and `run AGENT` (W9-U6).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `build_agent_app(deps)` returns a Typer app of
three commands over the injected dependencies (`deps` None is the inert `default_deps()`, so every
command ends in the refusal "not wired in this build" until a later wave writes the composition
root). Every command takes its own `--home`, `--cwd`, `--json` or `--format` and `-q`, and every
one resolves its roots through `deps.roots_for`, so a bad `--home` or `--cwd` is refused the same
way everywhere.

LIST shows the five agents and the programs each one is found by. DETECT runs `detect.detect_agent`
(through `deps.runner_for`) for every agent, or for the agents named with `--agent` (`claude` is an
alias of `claude-code`). Neither starts a sync, writes a file or runs anything but
`<bin> --version`; the version text, a reason and a path are untrusted and are shown through
`cli_out`.

RUN brings ONE agent in line with the configuration, then replaces this process with it. The steps,
in this order:

1. the agent is parsed and the option pairs that make no sense are refused (usage error, exit 2):
   `--ephemeral` is for claude only and is a `--no-exec` feature only (no option of this build
   skips the native installs of a real claude run, so it promises nothing more);
2. the roots are resolved. `agent run` has no `--scope`: it covers the whole effective
   configuration of ONE agent, so there is no scope to check up front, and a configured row of a
   project scope without a project root is judged by the planner, as it is for `install`;
3. the exec preflight, only when the agent is to be started, BEFORE anything is read or written:
   for claude the argument rules of `core.proc_rules.claude_violation` (today they refuse every
   interactive claude start, so `agent run claude` without `--no-exec` ends here with
   E_AGENT_CMD_FAILED, exit 1, a fixed text and the index of the argument, never its text), then
   the detection of the binary (not found, or found but not runnable, is E_AGENT_CMD_FAILED too);
4. the background sync policy (`auto_sync.maybe_spawn_sync("agent run", ...)`, through the injected
   `deps.spawn`), unless `--no-sync` or `--no-exec`. PROPOSAL: a `--no-exec` run is a preview
   (the plan only, nothing written, nothing started), so it never starts a sync;
5. `run_items.reconcile_config(only_agent=A)`: only agent A is planned, gated and applied. With
   `--no-exec` the same call is a DRY RUN (the plan is printed and nothing is written). A failed
   reconcile never starts the agent: its report is printed and the run exits with
   `ApplyReport.exit_status` (a security class failure is 3), or with the error line of a typed
   error before the apply;
6. `--no-exec` prints the plan and exits 0; for claude with `--ephemeral` it also prints the
   `CLAUDE_CODE_PLUGIN_DIRS` value (the real folders of the plugins the plan holds for claude,
   joined with `os.pathsep`; only plugin ops, never the folder of a plugin for the sake of one
   skill) and `CLAUDE_CODE_SYNC_PLUGIN_INSTALL=1` when `-p` is in ARGS. Only those additions are
   printed, never the environment. Otherwise `core.proc.exec_replace` is the ONLY exec path:
   argv[0] is the detected absolute path, the folder of that path (resolved) is the one trusted
   folder, the environment is `deps.environ()` and the function that replaces the process is
   `deps.exec_fn`, so no test replaces the test run. `ProcRefused`, `ProgramNotFound` and any
   other `ProcError` are E_AGENT_CMD_FAILED (exit 1) with the program name and the index of the
   argument at most, never its text.

D-8: claude is vetted by the rows of `core.proc_rules` (twice: the preflight above and
`exec_replace` itself). The other agent programs (codex, opencode, cursor-agent or agent, gemini)
have no rows: `exec_replace` gives them the generic checks only (every string encodable and
without NUL, argv[0] a PROGRAM_NAMES name found in a trusted folder). A NUL in ARGS is therefore
refused when the agent is started, after the reconcile, and never reaches a process.

OPEN POINT for the owner: `exec_replace` has no working-folder argument, so the agent starts in the
folder yakiire was started in; `--cwd` only selects the roots (the project lookup).

Every engine module is imported inside a function body (IC-13). This module reads no process
environment, starts no process and writes no stream: `cli_report` and `cli_out` print, and a typed
error becomes one `error:` line through `cli_exit.guarded`.
"""

from __future__ import annotations

import json
import os
import re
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
    QuietOption,
    parse_agent,
    resolve_format,
)
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import InstallCliDeps, default_deps, engine_of
from yakiire.install.cli_exit import guarded, usage_error
from yakiire.install.cli_help import APP_HELP, ARGUMENT_HELP, COMMAND_HELP, OPTION_HELP
from yakiire.install.cli_install import AgentOption, NoSyncOption, StrictOption
from yakiire.install.cli_out import say, say_json
from yakiire.install.errors import install_error
from yakiire.install.seam import AGENT_IDS, AgentId

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from yakiire.install.add_skill import InstallResult
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_deps import ConfigBundle, EngineParts
    from yakiire.install.plan_model import InstallPlan
    from yakiire.install.roots import Roots
    from yakiire.install.seam import AgentDetection

__all__ = ["RunFlags", "build_agent_app", "run_agent"]

AGENT_RUN_COMMAND: Final = "agent run"
CLAUDE_AGENT: Final[AgentId] = "claude-code"
PLUGIN_DIRS_VARIABLE: Final = "CLAUDE_CODE_PLUGIN_DIRS"
SYNC_INSTALL_VARIABLE: Final = "CLAUDE_CODE_SYNC_PLUGIN_INSTALL"
PRINT_FLAG: Final = "-p"
MS_PER_SECOND: Final = 1000
CLI_AGENT_INDEX_PATTERN: Final = re.compile(r"argument number (\d+)")

EPHEMERAL_CLAUDE_ONLY: Final = "--ephemeral applies to claude only"
EPHEMERAL_NEEDS_NO_EXEC: Final = "--ephemeral is shown with --no-exec only"
CLAUDE_REFUSED: Final = "claude is not started: its argument number {index} is not an allowed shape"
NOT_FOUND_MESSAGE: Final = "{agent} is not found on the search path"
NOT_RUNNABLE_MESSAGE: Final = "{agent} was found but does not run"
NOT_STARTED_MESSAGE: Final = "{program} was not started: {kind}"
NOT_STARTED_AT: Final = "{program} was not started: {kind} at argument number {index}"

ArgsArgument = Annotated[
    list[str] | None, typer.Argument(metavar="ARGS", help=ARGUMENT_HELP["ARGS"], show_default=False)
]
AgentArgument = Annotated[str, typer.Argument(metavar="AGENT", help=ARGUMENT_HELP["AGENT"])]
NoExecOption = Annotated[bool, typer.Option("--no-exec", help=OPTION_HELP["--no-exec"])]
EphemeralOption = Annotated[bool, typer.Option("--ephemeral", help=OPTION_HELP["--ephemeral"])]


@dataclass(frozen=True, slots=True)
class _ReadFlags:
    """The raw values of `agent list` and `agent detect`."""

    agents: tuple[str, ...]
    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None


@dataclass(frozen=True, slots=True)
class RunFlags:
    """The raw values of `agent run`, before they are parsed."""

    agent: str
    args: tuple[str, ...]
    no_exec: bool
    ephemeral: bool
    no_sync: bool
    strict: bool
    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool


def _is_json(fmt: OutputFormat | None, as_json: bool) -> bool:
    return resolve_format(fmt, as_json) is OutputFormat.JSON


# --- list and detect ---------------------------------------------------------------------------


def _agents_of(values: tuple[str, ...]) -> tuple[AgentId, ...]:
    """The agents named with `--agent` (an alias is accepted), or every agent."""
    if not values:
        return AGENT_IDS
    return tuple(dict.fromkeys(parse_agent(value) for value in values))


def _list(deps: InstallCliDeps, flags: _ReadFlags) -> None:
    from yakiire.install.capabilities import capabilities_for

    deps.roots_for(flags.home, flags.cwd)
    rows = [(agent, capabilities_for(agent).detect_binaries) for agent in AGENT_IDS]
    if _is_json(flags.fmt, flags.as_json):
        say_json({"agents": [{"agent": agent, "binaries": list(names)} for agent, names in rows]})
        return
    for agent, names in rows:
        say(f"{agent:<12} {', '.join(names)}")


def _detect_line(agent: AgentId, found: AgentDetection) -> str:
    if not found.found:
        return f"{agent:<12} not found"
    shown = f"{agent:<12} found     {found.path}"
    if not found.runnable:
        return f"{shown}  does not run ({found.reason})"
    return f"{shown}  {found.version or '-'}"


def _detect_json(agent: AgentId, found: AgentDetection) -> dict[str, object]:
    return {
        "agent": agent,
        "found": found.found,
        "path": None if found.path is None else str(found.path),
        "version": found.version,
        "runnable": found.runnable,
        "reason": found.reason,
    }


def _detect(deps: InstallCliDeps, flags: _ReadFlags) -> None:
    from yakiire.install.detect import detect_agent

    agents = _agents_of(flags.agents)
    roots = deps.roots_for(flags.home, flags.cwd)
    environ = deps.environ()
    runner = deps.runner_for(roots)
    found = [(agent, detect_agent(agent, environ, runner)) for agent in agents]
    if _is_json(flags.fmt, flags.as_json):
        say_json({"agents": [_detect_json(agent, seen) for agent, seen in found]})
        return
    for agent, seen in found:
        say(_detect_line(agent, seen))


# --- run: the preflight ------------------------------------------------------------------------


def _refuse_option_pairs(flags: RunFlags, agent: AgentId) -> None:
    if flags.ephemeral and agent != CLAUDE_AGENT:
        usage_error(EPHEMERAL_CLAUDE_ONLY)
    if flags.ephemeral and not flags.no_exec:
        usage_error(EPHEMERAL_NEEDS_NO_EXEC)


def _refuse_claude_shape(args: tuple[str, ...]) -> None:
    """The rows of `core.proc_rules` for claude: a violation is a refusal before any change."""
    from yakiire.core.proc_rules import claude_violation

    violation = claude_violation(args)
    if violation is not None:
        index = violation[0]
        raise install_error(
            "E_AGENT_CMD_FAILED",
            CLAUDE_REFUSED.format(index=index),
            {"reason": "claude_rules", "index": index},
        )


def _binary_of(
    deps: InstallCliDeps, roots: Roots, agent: AgentId, environ: Mapping[str, str]
) -> Path:
    """The detected binary of `agent`; not found, or found and not runnable, is a refusal."""
    from yakiire.install.detect import detect_agent

    found = detect_agent(agent, environ, deps.runner_for(roots))
    if not found.found or found.path is None:
        raise install_error(
            "E_AGENT_CMD_FAILED", NOT_FOUND_MESSAGE.format(agent=agent), {"reason": "not_found"}
        )
    if not found.runnable:
        raise install_error(
            "E_AGENT_CMD_FAILED",
            NOT_RUNNABLE_MESSAGE.format(agent=agent),
            {"reason": "not_runnable", "detail": found.reason},
        )
    return found.path


def _preflight(
    deps: InstallCliDeps,
    roots: Roots,
    agent: AgentId,
    environ: Mapping[str, str],
    args: tuple[str, ...],
) -> Path:
    if agent == CLAUDE_AGENT:
        _refuse_claude_shape(args)
    return _binary_of(deps, roots, agent, environ)


# --- run: sync, reconcile, show and exec -------------------------------------------------------


def _maybe_sync(
    deps: InstallCliDeps,
    roots: Roots,
    bundle: ConfigBundle,
    environ: Mapping[str, str],
    *,
    no_sync: bool,
) -> None:
    """Let the sync policy decide whether one background sync starts, through `deps.spawn` only."""
    if no_sync:
        return
    from yakiire.install import auto_sync

    state_dir = auto_sync.state_dir_of(roots)
    last_ok_at = (
        None
        if state_dir is None
        else auto_sync.read_last_ok_at(state_dir, bundle.cfg.marketplace.name)
    )
    auto_sync.maybe_spawn_sync(
        AGENT_RUN_COMMAND,
        docs=bundle.docs,
        cfg=bundle.cfg,
        roots=roots,
        no_sync=no_sync,
        last_ok_at=last_ok_at,
        now=deps.clock.now_ms() / MS_PER_SECOND,
        spawn=deps.spawn,
        environ=environ,
    )


def _reconcile(
    deps: InstallCliDeps, roots: Roots, agent: AgentId, flags: RunFlags
) -> tuple[InstallResult, EngineParts]:
    """Plan, gate and apply the configuration for `agent` ONLY (a dry run under `--no-exec`)."""
    from yakiire.install.run_items import ReconcileOptions, reconcile_config

    choice = gate_choice(yes=False, no_scan=False, prompt=deps.prompt)
    parts = engine_of(deps, roots, choice)
    options = ReconcileOptions(only_agent=agent, dry_run=flags.no_exec, strict=flags.strict)
    result = reconcile_config(
        deps=parts.install_deps, engine=parts, choice=choice, options=options, roots=roots
    )
    return result, parts


def _ephemeral_env(plan: InstallPlan, catalog: Catalog, args: tuple[str, ...]) -> dict[str, str]:
    """The additions of a claude `--ephemeral` run: the folders of the plugins the plan holds."""
    names = dict.fromkeys(
        op.name
        for op in plan.ops
        if op.kind == "plugin" and op.agent == CLAUDE_AGENT and op.op != "remove"
    )
    folders = [str(plugin.path) for name in names if (plugin := catalog.plugin(name)) is not None]
    env: dict[str, str] = {}
    if folders:
        env[PLUGIN_DIRS_VARIABLE] = os.pathsep.join(folders)
    if PRINT_FLAG in args:
        env[SYNC_INSTALL_VARIABLE] = "1"
    return env


def _show_plan(plan: InstallPlan, roots: Roots, env: Mapping[str, str], *, as_json: bool) -> None:
    """The `--no-exec` output: the plan, then only the environment additions of the run."""
    if as_json:
        from yakiire.install.plan_render import render_plan_json

        say_json({"plan": json.loads(render_plan_json(plan, roots)), "env": dict(env)})
        return
    cli_report.print_plan(plan, roots, as_json=False)
    for name, value in env.items():
        say(f"env      {name}={value}")


def _not_started(program: str, error: Exception) -> Exception:
    """E_AGENT_CMD_FAILED for a `core.proc` refusal: the program and an argument index only."""
    from yakiire.core.proc import ProcRefused, ProgramNotFound

    kind = "refused" if isinstance(error, ProcRefused) else "failed"
    kind = "not found" if isinstance(error, ProgramNotFound) else kind
    seen = CLI_AGENT_INDEX_PATTERN.search(str(error))
    text = (
        NOT_STARTED_MESSAGE.format(program=program, kind=kind)
        if seen is None
        else NOT_STARTED_AT.format(program=program, kind=kind, index=seen.group(1))
    )
    return install_error("E_AGENT_CMD_FAILED", text, {"reason": kind.replace(" ", "_")})


def _start(
    deps: InstallCliDeps, binary: Path, args: tuple[str, ...], environ: Mapping[str, str]
) -> None:
    """Replace this process with the agent, through `core.proc.exec_replace` and nothing else."""
    from yakiire.core.proc import ProcError, exec_replace

    try:
        exec_replace(
            [str(binary), *args],
            dict(environ),
            trusted_dirs=(os.path.realpath(binary.parent),),
            execvpe=deps.exec_fn,
        )
    except ProcError as error:
        raise _not_started(binary.name, error) from None


def run_agent(deps: InstallCliDeps, flags: RunFlags) -> None:
    """Bring one agent in line with the configuration, then start it (see the module)."""
    as_json = _is_json(flags.fmt, flags.as_json)
    agent = parse_agent(flags.agent)
    _refuse_option_pairs(flags, agent)
    roots = deps.roots_for(flags.home, flags.cwd)
    environ = deps.environ()
    binary = None if flags.no_exec else _preflight(deps, roots, agent, environ, flags.args)
    if not flags.no_exec:
        _maybe_sync(deps, roots, deps.config_for(roots, environ), environ, no_sync=flags.no_sync)
    result, parts = _reconcile(deps, roots, agent, flags)
    if binary is None:
        catalog = parts.install_deps.catalog_for(None) if flags.ephemeral else None
        env = {} if catalog is None else _ephemeral_env(result.plan, catalog, flags.args)
        _show_plan(result.plan, roots, env, as_json=as_json)
        return
    if result.report is None:
        raise ValueError("a run that applied has a report")
    status = cli_report.print_report(result.report, as_json=as_json, quiet=flags.quiet)
    if status:
        raise typer.Exit(status)
    _start(deps, binary, flags.args, environ)


# --- the app -----------------------------------------------------------------------------------


def _bind_list(deps: InstallCliDeps) -> Callable[..., None]:
    def list_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _ReadFlags((), home, cwd, as_json, fmt)
        guarded(lambda: _list(deps, flags))

    return list_command


def _bind_detect(deps: InstallCliDeps) -> Callable[..., None]:
    def detect_command(
        agent: AgentOption = None,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _ReadFlags(tuple(agent or ()), home, cwd, as_json, fmt)
        guarded(lambda: _detect(deps, flags))

    return detect_command


def _bind_run(deps: InstallCliDeps) -> Callable[..., None]:
    def run_command(
        agent: AgentArgument,
        args: ArgsArgument = None,
        no_exec: NoExecOption = False,
        ephemeral: EphemeralOption = False,
        no_sync: NoSyncOption = False,
        strict: StrictOption = False,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = RunFlags(
            agent,
            tuple(args or ()),
            no_exec,
            ephemeral,
            no_sync,
            strict,
            home,
            cwd,
            as_json,
            fmt,
            quiet,
        )
        guarded(lambda: run_agent(deps, flags))

    return run_command


def build_agent_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The agent app: `list`, `detect` and `run` (`deps` None is the inert `default_deps()`)."""
    bound = default_deps() if deps is None else deps
    app = typer.Typer(add_completion=False, no_args_is_help=False, help=APP_HELP["agent"])
    app.command(name="list", help=COMMAND_HELP["agent list"])(_bind_list(bound))
    app.command(name="detect", help=COMMAND_HELP["agent detect"])(_bind_detect(bound))
    app.command(name="run", help=COMMAND_HELP["agent run"])(_bind_run(bound))
    return app
