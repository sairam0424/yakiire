"""The `mcp` command group: `call`, `list`, `search` and `register` over injected dependencies.

`build_mcp_app(deps)` returns the Typer group; `mcp_app` is that group over `default_deps()`. The
root command (`yakiire.cli`) mounts it over the members of `yakiire.wiring.mcp`, and imports this
module only when the group is built. This is the one file of the lane that may import `typer` and
`asyncio`, so `import yakiire` and `import yakiire.cli` stay cheap.

Everything the commands read from the process arrives through `McpCliDeps`: the settings, the
environment mapping, the roots, the command runner, the client factory, the audit events and the
function that drives a coroutine. `command_env`, when given, is the environment of the Codex command
of `register` (see `install.mcp.register`). `default_deps()` is inert in wave 2: it holds no ambient
state (its settings are the empty `McpConfig`, its environment is an empty mapping and never the
process one, its factory refuses with `E_GATEWAY_UNSUPPORTED`), and the roots and the runner are
lazy callables that nothing calls before the settings, URL and token checks have passed, with one
exception: an absolute token file needs `roots()` first, for the yakiire home.

Order of every network command (frozen contract, clause 6): parse the arguments, load the
settings, `check_direct`, `require_gateway_url`, `resolve_token`, then `factory(url, token)`, and
for `call` only then `state_dir_of(roots())` and the call. Every refusal comes before the factory
exists, so a refused command never builds a client. It calls `roots()` only when the settings
name an absolute token file.

The settings come from a company file, so every command, `register` too, loads them through
`_company_settings`, which applies `vet_company_gateway` before anything above uses them.

Output: `call` prints ONE line of compact ASCII JSON (the summary, keys in spec order), so a
control or bidirectional character in a result is escaped; the result itself is in the file. An
`isError` result still writes its file and exits 1. `list` and `search` print one line per item
(or compact JSON with `--json`); the human lines escape control characters.

Errors: an `InstallError` prints ONE stderr line `error: <CODE>: <message>` and exits with its own
status; any other exception prints only `error: E_GATEWAY_INTERNAL: unexpected <ErrorType>` and
exits with that code's status. No traceback, no exception text and no token ever reaches either
stream.

`register --agent A [--scope user|project] [--dry-run]` has no `--force` (CLI.md lists none; the
library keyword stays for tests). It builds the scope from the injected roots (a project scope
without a project root is `E_PATH_ESCAPE`), the server entry from the settings (the token is
only ever a variable NAME, and `env()` is never read), then hands both to `register_agent`.
stdout is the snippet followed by one `note: <text>` line per note; a Cursor merge puts a first
line `merged|unchanged|would merge: <path>`. A refused Cursor merge prints the snippet on stdout,
one `refused: <reason>` line on stderr and exits 1 (PROPOSAL); the file stays as it was.

PROPOSALS (each a one-line reversal): `list` without a server prints the server names, with one
its tools; a tool line is `name` (or `server/name` in a search), then a tab and the description
only when the description is not empty; `--json` output uses the same compact ASCII form as
`call`; the default runner takes the empty environment of `default_deps`, and `yakiire.wiring.mcp`
supplies the runner of the root command.
"""

import asyncio
import json
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Final

import typer

from yakiire.core.config import HOME_ENV
from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.install import exitmap
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.args import parse_args
from yakiire.install.mcp.call import CallEvents, McpCallSummary, run_mcp_call, state_dir_of
from yakiire.install.mcp.gateway import (
    GatewayClient,
    GatewayClientFactory,
    McpSettings,
    require_gateway_url,
)
from yakiire.install.mcp.register import RegisterOutcome, register_agent, server_record
from yakiire.install.mcp.summary import DEFAULT_PREVIEW_CHARS
from yakiire.install.mcp.token import resolve_token, vet_company_gateway
from yakiire.install.mcp.tools import DEFAULT_SEARCH_LIMIT, mcp_list, mcp_search, server_names
from yakiire.install.roots import Roots, Scope, default_roots
from yakiire.install.runner import CommandRunner, Runner
from yakiire.install.seam import AGENT_IDS, AgentId, ScopeRef, ToolInfo

__all__ = ["DEFAULT_TIMEOUT_S", "McpCliDeps", "build_mcp_app", "default_deps", "mcp_app"]

DEFAULT_TIMEOUT_S: Final = 60.0
_TAB: Final = "\t"
_CURSOR_HEADERS: Final = {"merged": "merged", "noop": "unchanged", "printed": "would merge"}
_DRY_RUN_COMMAND_NOTE: Final = "dry run: the command was not run"


@dataclass(frozen=True, slots=True)
class McpCliDeps:
    """Everything the `mcp` commands take from outside; each member is read when it is needed."""

    load_settings: Callable[[], McpSettings]
    env: Callable[[], Mapping[str, str]]
    roots: Callable[[], Roots]
    runner: Callable[[], CommandRunner]
    factory: GatewayClientFactory
    events: Callable[[], CallEvents | None]
    run: Callable[[Coroutine[Any, Any, Any]], Any] = asyncio.run
    command_env: Callable[[], Mapping[str, str]] | None = None


def _inert_settings() -> McpSettings:
    return McpConfig()


def _empty_env() -> Mapping[str, str]:
    return MappingProxyType({})


def _ambient_roots() -> Roots:
    return default_roots()


def _ambient_runner() -> CommandRunner:
    roots = default_roots()
    return Runner(env=_empty_env(), cwd=roots.cwd if roots.cwd is not None else roots.home)


def _no_transport(url: str, token: str | None) -> GatewayClient:
    raise install_error(
        "E_GATEWAY_UNSUPPORTED",
        "this release has no gateway transport",
        {"reason": "no_transport"},
    )


def _no_events() -> CallEvents | None:
    return None


def default_deps() -> McpCliDeps:
    """The wave 2 dependencies: building them reads nothing from the process and starts nothing."""
    return McpCliDeps(
        load_settings=_inert_settings,
        env=_empty_env,
        roots=_ambient_roots,
        runner=_ambient_runner,
        factory=_no_transport,
        events=_no_events,
    )


def _guarded(action: Callable[[], None]) -> None:
    """Run `action`; turn any failure into one stderr line and an exit status."""
    failure: InstallError
    try:
        action()
        return
    except typer.Exit:
        raise
    except InstallError as exc:
        failure = exc
    except Exception as exc:  # CancelledError and KeyboardInterrupt are not Exception
        failure = install_error(
            "E_GATEWAY_INTERNAL",
            f"unexpected {type(exc).__name__}",
            {"reason": "unexpected_error"},
        )
    typer.echo(f"error: {failure}", err=True)
    raise typer.Exit(failure.exit_code)  # outside the handler: no cause or context is chained


def _emit_json(value: object) -> None:
    typer.echo(json.dumps(value, separators=(",", ":"), ensure_ascii=True))


def _tool_json(tool: ToolInfo) -> dict[str, str]:
    return {"server": tool.server, "name": tool.name, "description": tool.description}


def _tool_line(tool: ToolInfo, *, qualified: bool) -> str:
    name = f"{tool.server}/{tool.name}" if qualified else tool.name
    head = printable(name)
    return f"{head}{_TAB}{printable(tool.description)}" if tool.description else head


def _home_of_roots(deps: McpCliDeps) -> Mapping[str, str]:
    """The state dir of the roots under its variable name, or nothing when no home is known (a
    relative `YAKIIRE_HOME` is a `ConfigError`), so that the token file is refused."""
    try:
        state_home = deps.roots().state_home
    except ConfigError:
        return _empty_env()
    return _empty_env() if state_home is None else {HOME_ENV: str(state_home)}


def _company_settings(deps: McpCliDeps) -> McpSettings:
    """The loaded settings, refused unless the company file's choices are allowed. The roots are
    read only for an absolute token file, whose folder is under the yakiire home."""
    settings = deps.load_settings()
    path = settings.token_file
    needs_home = path is not None and Path(path).is_absolute()
    vet_company_gateway(settings, _home_of_roots(deps) if needs_home else _empty_env())
    return settings


def _open_client(deps: McpCliDeps) -> GatewayClient:
    """Settings, URL, token, then the client: the refusals of a network command that has no file."""
    settings = _company_settings(deps)
    url = require_gateway_url(settings)
    resolved = resolve_token(settings, deps.env())
    return deps.factory(url, resolved.token)


@dataclass(frozen=True, slots=True)
class _CallRequest:
    server: str
    tool: str
    args_json: str | None
    args_file: Path | None
    pairs: Sequence[str]
    output: Path | None
    select: str | None
    preview_chars: int
    timeout_s: float
    direct: bool


def _run_call(deps: McpCliDeps, request: _CallRequest) -> None:
    args = parse_args(request.args_json, request.args_file, request.pairs)
    settings = _company_settings(deps)
    summary: McpCallSummary = deps.run(
        run_mcp_call(
            settings,
            deps.factory,
            deps.env(),
            request.server,
            request.tool,
            args,
            state_dir=lambda: state_dir_of(deps.roots()),
            out=request.output,
            preview_chars=request.preview_chars,
            select=request.select,
            timeout_s=request.timeout_s,
            direct=request.direct,
            events=deps.events(),
        )
    )
    _emit_json(summary.to_json())
    if summary.is_error:
        raise typer.Exit(exitmap.EXIT_FAILURE)


def _run_list(deps: McpCliDeps, server: str | None, as_json: bool) -> None:
    client = _open_client(deps)
    tools = deps.run(mcp_list(client, server))
    if server is None:
        names = server_names(tools)
        if as_json:
            _emit_json({"servers": list(names)})
            return
        for name in names:
            typer.echo(printable(name))
        return
    if as_json:
        _emit_json({"server": server, "tools": [_tool_json(tool) for tool in tools]})
        return
    for tool in tools:
        typer.echo(_tool_line(tool, qualified=False))


def _run_search(
    deps: McpCliDeps, query: str, server: str | None, limit: int, cursor: str | None, as_json: bool
) -> None:
    client = _open_client(deps)
    page = deps.run(mcp_search(client, query, server=server, limit=limit, cursor=cursor))
    if as_json:
        _emit_json(
            {"items": [_tool_json(tool) for tool in page.items], "next_cursor": page.next_cursor}
        )
        return
    for tool in page.items:
        typer.echo(_tool_line(tool, qualified=True))
    if page.next_cursor is not None:
        typer.echo(f"next-cursor: {page.next_cursor}")


def _parse_agent(value: str) -> AgentId:
    for agent_id in AGENT_IDS:
        if agent_id == value:
            return agent_id
    raise install_error(
        "E_GATEWAY_BAD_ARGS",
        "unknown agent: choose one of " + ", ".join(AGENT_IDS),
        {"reason": "unknown_agent"},
    )


def _parse_scope(value: str) -> Scope:
    if value == "user":
        return "user"
    if value == "project":
        return "project"
    raise install_error(
        "E_GATEWAY_BAD_ARGS",
        "unknown scope: choose user or project",
        {"reason": "unknown_scope"},
    )


def _scope_ref(roots: Roots, scope: Scope) -> ScopeRef:
    try:
        return ScopeRef(scope, roots.scope_root(scope))
    except ConfigError:
        raise install_error(
            "E_PATH_ESCAPE",
            "the scope root is not the root of the requested scope",
            {"reason": "scope_root"},
        ) from None


def _report_lines(outcome: RegisterOutcome, *, dry_run: bool) -> list[str]:
    """The stdout of a register that did not refuse: an optional Cursor header, the snippet, the
    notes. The snippet is built from the vetted URL and variable name, so it is printed as it is."""
    lines: list[str] = []
    header = _CURSOR_HEADERS.get(outcome.action)
    if outcome.agent == "cursor" and outcome.path is not None and header is not None:
        lines.append(f"{header}: {printable(str(outcome.path))}")
    lines.append(outcome.snippet)
    notes = (*outcome.notes, _DRY_RUN_COMMAND_NOTE) if dry_run and outcome.argv else outcome.notes
    lines.extend(f"note: {note}" for note in notes)
    return lines


def _run_register(deps: McpCliDeps, agent_value: str, scope_value: str, dry_run: bool) -> None:
    agent = _parse_agent(agent_value)
    scope = _parse_scope(scope_value)
    server = server_record(_company_settings(deps))
    roots = deps.roots()
    outcome = register_agent(
        agent,
        deps.runner(),
        server,
        _scope_ref(roots, scope),
        roots,
        dry_run=dry_run,
        command_env=None if deps.command_env is None else deps.command_env(),
    )
    if outcome.action == "refused":
        typer.echo(outcome.snippet)
        for note in outcome.notes:
            typer.echo(note, err=True)
        raise typer.Exit(exitmap.EXIT_FAILURE)
    for line in _report_lines(outcome, dry_run=dry_run):
        typer.echo(line)


_ServerArg = Annotated[str, typer.Argument(help="The gateway server name.")]
_ToolArg = Annotated[str, typer.Argument(help="The tool name on that server.")]
_ListServerArg = Annotated[
    str | None, typer.Argument(help="A server name: list its tools. Without one, list servers.")
]
_QueryArg = Annotated[str, typer.Argument(help="Words that every match must hold.")]
_JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]


def build_mcp_app(deps: McpCliDeps) -> typer.Typer:
    """The `mcp` group (call, list, search, register) over `deps`; a command reads when it runs."""
    app = typer.Typer(
        help="Call, list and search the tools of the MCP gateway, or register it with an agent.",
        no_args_is_help=True,
        add_completion=False,
        context_settings={"help_option_names": ["-h", "--help"]},
    )

    @app.command("call", help="Call one tool; the full result goes to a private file.")
    def call_command(
        server: _ServerArg,
        tool: _ToolArg,
        args: Annotated[
            str | None, typer.Option("--args", help="The tool arguments as a JSON object.")
        ] = None,
        args_file: Annotated[
            Path | None, typer.Option("--args-file", help="Read the JSON object from a file.")
        ] = None,
        arg: Annotated[
            list[str] | None,
            typer.Option("--arg", help="One KEY=VALUE string argument; repeat for more."),
        ] = None,
        output: Annotated[
            Path | None,
            typer.Option("-o", "--output", help="Write the result to this new file."),
        ] = None,
        select: Annotated[
            str | None, typer.Option("--select", help="Preview this dotted path of the result.")
        ] = None,
        preview_chars: Annotated[
            int, typer.Option("--preview-chars", help="Characters of the preview, 0 to 4096.")
        ] = DEFAULT_PREVIEW_CHARS,
        timeout: Annotated[
            float, typer.Option("--timeout", help="Seconds to wait for the gateway.")
        ] = DEFAULT_TIMEOUT_S,
        direct: Annotated[
            bool, typer.Option("--direct", help="Talk to the server without the gateway.")
        ] = False,
    ) -> None:
        request = _CallRequest(
            server, tool, args, args_file, arg or (), output, select, preview_chars, timeout, direct
        )
        _guarded(lambda: _run_call(deps, request))

    @app.command("list", help="List the gateway servers, or the tools of one server.")
    def list_command(server: _ListServerArg = None, as_json: _JsonOpt = False) -> None:
        _guarded(lambda: _run_list(deps, server, as_json))

    @app.command("search", help="Search the tools of all servers, or of one.")
    def search_command(
        query: _QueryArg,
        server: Annotated[
            str | None, typer.Option("--server", help="Search only this server.")
        ] = None,
        limit: Annotated[
            int, typer.Option("--limit", help="Results per page, 1 to 100.")
        ] = DEFAULT_SEARCH_LIMIT,
        cursor: Annotated[
            str | None, typer.Option("--cursor", help="The next-cursor of the page before.")
        ] = None,
        as_json: _JsonOpt = False,
    ) -> None:
        _guarded(lambda: _run_search(deps, query, server, limit, cursor, as_json))

    @app.command("register", help="Register the gateway with one agent, or print how to.")
    def register_command(
        agent: Annotated[
            str, typer.Option("--agent", help="One of: " + ", ".join(AGENT_IDS) + ".")
        ],
        scope: Annotated[str, typer.Option("--scope", help="user or project.")] = "user",
        dry_run: Annotated[
            bool, typer.Option("--dry-run", help="Show what would run or change; write nothing.")
        ] = False,
    ) -> None:
        _guarded(lambda: _run_register(deps, agent, scope, dry_run))

    return app


mcp_app = build_mcp_app(default_deps())
