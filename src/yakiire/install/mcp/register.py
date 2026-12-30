"""`mcp register`: one entry for the gateway in each agent's own way (spec 2.7, CLI.md section 3).

What each agent gets is fixed by what is known about its config:

- Codex: the real command `codex mcp add NAME --url URL --bearer-token-env-var VAR`, run through
  the injected runner (the argv holds the NAME of the variable, never its value). `codex mcp add`
  edits the user config, so the project scope is refused (PROPOSAL). It replaces an entry of the
  same name, so `config.toml` is read first: the same entry is a `noop`; another one, or a file
  that cannot be read, is `refused` unless `force` is given. The command is told the directory
  that was read: with a `CODEX_HOME` that is not `~/.codex`, or with `command_env`, the runner is
  handed exactly `command_env` plus that `CODEX_HOME`. An explicit environment replaces the
  runner's own, so such a caller passes what the command needs (`PATH`, `HOME`) in
  `command_env`. The wired runner takes `HOME` and the folder variables from its roots, so there a
  `CODEX_HOME` at its default stays unset unless the user wrote it.
- Cursor: a merge into `<scope_root>/.cursor/mcp.json`, atomic or not at all. A file the strict
  parse cannot vouch for is reported as `refused` with the snippet to paste by hand.
- Claude Code, OpenCode and Gemini: the text is printed and nothing is written. Header
  interpolation in Claude and Gemini is unverified (K-S03-10), and an OpenCode config may be JSONC,
  so no automatic edit is made.

The adapters are built here from the runner: `ADAPTER_FACTORIES` still builds a plain
`SkillsDirAdapter` for Cursor and Gemini, which has no `register_mcp`. The scope is checked before
anything else, so a wrong scope root touches nothing and starts nothing. Every printed text is
built from the vetted URL and the vetted variable NAME; nothing here reads the environment.

A dry run plans and writes nothing. Under a dry run a Cursor merge that would write is `printed`;
a plan that is a no-op stays `noop` and a refused one stays `refused` (PROPOSAL), because nothing
would be written in either case and the report says why.
"""

import json
import os
import shlex
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.install.adapters.base import vet_gateway_url, vet_token_env
from yakiire.install.adapters.claude import read_small_regular
from yakiire.install.adapters.codex import CONFIG_DIR_NAME, CodexAdapter, mcp_add_argv
from yakiire.install.adapters.cursor import CursorAdapter
from yakiire.install.adapters.gemini import GeminiAdapter
from yakiire.install.adapters.jsonmerge import ENTRY_KEY, snippet_text
from yakiire.install.errors import install_error
from yakiire.install.mcp.gateway import McpSettings, require_gateway_url
from yakiire.install.mcp.scope import check_scope
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandOutput, CommandRunner
from yakiire.install.seam import AGENT_IDS, AgentId, McpServerRecord, ScopeRef

__all__ = ["RegisterAction", "RegisterOutcome", "register_agent", "server_record", "snippet_for"]

RegisterAction = Literal["ran", "merged", "noop", "printed", "refused"]

SERVER_NAME: Final = ENTRY_KEY
CLAUDE_COMMAND: Final = ("claude", "mcp", "add-json", SERVER_NAME)
CODEX_CONFIG_VARIABLE: Final = "CODEX_HOME"
CODEX_CONFIG_FILE: Final = "config.toml"
CODEX_SERVERS_TABLE: Final = "mcp_servers"
MAX_CODEX_CONFIG_BYTES: Final = 1024 * 1024
# Written out or left out, these mean the same to Codex.
CODEX_ENTRY_DEFAULTS: Final[Mapping[str, bool]] = {"enabled": True, "required": False}
CODEX_SAME_NOTE: Final = "already registered: nothing was run"
CODEX_REPLACE_NOTE: Final = (
    "nothing was run; to replace it, run `codex mcp remove yakiire` and register again"
)
INTERPOLATION_NOTE: Final = "header interpolation is unverified (K-S03-10)"
OPENCODE_NOTE: Final = "the OpenCode config may be JSONC, so it is never edited automatically"
BEARER_PREFIX: Final = "Bear" + "er "


@dataclass(frozen=True, slots=True)
class RegisterOutcome:
    """What `register_agent` did or would do. `argv` is the Codex command, `path` the file that
    was merged or would be (Cursor) or that the command edits (Codex), `snippet` the text for a
    person, `notes` short remarks for the caller to print."""

    agent: AgentId
    action: RegisterAction
    snippet: str
    argv: tuple[str, ...] | None
    path: Path | None
    notes: tuple[str, ...]


class _InEnv:
    """`runner`, with every command run in `env`."""

    def __init__(self, runner: CommandRunner, env: Mapping[str, str]) -> None:
        self._runner = runner
        self._env = dict(env)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandOutput:
        return self._runner.run(argv, cwd=cwd, env=self._env)


class _NoProcess:
    """The runner of a pure snippet: any attempt to start a process is an internal error."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandOutput:
        raise install_error(
            "E_GATEWAY_INTERNAL",
            "a snippet never starts a process",
            {"reason": "no_process_allowed"},
        )


def server_record(settings: McpSettings) -> McpServerRecord:
    """The `yakiire` entry for the configured gateway: the vetted URL and the NAME of the
    credential variable (the default name when none is set). No URL is
    `E_GATEWAY_NOT_CONFIGURED`; a refusal never echoes a configured value."""
    url = require_gateway_url(settings)
    return McpServerRecord(SERVER_NAME, url, vet_token_env(settings.token_env))


def snippet_for(agent: AgentId, server: McpServerRecord) -> str:
    """The text to hand a person for `agent`, built from the vetted URL and variable NAME only.
    Pure: no file is read, no process is started, the environment is not looked at."""
    _require_agent(agent)
    builders: Mapping[AgentId, Callable[[McpServerRecord], str]] = {
        "claude-code": _claude_snippet,
        "codex": lambda record: shlex.join(mcp_add_argv(record)),
        "opencode": _opencode_snippet,
        "cursor": lambda record: snippet_text(record.url, record.token_env),
        "gemini": lambda record: GeminiAdapter(_NoProcess()).register_snippet(record),
    }
    return builders[agent](server)


def register_agent(
    agent: AgentId,
    runner: CommandRunner,
    server: McpServerRecord,
    scope: ScopeRef,
    roots: Roots,
    *,
    dry_run: bool = False,
    force: bool = False,
    command_env: Mapping[str, str] | None = None,
) -> RegisterOutcome:
    """Register `server` for `agent`. The scope is checked first, for every agent, before any
    runner call or write; an unknown agent is `E_GATEWAY_BAD_ARGS`. `command_env` is the
    environment of the Codex command (see the module)."""
    check_scope(scope, roots)
    _require_agent(agent)
    if agent == "codex":
        return _register_codex(
            runner, server, scope, roots, dry_run=dry_run, force=force, command_env=command_env
        )
    if agent == "cursor":
        return _register_cursor(runner, server, scope, roots, dry_run=dry_run, force=force)
    if agent == "gemini":
        text = GeminiAdapter(runner).register_snippet(server)
        return RegisterOutcome(agent, "printed", text, None, None, (INTERPOLATION_NOTE,))
    if agent == "claude-code":
        return RegisterOutcome(
            agent, "printed", _claude_snippet(server), None, None, (INTERPOLATION_NOTE,)
        )
    return RegisterOutcome(
        agent, "printed", _opencode_snippet(server), None, None, (OPENCODE_NOTE,)
    )


def _register_codex(
    runner: CommandRunner,
    server: McpServerRecord,
    scope: ScopeRef,
    roots: Roots,
    *,
    dry_run: bool,
    force: bool,
    command_env: Mapping[str, str] | None,
) -> RegisterOutcome:
    if scope.scope == "project":
        raise install_error(
            "E_MODE_UNSUPPORTED",
            "codex mcp add edits the user config: use --scope user",
            {"agent": "codex", "reason": "scope_project_unsupported"},
        )
    argv = mcp_add_argv(server)
    text = shlex.join(argv)
    default_dir = roots.home / CONFIG_DIR_NAME
    config_dir = roots.agent_dir(CODEX_CONFIG_VARIABLE) or default_dir
    config = config_dir / CODEX_CONFIG_FILE
    state = _codex_entry_state(config, server)
    if state == "same":
        return RegisterOutcome("codex", "noop", text, None, config, (CODEX_SAME_NOTE,))
    if state != "absent" and not force:
        notes = (f"refused: {state}", CODEX_REPLACE_NOTE)
        return RegisterOutcome("codex", "refused", text, None, config, notes)
    if dry_run:
        return RegisterOutcome("codex", "printed", text, argv, None, ())
    if command_env is not None or config_dir != default_dir:
        runner = _InEnv(runner, {**(command_env or {}), CODEX_CONFIG_VARIABLE: str(config_dir)})
    adapter = CodexAdapter(runner, config_dir=config_dir)
    edit = adapter.register_mcp(server, scope, roots)
    return RegisterOutcome("codex", "ran", text, argv, edit.path, ())


def _codex_entry_state(
    config: Path, server: McpServerRecord
) -> Literal["absent", "same", "different_entry", "unreadable"]:
    """How the entry of this name in the Codex config stands to the one `mcp add` would write.
    The file is only read, through a link if it is one, as Codex itself would."""
    try:
        os.stat(config)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    raw = read_small_regular(Path(os.path.realpath(config)), MAX_CODEX_CONFIG_BYTES)
    if raw is None:
        return "unreadable"
    try:
        servers = tomllib.loads(raw.decode("utf-8")).get(CODEX_SERVERS_TABLE, {})
    except (ValueError, RecursionError):
        return "unreadable"
    if not isinstance(servers, dict):
        return "unreadable"
    if server.name not in servers:
        return "absent"
    entry = servers[server.name]
    if not isinstance(entry, dict):
        return "different_entry"
    meant = {
        key: value
        for key, value in entry.items()
        if key not in CODEX_ENTRY_DEFAULTS or value is not CODEX_ENTRY_DEFAULTS[key]
    }
    wanted = {
        "url": vet_gateway_url(server.url),
        "bearer_token_env_var": vet_token_env(server.token_env),
    }
    return "same" if meant == wanted else "different_entry"


def _register_cursor(
    runner: CommandRunner,
    server: McpServerRecord,
    scope: ScopeRef,
    roots: Roots,
    *,
    dry_run: bool,
    force: bool,
) -> RegisterOutcome:
    result = CursorAdapter(runner).register_mcp(server, scope, roots, dry_run=dry_run, force=force)
    if result.status == "refused":
        notes = (f"refused: {result.reason}",)
        return RegisterOutcome("cursor", "refused", result.snippet, None, result.path, notes)
    if result.status == "noop":
        return RegisterOutcome("cursor", "noop", result.snippet, None, result.path, ())
    if dry_run:
        notes = (f"dry run: the file would be {result.status}",)
        return RegisterOutcome("cursor", "printed", result.snippet, None, result.path, notes)
    return RegisterOutcome("cursor", "merged", result.snippet, None, result.path, ())


def _claude_snippet(server: McpServerRecord) -> str:
    url = vet_gateway_url(server.url)
    variable = vet_token_env(server.token_env)
    document = {
        "type": "http",
        "url": url,
        "headers": {"Authorization": BEARER_PREFIX + "${" + variable + "}"},
    }
    body = json.dumps(document, separators=(",", ":"), ensure_ascii=False)
    return shlex.join((*CLAUDE_COMMAND, body))


def _opencode_snippet(server: McpServerRecord) -> str:
    url = vet_gateway_url(server.url)
    variable = vet_token_env(server.token_env)
    entry = {
        "type": "remote",
        "url": url,
        "oauth": False,
        "headers": {"Authorization": BEARER_PREFIX + "{env:" + variable + "}"},
    }
    return json.dumps({"mcp": {SERVER_NAME: entry}}, separators=(",", ":"), ensure_ascii=False)


def _require_agent(agent: str) -> None:
    if agent not in AGENT_IDS:
        raise install_error(
            "E_GATEWAY_BAD_ARGS",
            "unknown agent: choose one of " + ", ".join(AGENT_IDS),
            {"reason": "unknown_agent"},
        )
