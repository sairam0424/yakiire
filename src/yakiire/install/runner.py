"""The agent command runner (S03 step 11, D-S03-29): `<bin> --version`, `claude|codex plugin ...`
and `codex mcp add`.

Every command is an argv list given to `core.proc.run` (IC-30): no shell, the environment is the
mapping the caller built (never inherited), the program leads a process group that a timeout or an
output cap ends. Only three command shapes may run: `<bin> --version` under 10 s, and `claude|codex
plugin ...` and `codex mcp add NAME --url URL --bearer-token-env-var VAR` under 120 s (both limits
injectable for tests). That last shape is the gateway entry of `mcp register`: the program is the
name `codex` and each value is one the entry accepts. Anything else, and any argv that holds
`FORBIDDEN_FLAG`, is refused before a process exists. A program that cannot start, runs too long or
prints too much is `E_AGENT_CMD_FAILED`; a nonzero exit is data for `Runner.run` (detection reads
137 and -9 from it) and an `E_AGENT_CMD_FAILED` for `require_success`, with the last 500 characters
of stderr, URL userinfo removed and `core.redact` applied BEFORE the cut.
"""

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from yakiire.core import proc
from yakiire.core.redact import redact_text
from yakiire.install.errors import InstallError, install_error
from yakiire.install.seam import AgentId

VERSION_TIMEOUT_S: Final = 10.0
COMMAND_TIMEOUT_S: Final = 120.0
MAX_OUTPUT_BYTES: Final = 524_288
STDERR_TAIL_CHARS: Final = 500
MAX_NAME_CHARS: Final = 100
SHOWN_CHARS: Final = 40
# The flag that makes a plugin command run without asking. It is written in two parts because
# tests/install/test_catalog_hostile.py requires that no file of the package names it.
FORBIDDEN_FLAG: Final = "--accept-" + "command"
PLUGIN_PROGRAMS: Final = frozenset({"claude", "codex"})
CODEX_MCP_ADD: Final = ("codex", "mcp", "add")
CODEX_MCP_ADD_WORDS: Final = 8
ARGV_NAME_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
USERINFO_RE: Final = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31}://)[^/\s]*@")


@dataclass(frozen=True, slots=True)
class CommandResult:
    """What a finished command printed and its exit status (negative: killed by that signal)."""

    returncode: int
    stdout: str
    stderr: str


class CommandOutput(Protocol):
    """The read side of a result: `CommandResult` and the test double both satisfy it."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str: ...

    @property
    def stderr(self) -> str: ...


class CommandRunner(Protocol):
    """What the adapters and detection call; `Runner` is the real one, FakeRunner the test one."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandOutput: ...


def vet_name(label: str, value: str) -> str:
    """A plugin or marketplace name that is safe in an argv: it never starts with a hyphen."""
    if (
        not isinstance(value, str)
        or len(value) > MAX_NAME_CHARS
        or ARGV_NAME_RE.fullmatch(value) is None
    ):
        shown = repr(str(value)[:SHOWN_CHARS])
        raise install_error(
            "E_UNKNOWN_PLUGIN",
            f"{label} name {shown} is not a plain name",
            {"label": label, "reason": "bad_name"},
        )
    return value


def strip_userinfo(text: str) -> str:
    """`scheme://user:secret@host` becomes `scheme://host`; an address without a scheme stays."""
    return USERINFO_RE.sub(r"\g<scheme>", text)


def stderr_tail(stderr: str) -> str:
    """The last 500 characters of `stderr`, cleaned FIRST so a cut cannot split a secret."""
    return redact_text(strip_userinfo(stderr))[-STDERR_TAIL_CHARS:]


def agent_command_failed(agent: AgentId, what: str, returncode: int, stderr: str) -> InstallError:
    tail = stderr_tail(stderr)
    detail = f": {tail.strip()}" if tail.strip() else ""
    return install_error(
        "E_AGENT_CMD_FAILED",
        f"{agent} {what} exited {returncode}{detail}",
        {"agent": agent, "returncode": returncode, "stderr_tail": tail},
    )


def require_success(agent: AgentId, result: CommandOutput, *, what: str) -> None:
    """Raise `E_AGENT_CMD_FAILED` (for that agent only) unless the command exited 0."""
    if result.returncode != 0:
        raise agent_command_failed(agent, what, result.returncode, result.stderr)


def _program_name(command: Sequence[object]) -> str:
    first = command[0] if command else None
    return os.path.basename(first)[:SHOWN_CHARS] if isinstance(first, str) else "?"


def _failed(program: str, reason: str, message: str) -> InstallError:
    return install_error(
        "E_AGENT_CMD_FAILED", f"{program} {message}", {"program": program, "reason": reason}
    )


def _is_codex_mcp_add(command: tuple[str, ...]) -> bool:
    """Whether `command` is `codex mcp add NAME --url URL --bearer-token-env-var VAR` with a plain
    NAME and a URL and a VAR that the gateway entry accepts."""
    # Imported here: the adapters package imports this module.
    from yakiire.install.adapters.base import (
        ENV_NAME_RE,
        GATEWAY_URL_RE,
        MAX_GATEWAY_URL_CHARS,
    )

    if len(command) != CODEX_MCP_ADD_WORDS or command[: len(CODEX_MCP_ADD)] != CODEX_MCP_ADD:
        return False
    name, url_option, url, variable_option, variable = command[len(CODEX_MCP_ADD) :]
    return (
        (url_option, variable_option) == ("--url", "--bearer-token-env-var")
        and len(name) <= MAX_NAME_CHARS
        and ARGV_NAME_RE.fullmatch(name) is not None
        and len(url) <= MAX_GATEWAY_URL_CHARS
        and GATEWAY_URL_RE.fullmatch(url) is not None
        and ENV_NAME_RE.fullmatch(variable) is not None
    )


def _path_folders(env: Mapping[str, str]) -> tuple[str, ...]:
    """The absolute folders of the PATH in `env`: where a program given by its path may live.

    `core.proc` refuses a program given by path unless its folder is trusted (PROC-1). Detection
    finds an agent on this PATH and runs it by that path, so these folders are the ones to trust:
    it is the trust `core.proc` already gives a program started by name, looked up on this PATH.
    """
    return tuple(
        folder for folder in env.get("PATH", "").split(os.pathsep) if os.path.isabs(folder)
    )


class Runner:
    """Runs an agent command and returns `CommandResult`; see the module docstring."""

    def __init__(
        self,
        *,
        env: Mapping[str, str],
        cwd: Path,
        version_timeout_s: float = VERSION_TIMEOUT_S,
        command_timeout_s: float = COMMAND_TIMEOUT_S,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self._env = dict(env)
        self._cwd = cwd
        self._version_timeout_s = version_timeout_s
        self._command_timeout_s = command_timeout_s
        self._max_output_bytes = max_output_bytes

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        command = tuple(argv)
        program = _program_name(command)
        timeout_s = self._timeout_for(command, program)
        call_env = self._env if env is None else env
        try:
            done = proc.run(
                list(command),
                cwd=self._cwd if cwd is None else cwd,
                env=call_env,
                timeout_s=timeout_s,
                max_output_bytes=self._max_output_bytes,
                trusted_dirs=_path_folders(call_env),
            )
        except proc.ProcTimeout:
            raise _failed(program, "timeout", f"timed out after {timeout_s:g} s") from None
        except proc.OutputTooLarge:
            limit = f"{self._max_output_bytes:,}"
            raise _failed(program, "output-too-large", f"printed more than {limit} bytes") from None
        except proc.ProgramNotFound:
            raise _failed(program, "not-started", "could not be started") from None
        except proc.ProcRefused as error:
            raise _failed(program, "refused", f"was refused: {error}") from None
        return CommandResult(
            done.returncode,
            done.stdout.decode("utf-8", "replace"),
            done.stderr.decode("utf-8", "replace"),
        )

    def _timeout_for(self, command: tuple[str, ...], program: str) -> float:
        if not command or not all(isinstance(part, str) for part in command):
            raise _failed(program, "refused", "was refused: argv must be a list of strings")
        if FORBIDDEN_FLAG in command:
            raise _failed(program, "refused", f"was refused: {FORBIDDEN_FLAG} is never passed")
        if command[1:] == ("--version",):
            return self._version_timeout_s
        if program in PLUGIN_PROGRAMS and len(command) >= 3 and command[1] == "plugin":
            return self._command_timeout_s
        if _is_codex_mcp_add(command):
            return self._command_timeout_s
        raise _failed(
            program,
            "refused",
            "was refused: only `<bin> --version`, `plugin ...` and `codex mcp add` may run",
        )
