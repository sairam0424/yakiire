"""Agent detection (S03 spec 5.1): `<bin> --version` through the runner, shared by every agent.

A binary that is not on the given PATH is `found=False` (an absent PATH key means an empty one,
never the ambient PATH). A binary killed on launch (exit 137, a shell's 128+9, or -9, what Python
reports for a child that killed itself) is found but `runnable=False, reason="killed"`: file-only
installs still proceed. A binary that hangs, floods, fails or prints a line the version regex does
not match is found with the reason that says so. Cursor tries `cursor-agent`, then `agent`. Any
tool may ship a program named `agent`, so one of that name is run only when it resolves to a file
called `cursor-agent`; any other counts as not found.
"""

import re
import shutil
import signal
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.install.capabilities import capabilities_for
from yakiire.install.errors import InstallError
from yakiire.install.roots import real
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import AgentDetection, AgentId

NOT_FOUND: Final = AgentDetection(False, None, None, False)
KILLED_RETURNCODES: Final = frozenset({137, -signal.SIGKILL})
CURSOR_BINARY: Final = "cursor-agent"
GENERIC_BINARY: Final = "agent"
VERSION_PATTERNS: Final[Mapping[AgentId, re.Pattern[str]]] = MappingProxyType(
    {
        "claude-code": re.compile(r"^(\d+\.\d+\.\d+)"),
        "codex": re.compile(r"^codex-cli (\S+)"),
        "cursor": re.compile(r"^(\d{4}\.\d{2}\.\d{2}-[0-9a-f]+)$"),
        "opencode": re.compile(r"^(\d+\.\d+\.\d+)$"),
        "gemini": re.compile(r"(\d+\.\d+\.\d+)"),
    }
)


def parse_version(agent: AgentId, output: str) -> str | None:
    """The version in the first non-blank line of `--version` output, or None."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None
    match = VERSION_PATTERNS[agent].search(lines[0])
    return None if match is None else match.group(1)


def find_binary(name: str, env: Mapping[str, str]) -> Path | None:
    """`name` on the PATH of `env` (an empty string when the key is absent)."""
    found = shutil.which(name, path=env.get("PATH", ""))
    return None if found is None else Path(found)


def _executable_candidate(name: str, env: Mapping[str, str]) -> Path | None:
    """The file the PATH has for `name`, or None when it must not be run: `agent` is run only
    when it resolves to `cursor-agent`."""
    found = find_binary(name, env)
    if found is None or name != GENERIC_BINARY or real(found).name == CURSOR_BINARY:
        return found
    return None


def detect_agent(agent: AgentId, env: Mapping[str, str], runner: CommandRunner) -> AgentDetection:
    first_found: AgentDetection | None = None
    for name in capabilities_for(agent).detect_binaries:
        path = _executable_candidate(name, env)
        if path is None:
            continue
        detection = _probe(agent, path, runner, env)
        if detection.version is not None:
            return detection
        first_found = first_found or detection
    return first_found or NOT_FOUND


def _probe(
    agent: AgentId, path: Path, runner: CommandRunner, env: Mapping[str, str]
) -> AgentDetection:
    try:
        result = runner.run([str(path), "--version"], env=env)
    except InstallError as error:
        return AgentDetection(True, path, None, False, str(error.details.get("reason", "failed")))
    if result.returncode in KILLED_RETURNCODES:
        return AgentDetection(True, path, None, False, "killed")
    if result.returncode != 0:
        return AgentDetection(True, path, None, False, f"exit-{result.returncode}")
    version = parse_version(agent, result.stdout)
    return AgentDetection(True, path, version, True, None if version else "version-unparsed")
