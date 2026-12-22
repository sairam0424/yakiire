"""Helpers of the agent app tests (W9-U6): stub agent binaries, a scripted detection, a rig of
dependencies that start nothing, and the app runner.

A stub is a real executable file in a temp folder, found by the real `detect.detect_agent` on the
`PATH` the injected environment names; its `--version` answer comes from a `FakeRunner`, so no
process starts. The exec function is `cli_world.RecordingExec`, which records the call and stops the
run with a `BaseException` sentinel, so the test run is never replaced. A support module, so no
conftest.py is needed; every `CliRunner` call goes through `cli_env`.
"""

import errno
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, NoReturn

from tests.install.support import cli_env
from tests.install.support import cli_world as cw
from tests.install.support import pure_reconcile as pr
from tests.install.support.cli_install_rig import AdaptersFor, deps_for
from tests.install.support.flow_world import Chain
from tests.install.support.items_cli import sync_deps
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.cli_agent import build_agent_app
from yakiire.install.cli_deps import InstallCliDeps
from yakiire.install.errors import install_error
from yakiire.install.seam import AgentId

BINARIES: Final[Mapping[AgentId, str]] = MappingProxyType(
    {
        "claude-code": "claude",
        "codex": "codex",
        "opencode": "opencode",
        "cursor": "cursor-agent",
        "gemini": "gemini",
    }
)
VERSIONS: Final[Mapping[AgentId, str]] = MappingProxyType(
    {
        "claude-code": "2.1.0",
        "codex": "0.5.0",
        "opencode": "1.4.2",
        "cursor": "2026.01.02-abcdef0",
        "gemini": "0.9.1",
    }
)
VERSION_LINES: Final[Mapping[AgentId, str]] = MappingProxyType(
    {
        "claude-code": "2.1.0\n",
        "codex": "codex-cli 0.5.0\n",
        "opencode": "1.4.2\n",
        "cursor": "2026.01.02-abcdef0\n",
        "gemini": "0.9.1\n",
    }
)
PROCESS_MARKER: Final = "YK_AGENT_INJECTED"
MARKER_VALUE: Final = "environment-marker-9f3a"


class MissingProgramExec:
    """An exec function that fails the way a vanished binary does."""

    def __call__(self, program: str, argv: list[str], env: dict[str, str]) -> NoReturn:
        raise OSError(errno.ENOENT, "the secret os error text")


EXEC_DOUBLES: Final = (cw.RecordingExec, MissingProgramExec)


def refuse_real_exec(exec_fn: Any) -> None:
    """A rig takes an exec DOUBLE only: a real exec function would replace the test run itself
    (the session would end silently with exit 0 and no pass count)."""
    if exec_fn is not None and not isinstance(exec_fn, EXEC_DOUBLES):
        raise TypeError("the agent rig takes an exec double only, never a real exec function")


class RaisingRunner:
    """A runner whose every call fails with a typed error that carries `reason`."""

    def __init__(self, reason: str) -> None:
        self._reason = reason

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        raise install_error("E_AGENT_CMD_FAILED", "the probe failed", {"reason": self._reason})


@dataclass(frozen=True, slots=True)
class AgentRig:
    """The dependencies of one run and every double inside them."""

    chain: Chain
    deps: InstallCliDeps
    exec_double: cw.RecordingExec
    spawn: cw.RecordingSpawn
    gate: cw.RecordingGate
    runner: FakeRunner
    folder: Path
    stubs: Mapping[AgentId, Path]


def make_stub(folder: Path, name: str) -> Path:
    """An executable file `name` in `folder` (the folder is made); it is never run."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def scripted_runner(folder: Path, found: Sequence[AgentId]) -> FakeRunner:
    """A runner that answers `<stub> --version` for each agent in `found` and nothing else."""
    script = [
        ((str(folder / BINARIES[agent]), "--version"), RunResult(0, VERSION_LINES[agent]))
        for agent in found
    ]
    return FakeRunner(script)


def agent_deps(
    chain: Chain,
    folder: Path,
    found: Sequence[AgentId],
    *,
    runner: Any = None,
    **overrides: Any,
) -> InstallCliDeps:
    """Dependencies whose `PATH` is `folder`, holding a stub binary for each agent in `found`."""
    for agent in found:
        make_stub(folder, BINARIES[agent])
    environ = MappingProxyType({"PATH": str(folder), PROCESS_MARKER: MARKER_VALUE})
    seen = scripted_runner(folder, found) if runner is None else runner
    return deps_for(chain, environ=lambda: environ, runner_for=lambda roots: seen, **overrides)


def make_rig(
    world: Any,
    audit: Any,
    agents: Sequence[AgentId],
    *,
    found: Sequence[AgentId] | None = None,
    plugins: Sequence[str] = (),
    synced: bool = False,
    gate: cw.RecordingGate | None = None,
    exec_fn: Any = None,
    adapters_for: Callable[[Chain], AdaptersFor] | None = None,
) -> AgentRig:
    """The real chain for `agents`, a stub binary for each agent in `found` (default: all)."""
    refuse_real_exec(exec_fn)
    chain = cw.make_chain(world, audit, *agents)
    folder = world.root / "agent-bin"
    names = tuple(agents) if found is None else tuple(found)
    stubs = {agent: make_stub(folder, BINARIES[agent]) for agent in names}
    exec_double = cw.RecordingExec()
    spawn = cw.RecordingSpawn()
    recorded = cw.RecordingGate() if gate is None else gate
    runner = scripted_runner(folder, names)
    cfg = pr.build_config(agents=agents, plugins=[pr.want("plugin", name) for name in plugins])
    environ = MappingProxyType({"PATH": str(folder), PROCESS_MARKER: MARKER_VALUE})
    wired: dict[str, Any] = {
        "cfg": cfg,
        "gate": recorded,
        "adapters_for": None if adapters_for is None else adapters_for(chain),
        "environ": lambda: environ,
        "runner_for": lambda roots: runner,
        "exec_fn": exec_double if exec_fn is None else exec_fn,
    }
    deps = sync_deps(chain, spawn, **wired) if synced else deps_for(chain, spawn=spawn, **wired)
    return AgentRig(chain, deps, exec_double, spawn, recorded, runner, folder, stubs)


def run_agent_app(deps: InstallCliDeps, *argv: str) -> Any:
    """Run `yakiire agent ARGV` through the agent app in the plain terminal."""
    return cli_env.invoke(build_agent_app(deps), argv)
