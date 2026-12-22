"""Everything the installer apps take from outside, injected and lazy (W9 frozen contract 1).

`InstallCliDeps` holds one collaborator per ambient thing a command could reach for: the
environment, the roots, the layered configuration with its catalog, the engine (the gated apply
path), the command runner, the prompt, the background-sync spawn, the exec function of `agent
run` and the clock. A command reads each one when it needs it, and never from the process, so a
test hands in doubles and nothing real starts.

`default_deps()` is INERT, like `mcp.cli_mcp.default_deps`: the environment is an empty mapping
and never the process one, every builder (`roots_for`, `config_for`, `engine_for`, `runner_for`)
raises the typed refusal "not wired in this build", `spawn` does nothing and `exec_fn` refuses, so
a forgotten injection can neither start a process nor replace the test run. No W9 wave builds the
ambient dependencies (real roots, detection, database, scan gate, adapters, recorder, state
files): the commands run with injected dependencies only, until a later wave writes that root.

ONE HOME FOR THE GATE ANSWERS. `engine_for(roots, choice)` returns the `InstallDeps` built FROM
the choice (the gate with `no_scan`, `asker` and `override` of the `GateChoice`); every later step
reads `deps.asker` and `deps.override` and takes no second copy. `engine_of` is the one place that
asserts the two are the very objects of the choice, so `--yes` cannot reach the override by way of
a builder that wires it wrongly.

Every engine type is imported for type checking only (IC-13): importing this module loads no
engine module, no sqlite3 and no scanner, and starts nothing.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NoReturn, Protocol

from yakiire.core.clock import Clock, SystemClock
from yakiire.install.errors import install_error

if TYPE_CHECKING:
    from yakiire.core.proc import ExecFunction
    from yakiire.install.add_skill import InstallDeps
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_ask import GateChoice, Prompt
    from yakiire.install.frozen import LockSnapshot
    from yakiire.install.layer_schema import LayerDoc
    from yakiire.install.layers import EffectiveConfig
    from yakiire.install.roots import Roots
    from yakiire.install.runner import CommandRunner
    from yakiire.install.seam import LockVerifier
    from yakiire.install.withdraw import WithdrawSink

__all__ = [
    "NOT_WIRED_CODE",
    "ConfigBundle",
    "EngineParts",
    "InstallCliDeps",
    "SyncSpawn",
    "SyncSpawnRequest",
    "default_deps",
    "engine_of",
]

# The code of the refusal of an inert dependency; its status (1) is the table's, not ours.
NOT_WIRED_CODE: Final = "E_AGENT_CMD_FAILED"
NOT_WIRED_MESSAGE: Final = "{what} is not wired in this build"


@dataclass(frozen=True, slots=True)
class ConfigBundle:
    """The layers as read, the folded and capped configuration, and the loader of its catalog."""

    docs: tuple[LayerDoc, ...]
    cfg: EffectiveConfig
    catalog_for: Callable[[str | None], Catalog]


@dataclass(frozen=True, slots=True)
class EngineParts:
    """What the gated apply path needs (PROPOSAL: the names are those of the W8 modules).

    `install_deps` is `add_skill.InstallDeps`, built from the `GateChoice`; `withdraw` is the sink
    `remove` runs before it deletes; `lock` is the parsed `lock.json` (None when there is none)
    and `skills_lock` the verifier of `skills-lock.json` (None when there is none), both only
    read by `--frozen`.
    """

    install_deps: InstallDeps
    withdraw: WithdrawSink
    lock: LockSnapshot | None = None
    skills_lock: LockVerifier | None = None


@dataclass(frozen=True, slots=True)
class SyncSpawnRequest:
    """One background sync to start: the argument vector, the environment, the folder it starts
    in and the log file its output goes to.

    PROPOSAL: the spawner takes all four from here and reads none of them from the process.
    `cwd` and `log_path` are None for a request built by hand that never reaches `core.proc`;
    `auto_sync.maybe_spawn_sync` always fills them, and `auto_sync.proc_spawn` refuses a request
    that lacks either.
    """

    argv: tuple[str, ...]
    env: Mapping[str, str]
    cwd: Path | None = None
    log_path: Path | None = None


class SyncSpawn(Protocol):
    """Starts the background marketplace sync; it returns at once (the pid, when there is one) and
    never waits for it."""

    def __call__(self, request: SyncSpawnRequest) -> int | None: ...


def _no_marketplace(roots: Roots) -> Path | None:
    """No marketplace copy is known: only the shipped personas exist."""
    return None


@dataclass(frozen=True, slots=True)
class InstallCliDeps:
    """The collaborators of the six apps; `home` and `cwd` are the `--home` and `--cwd` values.

    `marketplace_dir_for` is the one cheap lookup of the marketplace copy (`<mk>`, where the persona
    files live): it reads no layer and loads no configuration, so `persona set` and `persona unset`
    still work while another layer is broken. PROPOSAL: the later wave that builds the real
    dependencies fills it; the default answers None (the shipped personas only).
    """

    environ: Callable[[], Mapping[str, str]]
    roots_for: Callable[[Path | None, Path | None], Roots]
    config_for: Callable[[Roots, Mapping[str, str]], ConfigBundle]
    engine_for: Callable[[Roots, GateChoice], EngineParts]
    runner_for: Callable[[Roots], CommandRunner]
    prompt: Prompt | None
    spawn: SyncSpawn
    exec_fn: ExecFunction
    clock: Clock
    marketplace_dir_for: Callable[[Roots], Path | None] = _no_marketplace


def _not_wired(what: str) -> NoReturn:
    raise install_error(
        NOT_WIRED_CODE, NOT_WIRED_MESSAGE.format(what=what), {"reason": "not_wired", "what": what}
    )


def _empty_environ() -> Mapping[str, str]:
    return MappingProxyType({})


def _roots_not_wired(home: Path | None, cwd: Path | None) -> Roots:
    _not_wired("the folder lookup")


def _config_not_wired(roots: Roots, environ: Mapping[str, str]) -> ConfigBundle:
    _not_wired("the configuration")


def _engine_not_wired(roots: Roots, choice: GateChoice) -> EngineParts:
    _not_wired("the install engine")


def _runner_not_wired(roots: Roots) -> CommandRunner:
    _not_wired("the command runner")


def _no_spawn(request: SyncSpawnRequest) -> None:
    """Nothing is started: a sync that nobody wired is not run."""


def _refuse_exec(program: str, argv: list[str], env: dict[str, str]) -> NoReturn:
    _not_wired("starting an agent")


def default_deps() -> InstallCliDeps:
    """The inert dependencies: building them reads nothing and starts nothing."""
    return InstallCliDeps(
        environ=_empty_environ,
        roots_for=_roots_not_wired,
        config_for=_config_not_wired,
        engine_for=_engine_not_wired,
        runner_for=_runner_not_wired,
        prompt=None,
        spawn=_no_spawn,
        exec_fn=_refuse_exec,
        clock=SystemClock(),
    )


def engine_of(deps: InstallCliDeps, roots: Roots, choice: GateChoice) -> EngineParts:
    """The engine parts for `choice`, checked to hold the very answerers of that choice."""
    parts = deps.engine_for(roots, choice)
    built = parts.install_deps
    if built.asker is not choice.asker or built.override is not choice.override:
        raise ValueError("engine_for must take asker and override from the choice it was given")
    return parts
