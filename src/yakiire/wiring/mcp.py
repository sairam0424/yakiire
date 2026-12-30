"""What the `mcp` commands take from one reading of the process.

`replace(cli_mcp.default_deps(), **mcp_members(ambient))` is the dependencies of the commands over
that reading. A caller that wants the commands over that reading does that step; this module does
not import the command module. Building the members reads nothing, and each does its work when a
command asks for it.

- The settings are the `mcp` block of the folded layers (`context.config_for`).
- The environment the gateway credential is read from holds the `YAKIIRE_GATEWAY_*` variables of
  the reading and no other name.
- The roots are those of a command without `--home` and `--cwd`, looked up once.
- The command runner is `context.runner_for` over those roots, with its fixed command shapes.
- The environment of the Codex command of `register` is `context.child_environ` over those
  roots, the one the runner starts its programs with: the picked names, then `HOME` and the
  folder variables, and no gateway variable. `CODEX_HOME` is one of them when the Codex folder
  is not `~/.codex`, or when the user set it to that folder; otherwise it stays unset.

The client factory, the audit events and the function that drives a coroutine stay those of
`default_deps`.

Every engine import stays inside a function, so importing this module loads no engine module.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import cache, partial
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, TypedDict

from yakiire.wiring.context import child_environ, config_for, roots_for, runner_for

if TYPE_CHECKING:
    from yakiire.install.mcp.gateway import McpSettings
    from yakiire.install.roots import Roots
    from yakiire.install.runner import CommandRunner
    from yakiire.wiring.ambient import Ambient

__all__ = ["McpMembers", "mcp_members"]

# The names a gateway credential variable may have; `install.mcp.token` refuses any other.
GATEWAY_PREFIX: Final = "YAKIIRE_GATEWAY_"


class McpMembers(TypedDict):
    """The members of `cli_mcp.McpCliDeps` that are filled in from the process."""

    load_settings: Callable[[], McpSettings]
    env: Callable[[], Mapping[str, str]]
    roots: Callable[[], Roots]
    runner: Callable[[], CommandRunner]
    command_env: Callable[[], Mapping[str, str]]


def _settings(ambient: Ambient, roots: Callable[[], Roots]) -> McpSettings:
    found = roots()
    return config_for(found, child_environ(ambient, found)).cfg.mcp


def _gateway_variables(ambient: Ambient) -> Mapping[str, str]:
    return MappingProxyType(
        {name: value for name, value in ambient.environ.items() if name.startswith(GATEWAY_PREFIX)}
    )


def _runner(ambient: Ambient, roots: Callable[[], Roots]) -> CommandRunner:
    return runner_for(ambient, roots())


def _command_env(ambient: Ambient, roots: Callable[[], Roots]) -> Mapping[str, str]:
    return child_environ(ambient, roots())


def mcp_members(ambient: Ambient) -> McpMembers:
    """The members for the process `ambient` was read from."""
    roots = cache(partial(roots_for, ambient, None, None))
    return McpMembers(
        load_settings=partial(_settings, ambient, roots),
        env=partial(_gateway_variables, ambient),
        roots=roots,
        runner=partial(_runner, ambient, roots),
        command_env=partial(_command_env, ambient, roots),
    )
