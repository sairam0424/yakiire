"""The six installer apps over the wired dependencies.

`wired_deps` is `context_deps(ambient)` with `engine_for` bound to `wiring.engine.engine_for`, and
`wired_apps` builds the install app and the plugin, skill, agent, config and persona apps over it.
The exec function stays the refusal of `default_deps`, so `agent run` starts no agent.

RESOURCES. The caller owns `resources` (a `contextlib.ExitStack`) and closes it when the command
is over: the database and the gate's read-only view of the command are entered on it.

Building the apps reads and starts nothing. Every engine import stays inside a function, so
importing this module loads no engine module.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from functools import partial
from typing import TYPE_CHECKING

from yakiire.wiring.context import context_deps

if TYPE_CHECKING:
    from yakiire.install.cli import InstallApps
    from yakiire.install.cli_deps import InstallCliDeps, SyncSpawn
    from yakiire.wiring.ambient import Ambient

__all__ = ["wired_apps", "wired_deps"]


def _warn_on_stderr(note: str) -> None:
    from yakiire.install.cli_out import say

    say(f"warning: {note}", err=True)


def wired_deps(
    ambient: Ambient,
    *,
    resources: ExitStack,
    warn: Callable[[str], None] | None = None,
    start_sync: SyncSpawn | None = None,
) -> InstallCliDeps:
    """The dependencies of the six apps with the install engine filled in.

    `warn` receives the notes of the engine (stderr when None). `start_sync` replaces the detached
    spawn of the background sync.
    """
    from yakiire.wiring.engine import engine_for

    notes = _warn_on_stderr if warn is None else warn
    return replace(
        context_deps(ambient, start_sync=start_sync),
        engine_for=partial(engine_for, ambient, resources=resources, warn=notes),
    )


def wired_apps(
    ambient: Ambient,
    *,
    resources: ExitStack,
    warn: Callable[[str], None] | None = None,
    start_sync: SyncSpawn | None = None,
) -> InstallApps:
    """The six installer apps over `wired_deps`; nothing is registered in the root command."""
    from yakiire.install.cli import build_install_apps

    deps = wired_deps(ambient, resources=resources, warn=warn, start_sync=start_sync)
    return build_install_apps(deps)
