"""The six installer apps behind one assembler: built on demand and registered nowhere (W9 step 17).

`build_install_apps(deps)` returns the install app (ONE command, `yakiire install [REF...]`, with
no command word) and the plugin, skill, agent, config and persona apps. Each `cli_*` module is
imported inside the function, so importing this module loads typer and nothing else (IC-13): the
install engine (apply, gate, adapters, store, layers and the rest) loads only when a command runs
and asks its injected dependencies for it.

Nothing here registers an app. `src/yakiire/cli.py` is not edited and no hook mounts these apps in
the root command; a later wave mounts `install_command` of `cli_install` with
`app.command("install")` and the five groups with `add_typer`, built from real dependencies.
`deps` None means the inert `default_deps()`: every command refuses with "not wired in this build",
the background sync does nothing and the exec function refuses.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import typer

if TYPE_CHECKING:
    from yakiire.install.cli_deps import InstallCliDeps

__all__ = ["InstallApps", "build_install_apps"]


@dataclass(frozen=True, slots=True)
class InstallApps:
    """The six apps; `install` is a one-command app, the other five are command groups."""

    install: typer.Typer
    plugin: typer.Typer
    skill: typer.Typer
    agent: typer.Typer
    config: typer.Typer
    persona: typer.Typer


def build_install_apps(deps: InstallCliDeps | None = None) -> InstallApps:
    """Build the six apps over `deps` (None is the inert `default_deps()`); nothing is registered.

    Every call builds new apps, so no state is shared between two builds.
    """
    from yakiire.install.cli_agent import build_agent_app
    from yakiire.install.cli_config import build_config_app
    from yakiire.install.cli_deps import default_deps
    from yakiire.install.cli_install import build_install_app
    from yakiire.install.cli_items import build_plugin_app, build_skill_app
    from yakiire.install.cli_persona import build_persona_app

    bound = default_deps() if deps is None else deps
    return InstallApps(
        install=build_install_app(bound),
        plugin=build_plugin_app(bound),
        skill=build_skill_app(bound),
        agent=build_agent_app(bound),
        config=build_config_app(bound),
        persona=build_persona_app(bound),
    )
