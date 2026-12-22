"""Helpers of the plugin and skill app tests (W9-U5b): run one kind of app, a sync-capable world,
a recorded `GateChoice`, a hostile catalog and a digest of the temp tree.

A support module, so no conftest.py is needed; every `CliRunner` call goes through `cli_env`.
"""

import hashlib
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

from tests.install.support import cli_env
from tests.install.support import cli_world as cw
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.cli_install_rig import deps_for
from yakiire.install.catalog_model import Catalog
from yakiire.install.cli_ask import GateChoice
from yakiire.install.cli_deps import ConfigBundle, EngineParts, InstallCliDeps
from yakiire.install.cli_install import build_install_app
from yakiire.install.cli_items import build_plugin_app, build_skill_app
from yakiire.install.layer_schema import LayerDoc
from yakiire.install.roots import Roots

ESCAPE: Final = "\x1b[31m"
HOSTILE_AREA: Final = f"{ESCAPE}red\nerror: E_FAKE: forged line"
HOSTILE_OWNER: Final = "evil\x1b]0;title\x07owner"
HOSTILE_TIER: Final = "\x1b[2Jtier"
HOSTILE_PATH: Final = f"skills/{ESCAPE}red"


def run_kind(kind: str, deps: InstallCliDeps, *argv: str) -> Any:
    """Run `argv` through the plugin or the skill app in the plain terminal."""
    app = build_plugin_app(deps) if kind == "plugin" else build_skill_app(deps)
    return cli_env.invoke(app, argv)


def run_install_ref(deps: InstallCliDeps, *argv: str) -> Any:
    """Run `yakiire install ARGV` in the plain terminal."""
    return cli_env.invoke(build_install_app(deps), argv)


def sync_deps(chain: flow.Chain, spawn: cw.RecordingSpawn, **overrides: Any) -> InstallCliDeps:
    """Dependencies in which `install` WOULD start a sync (company opt-in, stale marketplace)."""
    docs = (LayerDoc(kind="company", ref="company-layer", sync={"auto_update": True}),)
    synced = replace(chain.apply_world.roots, state_home=chain.apply_world.world.root / "yakiire")
    return deps_for(
        chain,
        spawn=spawn,
        roots_for=lambda home, cwd: synced,
        config_for=lambda roots, environ: ConfigBundle(docs, pr.build_config(), chain.load),
        **overrides,
    )


def recording_choices(deps: InstallCliDeps, choices: list[GateChoice]) -> InstallCliDeps:
    """The dependencies, with the `GateChoice` of each engine build recorded."""
    inner = deps.engine_for

    def engine_for(roots: Roots, choice: GateChoice) -> EngineParts:
        choices.append(choice)
        return inner(roots, choice)

    return replace(deps, engine_for=engine_for)


def without_project(chain: flow.Chain, deps: InstallCliDeps) -> InstallCliDeps:
    """The dependencies over roots that have no project root."""
    bare = replace(chain.apply_world.roots, project=None)
    return replace(deps, roots_for=lambda home, cwd: bare)


def tree_digest(root: Path) -> Mapping[str, str]:
    """The content hash of every file under `root`, by relative path."""
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def hostile_catalog(catalog: Catalog, plugin_name: str, skill_name: str) -> Catalog:
    """A copy of `catalog` whose plugin and skill carry text that could drive a terminal."""
    plugins = []
    for plugin in catalog.plugins:
        if plugin.name == plugin_name:
            skills = tuple(
                replace(skill, rel_path=HOSTILE_PATH) if skill.name == skill_name else skill
                for skill in plugin.skills
            )
            plugin = replace(
                plugin,
                area=HOSTILE_AREA,
                owners=(HOSTILE_OWNER,),
                tier=HOSTILE_TIER,
                skills=skills,
            )
        plugins.append(plugin)
    return replace(catalog, plugins=tuple(plugins))


def with_hostile_catalog(
    chain: flow.Chain, deps: InstallCliDeps, plugin_name: str, skill_name: str
) -> InstallCliDeps:
    """The dependencies whose configuration bundle serves the hostile catalog."""

    def config_for(roots: Roots, environ: Mapping[str, str]) -> ConfigBundle:
        return ConfigBundle(
            (),
            pr.build_config(),
            lambda marketplace: hostile_catalog(chain.load(marketplace), plugin_name, skill_name),
        )

    return replace(deps, config_for=config_for)
