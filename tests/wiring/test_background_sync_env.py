"""The child of a background sync gets the group, persona and agent folder variables of a sync in
the terminal, whichever way it is started: by `sync --background`, or on the side of a command."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner

from tests.wiring.support import World, build_world
from tests.wiring.test_apps import LOCAL, _release, _write
from yakiire.install import auto_sync
from yakiire.install.cli_deps import SyncSpawnRequest
from yakiire.install.roots import AGENT_DIR_VARIABLES
from yakiire.install.sync import spawn
from yakiire.wiring.ambient import Ambient, read_ambient
from yakiire.wiring.context import (
    PASS_THROUGH_NAMES,
    child_environ,
    config_for,
    context_deps,
    roots_for,
)
from yakiire.wiring.sync import sync_app_for

COMPANY: Final = "version: 1\nsync: {auto_update: true}\n"
GROUP: Final = 'version: 1\nplugins: [{name: tools, version: "1.0.0"}]\n'
PERSONA: Final = 'version: 1\ndescription: "Careful"\nplugins: [{name: extras, version: "1.0.0"}]\n'
CHOSEN: Final = {"YAKIIRE_GROUP": "frozen", "YAKIIRE_PERSONAS": "careful"}
TERMINAL: Final = {"LC_ALL": "C", "LC_CTYPE": "C", "TERM": "dumb", "TMPDIR": "/tmp"}
WITHHELD: Final = {
    "ANTHROPIC_API_KEY": "stand-in",
    "GITHUB_TOKEN": "stand-in",
    "SSH_AUTH_SOCK": "/stand-in",
    "HTTPS_PROXY": "http://proxy.invalid",
    "http_proxy": "http://proxy.invalid",
    "GIT_DIR": "/stand-in",
    "GIT_SSH_COMMAND": "stand-in",
    "PYTHONPATH": "/stand-in",
    "PYTHONHOME": "/stand-in",
}

type Start = Callable[[World], Mapping[str, str]]


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    """A synced marketplace with a group and a persona that each pin a version, and a process
    whose variables choose both."""
    made = build_world(tmp_path, extra={**CHOSEN, **TERMINAL, **WITHHELD})
    state = Path(made.ambient.environ["YAKIIRE_HOME"])
    _write(state / "local.yaml", LOCAL)
    state.chmod(0o700)
    config = _release(state) / "config"
    _write(config / "company.yaml", COMPANY)
    _write(config / "groups" / "frozen.yaml", GROUP)
    _write(config / "personas" / "careful.yaml", PERSONA)
    monkeypatch.setenv("HOME", str(made.real_home))
    return made


def _from_the_command(world: World) -> Mapping[str, str]:
    """The environment `sync --background` hands to the detached start."""
    started: list[Mapping[str, str]] = []

    def spawner(argv: list[str], **given: Any) -> int:
        started.append(given["env"])
        return 1

    result = CliRunner().invoke(sync_app_for(world.ambient, spawner=spawner), ["--background"])

    assert result.exit_code == 0, result.output
    (env,) = started
    return env


def _on_the_side(world: World) -> Mapping[str, str]:
    """The environment of the sync that a command starts on the side."""
    started: list[Mapping[str, str]] = []

    def start(request: SyncSpawnRequest) -> int:
        started.append(request.env)
        return 1

    deps = context_deps(world.ambient, start_sync=start)
    roots = deps.roots_for(None, None)
    environ = deps.environ()
    bundle = deps.config_for(roots, environ)
    assert auto_sync.maybe_spawn_sync(
        "install",
        docs=bundle.docs,
        cfg=bundle.cfg,
        roots=roots,
        no_sync=False,
        last_ok_at=None,
        now=0.0,
        spawn=deps.spawn,
        environ=environ,
    )
    (env,) = started
    return env


STARTS: Final = pytest.mark.parametrize("start", [_from_the_command, _on_the_side])


def _pins(ambient: Ambient) -> Mapping[str, str | None]:
    """The plugin versions that a sync of the process `ambient` reads from the layers."""
    roots = roots_for(ambient, None, None)
    cfg = config_for(roots, child_environ(ambient, roots)).cfg
    return {item.name: item.version for item in cfg.plugins}


def _as_process(env: Mapping[str, str], monkeypatch: pytest.MonkeyPatch, cwd: Path) -> Ambient:
    """What a process started with `env` alone reads of itself."""
    assert {"HOME", "YAKIIRE_HOME"} <= set(env)
    for name in list(os.environ):
        monkeypatch.delenv(name)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(cwd)
    return read_ambient()


@STARTS
def test_the_child_reads_the_pins_of_a_sync_in_the_terminal(
    world: World, monkeypatch: pytest.MonkeyPatch, start: Start
) -> None:
    in_the_terminal = _pins(world.ambient)
    assert in_the_terminal == {"tools": "1.0.0", "extras": "1.0.0"}

    child = _as_process(start(world), monkeypatch, world.work)

    assert _pins(child) == in_the_terminal


@STARTS
def test_the_child_reads_the_agent_folders_of_a_sync_in_the_terminal(
    world: World, monkeypatch: pytest.MonkeyPatch, start: Start
) -> None:
    in_the_terminal = roots_for(world.ambient, None, None).agent_dirs

    child = _as_process(start(world), monkeypatch, world.work)

    assert roots_for(child, None, None).agent_dirs == in_the_terminal


@STARTS
def test_the_child_gets_the_picked_names_and_no_credential_proxy_git_or_python_name(
    world: World, start: Start
) -> None:
    env = start(world)

    given = world.ambient.environ
    handed_on = {name: given[name] for name in PASS_THROUGH_NAMES}
    assert {name: env.get(name) for name in PASS_THROUGH_NAMES} == handed_on
    assert not set(WITHHELD) & set(env)
    assert set(env) <= {"HOME", "YAKIIRE_HOME", *AGENT_DIR_VARIABLES, *PASS_THROUGH_NAMES}


def test_both_starts_name_what_a_command_hands_on() -> None:
    on_the_side = {*PASS_THROUGH_NAMES, *AGENT_DIR_VARIABLES}
    assert set(auto_sync.ENV_PASS_THROUGH) == on_the_side
    assert set(spawn.BACKGROUND_ENV_NAMES) == {"HOME", "YAKIIRE_HOME", *on_the_side}
