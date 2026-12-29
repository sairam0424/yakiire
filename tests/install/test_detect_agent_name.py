"""A program named `agent` is run only when it resolves to `cursor-agent`: in detection and in
`agent detect` and `agent run cursor`. Every program here is a fake that writes down its calls."""

from __future__ import annotations

import json
from contextlib import ExitStack
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.wiring.support import World, build_world
from yakiire.install.detect import NOT_FOUND, detect_agent
from yakiire.install.runner import Runner
from yakiire.install.seam import AgentDetection
from yakiire.wiring.apps import wired_apps

CURSOR_VERSION: Final = "2026.01.01-abc123"


def _program(path: Path, calls: Path) -> Path:
    """A fake at `path` that logs its name and arguments and prints a Cursor version."""
    path.write_text(
        f'#!/bin/sh\necho "${{0##*/}} $*" >> "{calls}"\necho "{CURSOR_VERSION}"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path)


def _calls(world: World) -> Path:
    return world.base / "agent-calls.txt"


def _detect(world: World) -> AgentDetection:
    env = {"PATH": str(world.claude.parent), "HOME": str(world.temp_home)}
    return detect_agent("cursor", env, Runner(env=env, cwd=world.work))


def test_detection_does_not_run_another_program_named_agent(world: World) -> None:
    _program(world.claude.with_name("agent"), _calls(world))

    assert _detect(world) == NOT_FOUND
    assert not _calls(world).exists()


def test_detection_runs_the_agent_alias_that_resolves_to_cursor_agent(
    world: World,
) -> None:
    installed = world.base / "cursor"
    installed.mkdir()
    real = _program(installed / "cursor-agent", _calls(world))
    alias = world.claude.with_name("agent")
    alias.symlink_to(real)

    found = _detect(world)

    assert found == AgentDetection(True, alias, CURSOR_VERSION, True, None)
    assert _calls(world).read_text("utf-8").splitlines() == ["agent --version"]


def test_detection_runs_cursor_agent_where_the_path_has_it(world: World) -> None:
    program = _program(world.claude.with_name("cursor-agent"), _calls(world))

    found = _detect(world)

    assert (found.path, found.version) == (program, CURSOR_VERSION)


def test_cursor_agent_on_the_path_is_asked_before_the_agent_alias(
    world: World,
) -> None:
    program = _program(world.claude.with_name("cursor-agent"), _calls(world))
    installed = world.base / "cursor"
    installed.mkdir()
    world.claude.with_name("agent").symlink_to(_program(installed / "cursor-agent", _calls(world)))

    assert _detect(world).path == program
    assert _calls(world).read_text("utf-8").splitlines() == ["cursor-agent --version"]


def test_agent_detect_does_not_run_another_program_named_agent(world: World) -> None:
    _program(world.claude.with_name("agent"), _calls(world))
    args = ["detect", "--agent", "cursor", "--json", "--home", str(world.temp_home)]

    with ExitStack() as resources:
        result = CliRunner().invoke(wired_apps(world.ambient, resources=resources).agent, args)

    assert result.exit_code == 0, result.output
    (line,) = json.loads(result.output)["agents"]
    assert (line["agent"], line["found"], line["path"]) == ("cursor", False, None)
    assert not _calls(world).exists()


def test_agent_run_cursor_does_not_run_another_program_named_agent(world: World) -> None:
    _program(world.claude.with_name("agent"), _calls(world))
    args = ["run", "cursor", "--no-sync", "--home", str(world.temp_home)]

    with ExitStack() as resources:
        result = CliRunner().invoke(wired_apps(world.ambient, resources=resources).agent, args)

    assert result.exit_code != 0, result.output
    assert not _calls(world).exists()
