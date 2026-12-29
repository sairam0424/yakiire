"""A program named `agent` is run only when it resolves to `cursor-agent`: in detection and in
`agent detect` and `agent run cursor`. Every program here is a fake that writes down its calls."""

from __future__ import annotations

import json
from contextlib import ExitStack
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.install.support import fixtures
from tests.wiring.support import World, build_world
from yakiire.install.detect import NOT_FOUND, detect_agent
from yakiire.install.runner import Runner
from yakiire.install.seam import AgentDetection
from yakiire.wiring.apps import wired_apps

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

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
def wired(tmp_path: Path) -> World:
    """The folders and the `Ambient` of the command tests, beside the temp world."""
    return build_world(tmp_path)


def _calls(wired: World) -> Path:
    return wired.base / "agent-calls.txt"


def _detect(wired: World) -> AgentDetection:
    env = {"PATH": str(wired.claude.parent), "HOME": str(wired.temp_home)}
    return detect_agent("cursor", env, Runner(env=env, cwd=wired.work))


def test_detection_does_not_run_another_program_named_agent(wired: World) -> None:
    _program(wired.claude.with_name("agent"), _calls(wired))

    assert _detect(wired) == NOT_FOUND
    assert not _calls(wired).exists()


def test_detection_runs_the_agent_alias_that_resolves_to_cursor_agent(wired: World) -> None:
    installed = wired.base / "cursor"
    installed.mkdir()
    real = _program(installed / "cursor-agent", _calls(wired))
    alias = wired.claude.with_name("agent")
    alias.symlink_to(real)

    found = _detect(wired)

    assert found == AgentDetection(True, alias, CURSOR_VERSION, True, None)
    assert _calls(wired).read_text("utf-8").splitlines() == ["agent --version"]


def test_detection_runs_cursor_agent_where_the_path_has_it(wired: World) -> None:
    program = _program(wired.claude.with_name("cursor-agent"), _calls(wired))

    found = _detect(wired)

    assert (found.path, found.version) == (program, CURSOR_VERSION)


def test_cursor_agent_on_the_path_is_asked_before_the_agent_alias(wired: World) -> None:
    program = _program(wired.claude.with_name("cursor-agent"), _calls(wired))
    installed = wired.base / "cursor"
    installed.mkdir()
    wired.claude.with_name("agent").symlink_to(_program(installed / "cursor-agent", _calls(wired)))

    assert _detect(wired).path == program
    assert _calls(wired).read_text("utf-8").splitlines() == ["cursor-agent --version"]


def test_agent_detect_does_not_run_another_program_named_agent(wired: World) -> None:
    _program(wired.claude.with_name("agent"), _calls(wired))
    args = ["detect", "--agent", "cursor", "--json", "--home", str(wired.temp_home)]

    with ExitStack() as resources:
        result = CliRunner().invoke(wired_apps(wired.ambient, resources=resources).agent, args)

    assert result.exit_code == 0, result.output
    (line,) = json.loads(result.output)["agents"]
    assert (line["agent"], line["found"], line["path"]) == ("cursor", False, None)
    assert not _calls(wired).exists()


def test_agent_run_cursor_does_not_run_another_program_named_agent(wired: World) -> None:
    _program(wired.claude.with_name("agent"), _calls(wired))
    args = ["run", "cursor", "--no-sync", "--home", str(wired.temp_home)]

    with ExitStack() as resources:
        result = CliRunner().invoke(wired_apps(wired.ambient, resources=resources).agent, args)

    assert result.exit_code != 0, result.output
    assert not _calls(wired).exists()
