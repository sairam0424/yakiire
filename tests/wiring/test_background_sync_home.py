"""`agent run` hands a background sync to the detached start only where the yakiire home, which
holds the log of that sync, is safe."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.wiring.support import World, build_world
from tests.wiring.test_apps import LOCAL, OPT_IN, _log_arguments, _release, _write
from yakiire.cli import app
from yakiire.install import auto_sync
from yakiire.install.cli_deps import SyncSpawnRequest
from yakiire.install.roots import AGENT_DIR_DEFAULTS

COMPANY: Final = "version: 1\nsync: {auto_update: true}\n"
OPEN_MODE: Final = 0o777
NOTICE: Final = "notice: the background sync could not be started (HomeUnsafe)"
# the sync policy runs before the start of the agent, which this version refuses; what follows
# the agent name is handed to the agent, so the options of the command come before it
NOT_STARTED: Final = "starting an agent is not wired in this build"


@dataclass(frozen=True)
class Run:
    world: World
    state: Path
    spawned: list[SyncSpawnRequest]

    def agent_run(self) -> Result:
        home = str(self.world.temp_home)
        return CliRunner().invoke(app, ["agent", "run", "--home", home, "codex"])


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    """A synced marketplace that turns `sync.auto_update` on, under the home the command is
    given. The detached start is a double that records the request and writes its log."""
    world = build_world(tmp_path)
    _log_arguments(world)
    codex = world.claude.with_name("codex")
    codex.write_text('#!/bin/sh\necho "codex 1.0.0"\n', encoding="utf-8")
    codex.chmod(0o755)
    state = world.temp_home / ".yakiire"
    _write(state / "local.yaml", LOCAL)
    _write(state / "security" / "policy.json", json.dumps(OPT_IN))
    state.chmod(0o700)
    (state / "security").chmod(0o700)
    _write(_release(state) / "config" / "company.yaml", COMPANY)
    spawned: list[SyncSpawnRequest] = []

    def start(request: SyncSpawnRequest) -> int | None:
        assert request.log_path is not None
        spawned.append(request)
        _write(request.log_path, "")
        return 1

    monkeypatch.setattr(auto_sync, "proc_spawn", start)
    monkeypatch.setenv("HOME", str(world.real_home))
    monkeypatch.setenv("PATH", world.ambient.environ["PATH"])
    for name in ("YAKIIRE_HOME", *AGENT_DIR_DEFAULTS):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(world.work)
    return Run(world, state, spawned)


def _log(state: Path) -> Path:
    return state / "state" / auto_sync.SYNC_LOG_NAME


def test_a_safe_home_starts_the_background_sync(run: Run) -> None:
    result = run.agent_run()

    assert NOT_STARTED in result.output, result.output
    assert [request.log_path for request in run.spawned] == [_log(run.state)]
    assert [request.env["YAKIIRE_HOME"] for request in run.spawned] == [str(run.state)]
    assert NOTICE not in result.output
    assert list(run.world.real_home.iterdir()) == []


def test_a_home_open_to_others_starts_no_background_sync(run: Run) -> None:
    run.state.chmod(OPEN_MODE)

    result = run.agent_run()

    assert run.spawned == []
    assert not _log(run.state).exists()
    assert NOTICE in result.output
    assert list(run.world.real_home.iterdir()) == []


def test_a_linked_home_starts_no_background_sync(run: Run) -> None:
    target = run.state.with_name("elsewhere")
    run.state.rename(target)
    run.state.symlink_to(target)

    result = run.agent_run()

    assert run.spawned == []
    assert not _log(run.state).exists()
    assert NOTICE in result.output
    assert list(run.world.real_home.iterdir()) == []
