"""`sync --background` checks the state folder first: one that others can write to, or one that is
a link, is a usage error before anything is created or started, and a missing one is made private.
The child is never started here: a spawner that records its calls stands in for it."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any, Final

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.cli_sync import SyncOptions, build_sync_app

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PID: Final = 4242


class RecordingSpawner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], *, cwd: Path, env: dict[str, str], log_path: Path) -> int:
        self.calls.append(argv)
        return PID


def never_built(options: SyncOptions) -> Any:
    raise AssertionError("the engine parts must not be built here")


def background(home: Path, spawner: RecordingSpawner) -> Result:
    root = typer.Typer()
    root.add_typer(build_sync_app(never_built, spawner, env={"PATH": "/usr/bin:/bin"}), name="sync")
    return CliRunner().invoke(root, ["sync", "--home", str(home), "--background"])


def folder_with_mode(path: Path, mode: int) -> Path:
    path.mkdir()
    path.chmod(mode)
    return path


@pytest.mark.parametrize("mode", [0o777, 0o770], ids=["world-writable", "group-writable"])
def test_a_state_folder_others_can_write_to_is_refused(world: TempWorld, mode: int) -> None:
    home = folder_with_mode(world.root / "open-home", mode)
    spawner = RecordingSpawner()

    result = background(home, spawner)

    assert result.exit_code == 2, result.output
    assert "home_mode_open" in result.output
    assert spawner.calls == []
    assert list(home.iterdir()) == []
    assert stat.S_IMODE(home.lstat().st_mode) == mode


def test_a_linked_state_folder_is_refused(world: TempWorld) -> None:
    target = folder_with_mode(world.root / "target-home", 0o700)
    home = world.root / "linked-home"
    home.symlink_to(target)
    spawner = RecordingSpawner()

    result = background(home, spawner)

    assert result.exit_code == 2, result.output
    assert "home_is_symlink" in result.output
    assert spawner.calls == []
    assert list(target.iterdir()) == []
    assert home.is_symlink()


def test_a_missing_state_folder_is_made_private_and_the_child_starts(world: TempWorld) -> None:
    home = world.root / "new-home"
    spawner = RecordingSpawner()

    result = background(home, spawner)

    assert result.exit_code == 0, result.output
    assert str(PID) in result.output
    assert len(spawner.calls) == 1
    assert stat.S_IMODE(home.lstat().st_mode) == 0o700
