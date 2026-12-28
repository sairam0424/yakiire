"""A state folder that these telemetry creators make is private, not what the umask gives (S05).

A mode given to `os.makedirs` reaches the last folder only: making `telemetry/` with 0700 says
nothing about a missing state folder above it. The key, token and token-folder creators each run
here with no state folder at all, under a usual umask and under none, and against a state folder
that is already there, whose mode is the user's and stays.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import Final

import pytest
import typer
from typer.testing import CliRunner

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.telemetry.cli_pipeline import _ensure_telemetry_dir, register_pipeline_commands
from yakiire.telemetry.pseudonym import load_or_create_key
from yakiire.telemetry.receiver_guard import load_or_create_token

Creator = Callable[[Path], object]

EVERY_CREATOR: Final = pytest.mark.parametrize(
    "create",
    [
        pytest.param(load_or_create_key, id="pseudonym-key"),
        pytest.param(partial(load_or_create_token, name="collector.token"), id="receiver-token"),
        pytest.param(_ensure_telemetry_dir, id="token-create-folder"),
    ],
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


@contextmanager
def umask(value: int) -> Iterator[None]:
    """Run with a process umask and put the old one back."""
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.parametrize("mask", [0o022, 0o000], ids=["umask-022", "umask-000"])
@EVERY_CREATOR
def test_a_missing_state_folder_is_created_0700(tmp_path: Path, create: Creator, mask: int) -> None:
    root = tmp_path / "state"
    with umask(mask):
        create(root / "telemetry")
    assert _mode(root) == 0o700
    assert _mode(root / "telemetry") == 0o700


@EVERY_CREATOR
def test_an_existing_state_folder_keeps_its_mode(tmp_path: Path, create: Creator) -> None:
    root = tmp_path / "state"
    root.mkdir()
    root.chmod(0o755)
    with umask(0o022):
        create(root / "telemetry")
    assert _mode(root) == 0o755
    assert _mode(root / "telemetry") == 0o700


@pytest.mark.parametrize("command", ["token create", "ingest"])
def test_token_create_and_ingest_in_a_new_home_leave_it_0700(tmp_path: Path, command: str) -> None:
    home = tmp_path / "state"
    body = tmp_path / "logs.json"
    body.write_text('{"resourceLogs": []}', encoding="utf-8")
    args = {"token create": ["token", "create"], "ingest": ["ingest", str(body)]}[command]
    target = typer.Typer()
    register_pipeline_commands(target)
    with umask(0o022):
        result = CliRunner().invoke(target, [*args, "--home", str(home)])
    assert result.exit_code == 0, result.stderr
    assert _mode(home) == 0o700
