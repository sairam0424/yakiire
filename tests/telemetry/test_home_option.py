"""`--home` names a folder the program writes to, so a value that cannot mean one is refused.

An empty value (a shell variable that was not set: `--home "$STATE"`) used to create the state in
the current folder, and a quoted `~/x` created a folder literally named `~`. A relative path was
accepted by some commands and refused by `hooks print`.
"""

import os
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from yakiire.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)


def invoke(*args: str) -> Any:
    return runner.invoke(app, list(args))


ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")  # typer colours its output when GITHUB_ACTIONS is set


def flat(text: str) -> str:
    plain = ANSI_CODES.sub("", text)
    return " ".join(plain.replace("│", " ").replace("╭", " ").replace("╰", " ").split())


@pytest.mark.parametrize(
    "command",
    [
        ["telemetry", "init"],
        ["telemetry", "enable"],
        ["telemetry", "status"],
        ["telemetry", "hooks", "print"],
        ["top", "--source", "spool"],
        ["unused", "--source", "spool", "--config-dir", "."],
    ],
)
def test_an_empty_home_is_refused_and_nothing_is_created(
    tmp_path: Path, command: list[str]
) -> None:
    before = sorted(os.listdir(tmp_path))
    result = invoke(*command, "--home", "")
    assert result.exit_code == 2, result.output
    assert "--home is empty" in flat(result.output) and "variable" in flat(result.output)
    assert sorted(os.listdir(tmp_path)) == before


def test_a_literal_tilde_is_refused_with_the_way_out(tmp_path: Path) -> None:
    before = sorted(os.listdir(tmp_path))
    result = invoke("telemetry", "init", "--home", "~/yakiire-state")
    assert result.exit_code == 2
    shown = flat(result.output)
    assert "starts with ~" in shown and "shell did not expand" in shown
    assert sorted(os.listdir(tmp_path)) == before and not (tmp_path / "~").exists()


def test_a_relative_home_still_means_the_folder_from_where_the_command_runs(tmp_path: Path) -> None:
    result = invoke("telemetry", "init", "--home", "rel/state")
    assert result.exit_code == 0, result.output
    assert (tmp_path / "rel" / "state" / "telemetry" / "identity.json").is_file()
    refused = invoke("telemetry", "hooks", "print", "--home", "rel/state")
    assert refused.exit_code == 2 and "absolute" in flat(refused.output)


def test_a_home_that_exists_but_cannot_be_read_is_still_refused(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read any directory")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        result = invoke("telemetry", "status", "--home", str(locked))
    finally:
        locked.chmod(0o700)
    assert result.exit_code == 2 and "is not readable" in flat(result.output)


def test_the_environment_variable_is_not_affected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "from-env"))
    result = invoke("telemetry", "init")
    assert result.exit_code == 0 and (tmp_path / "from-env" / "telemetry").is_dir()


def test_an_ordinary_home_still_works_and_a_trailing_slash_is_the_same_folder(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    assert invoke("telemetry", "init", "--home", str(home) + "/").exit_code == 0
    assert invoke("telemetry", "status", "--home", str(home)).exit_code == 0
