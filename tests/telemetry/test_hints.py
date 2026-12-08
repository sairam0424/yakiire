"""The hints the commands print name commands that exist, in the spelling the README teaches."""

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


def invoke(*args: str) -> Any:
    return runner.invoke(app, list(args))


def test_the_empty_spool_hint_names_the_short_command(tmp_path: Path) -> None:
    home = tmp_path / "state"
    invoke("telemetry", "init", "--home", str(home))
    for command in (["top"], ["telemetry", "top"]):
        result = invoke(*command, "--source", "spool", "--home", str(home))
        assert result.exit_code == 0, result.output
        hint = " ".join(result.stderr.split())
        assert "run `yakiire top` without --source spool" in hint, command
        assert "run `yakiire telemetry top`" not in hint, command
