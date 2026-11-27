"""What a newcomer meets first: the program's own description, --version, -h and `python -m`."""

import subprocess
import sys

from typer.testing import CliRunner

import yakiire
from yakiire.cli import app

runner = CliRunner()


def test_version_flag_prints_the_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"yakiire {yakiire.__version__}"


def test_short_help_flag_works_everywhere() -> None:
    for command in (
        ["-h"],
        ["telemetry", "-h"],
        ["telemetry", "top", "-h"],
        ["scan", "hash", "-h"],
    ):
        result = runner.invoke(app, command)
        assert result.exit_code == 0 and "Usage" in result.output, command


def test_python_dash_m_runs_the_program() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "yakiire", "--version"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0 and done.stdout.strip() == f"yakiire {yakiire.__version__}"


def test_the_description_says_what_exists_not_what_is_planned() -> None:
    result = runner.invoke(app, ["--help"])
    text = " ".join(result.output.split())
    assert "skills" in text and "use" in text
    assert "proof before promotion" not in text.lower()
