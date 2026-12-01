"""`yakiire top` and `yakiire unused` at the top level, as the same commands as under `telemetry`.

A privacy-minded newcomer meets the word "telemetry" before anything else; the two commands only
read, so they also live at the root. The collector commands stay under `telemetry`.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.telemetry.inventory_helpers import make_config
from tests.telemetry.test_top_all import _normalised, history
from yakiire.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)


def _config(tmp_path: Path) -> Path:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    history(config / "projects", chosen={"alpha": 2}, typed_counts={"beta": 1})
    return config


ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")  # typer colours its output when GITHUB_ACTIONS is set


def _plain(text: str) -> str:
    return ANSI_CODES.sub("", text)


def _flat(text: str) -> str:
    return " ".join(_plain(text).replace("│", " ").replace("╭", " ").replace("╰", " ").split())


def test_the_root_help_lists_top_unused_telemetry_and_scan_as_commands() -> None:
    output = _plain(runner.invoke(app, ["--help"]).output)
    for name in ("top", "unused", "telemetry", "scan"):
        assert re.search(rf"^│ {name}\s", output, re.MULTILINE), name
    assert not re.search(r"^│ (init|enable|disable|hooks|status)\s", output, re.MULTILINE)


def test_the_collector_commands_stay_under_telemetry() -> None:
    for name in ("init", "enable", "disable", "hooks", "status"):
        result = runner.invoke(app, [name])
        assert result.exit_code == 2 and "No such command" in result.output, name
        assert runner.invoke(app, ["telemetry", name, "--help"]).exit_code == 0, name


def test_telemetry_top_and_unused_still_work_and_the_group_is_still_experimental() -> None:
    for command in (["telemetry", "top", "-h"], ["telemetry", "unused", "-h"]):
        result = runner.invoke(app, command)
        assert result.exit_code == 0 and "experimental" not in _flat(result.output), command
    assert "experimental" in _flat(runner.invoke(app, ["telemetry", "--help"]).output)


def test_root_top_prints_exactly_what_telemetry_top_prints(tmp_path: Path) -> None:
    config = _config(tmp_path)
    for extra in ([], ["--json"], ["--all"], ["--all", "--by", "user", "--json"]):
        args = ["--config-dir", str(config), *extra]
        root = runner.invoke(app, ["top", *args])
        old = runner.invoke(app, ["telemetry", "top", *args])
        assert root.exit_code == old.exit_code == 0, root.output
        assert root.stdout == old.stdout, extra
        assert _normalised(root.stderr, tmp_path) == _normalised(old.stderr, tmp_path)


def test_root_unused_prints_exactly_what_telemetry_unused_prints(tmp_path: Path) -> None:
    config = _config(tmp_path)
    for extra in ([], ["--all"], ["--json"]):
        root = runner.invoke(app, ["unused", "--config-dir", str(config), *extra])
        old = runner.invoke(app, ["telemetry", "unused", "--config-dir", str(config), *extra])
        assert root.exit_code == old.exit_code == 0, root.output
        assert root.stdout == old.stdout, extra
        assert _normalised(root.stderr, tmp_path) == _normalised(old.stderr, tmp_path)


def test_the_new_options_are_at_the_root_without_being_defined_twice(tmp_path: Path) -> None:
    config = _config(tmp_path)
    result = runner.invoke(
        app, ["top", "--all", "--only", "typed-not-chosen", "--config-dir", str(config), "--json"]
    )
    assert result.exit_code == 0 and '"only": "typed-not-chosen"' in result.stdout
    assert "--only" in _flat(runner.invoke(app, ["top", "--help"]).output)


def test_a_refusal_at_the_root_is_the_same_refusal(tmp_path: Path) -> None:
    result = runner.invoke(app, ["top", "--by", "cost"])
    assert result.exit_code == 2
    assert "--by must be one of: usage, agent, user" in _flat(result.output)


def test_python_dash_m_and_the_short_name_reach_the_root_commands(tmp_path: Path) -> None:
    config = _config(tmp_path)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "no-home")}
    done = subprocess.run(
        [sys.executable, "-m", "yakiire", "top", "--config-dir", str(config)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=120,
    )
    assert done.returncode == 0 and "alpha" in done.stdout


def test_the_group_help_does_not_understate_what_top_and_unused_read() -> None:
    shown = _flat(runner.invoke(app, ["--help"]).output)
    assert "only read your session files" not in shown
    assert "read-only" in shown and "write nothing" in shown


def test_the_root_help_says_which_part_writes_and_where_the_collector_lives() -> None:
    shown = _flat(runner.invoke(app, ["--help"]).output)
    assert "top, unused and scan only read" in shown
    assert "yakiire telemetry init" in shown and "is the only part that writes" in shown
    assert "experimental" in shown


def test_unused_names_the_environment_variable_for_the_config_directory() -> None:
    for command in (["top", "--help"], ["unused", "--help"]):
        assert "$CLAUDE_CONFIG_DIR or ~/.claude" in _flat(runner.invoke(app, command).output)


def test_the_short_command_yk_reaches_the_root_commands(tmp_path: Path) -> None:
    yk = Path(sys.executable).parent / "yk"
    if not yk.exists():
        pytest.skip("the yk script is not installed next to this interpreter")
    config = _config(tmp_path)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "no-home")}
    done = subprocess.run(
        [str(yk), "top", "--config-dir", str(config)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=120,
    )
    assert done.returncode == 0 and "alpha" in done.stdout
