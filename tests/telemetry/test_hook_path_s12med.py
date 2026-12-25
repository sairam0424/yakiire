"""Finding C2 (the lookup) of the S12 supply-chain read: where `yakiire-hook` comes from.

An empty or a relative entry of PATH means "below the working folder", and the working folder may
be a checkout that ships a file called `yakiire-hook`. `hooks verify` would run that file, and
`hooks print` would write it into the configuration an agent runs on every event. A bare name is
looked up on the absolute folders of PATH only; the hook beside the interpreter still comes first.
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner

from yakiire.cli import app
from yakiire.telemetry import cli as telemetry_cli

runner = CliRunner()
# typer may force a coloured terminal, and an escape code can then split a word
ANSI_CODES: Final = re.compile(r"\x1b\[[0-9;]*m")
# the PATH, and the folder (from the working folder) that one of its entries names; {empty} is an
# absolute folder that holds nothing
HOSTILE_PATHS: Final = (
    (":{empty}", "."),
    ("{empty}:", "."),
    (".", "."),
    (".:{empty}", "."),
    ("bin", "bin"),
)


def invoke(*args: str) -> Any:
    return runner.invoke(app, list(args))


def write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return path


def fake_venv(tmp_path: Path, *, with_hook: bool) -> Path:
    """A venv whose `python` is a symlink into another directory, as `uv` and `venv` make it."""
    real = tmp_path / "interpreters" / "bin"
    real.mkdir(parents=True)
    write_script(real / "python3.13", "exit 0")
    venv_bin = tmp_path / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(real / "python3.13")
    if with_hook:
        write_script(venv_bin / "yakiire-hook", "exit 0")
    return venv_bin / "python"


def use_interpreter(monkeypatch: pytest.MonkeyPatch, python: Path, path_text: str) -> None:
    monkeypatch.setattr(sys, "executable", str(python))
    monkeypatch.setenv("PATH", path_text)


def plant_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str) -> Path:
    """Enter a checkout that ships a `yakiire-hook` in `folder`; the file it writes when run."""
    checkout = tmp_path / "hostile-checkout"
    (checkout / folder).mkdir(parents=True)
    marker = tmp_path / "the-planted-hook-ran"
    # a shell redirection needs no program from PATH
    write_script(checkout / folder / "yakiire-hook", f': > "{marker}"')
    monkeypatch.chdir(checkout)
    return marker


def enter_hostile_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_text: str, folder: str
) -> Path:
    empty = tmp_path / "empty"
    empty.mkdir()
    use_interpreter(
        monkeypatch, fake_venv(tmp_path, with_hook=False), path_text.format(empty=empty)
    )
    return plant_hook(tmp_path, monkeypatch, folder)


def printed_command() -> str:
    hooks = json.loads(invoke("telemetry", "hooks", "print").stdout)["hooks"]
    command = hooks["SessionStart"][0]["hooks"][0]["command"]
    assert isinstance(command, str)
    return command


@pytest.mark.parametrize(("path_text", "folder"), HOSTILE_PATHS)
def test_a_hook_below_the_working_folder_is_not_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_text: str, folder: str
) -> None:
    enter_hostile_state(tmp_path, monkeypatch, path_text, folder)
    assert telemetry_cli.default_hook_path() is None


@pytest.mark.parametrize("action", ["print", "verify"])
@pytest.mark.parametrize(("path_text", "folder"), HOSTILE_PATHS)
def test_hooks_neither_runs_nor_prints_a_hook_below_the_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_text: str, folder: str, action: str
) -> None:
    marker = enter_hostile_state(tmp_path, monkeypatch, path_text, folder)
    result = invoke("telemetry", "hooks", action)
    assert result.exit_code == 2, result.output
    assert not marker.exists()
    shown = ANSI_CODES.sub("", result.output)
    assert "--exe" in shown
    assert "hostile-checkout" not in shown
    assert '"hooks"' not in result.stdout


def test_an_absolute_entry_after_a_relative_one_is_still_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installed = tmp_path / "installed"
    installed.mkdir()
    real_hook = write_script(installed / "yakiire-hook", "exit 0")
    path_text = os.pathsep.join([".", str(installed)])
    use_interpreter(monkeypatch, fake_venv(tmp_path, with_hook=False), path_text)
    marker = plant_hook(tmp_path, monkeypatch, ".")
    assert printed_command() == str(real_hook)
    verified = invoke("telemetry", "hooks", "verify")
    assert verified.exit_code == 0, verified.output
    assert not marker.exists()


def test_the_hook_beside_the_interpreter_still_beats_one_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installed = tmp_path / "installed"
    installed.mkdir()
    write_script(installed / "yakiire-hook", "exit 0")
    python = fake_venv(tmp_path, with_hook=True)
    use_interpreter(monkeypatch, python, os.pathsep.join([".", str(installed)]))
    marker = plant_hook(tmp_path, monkeypatch, ".")
    assert telemetry_cli.default_hook_path() == str(python.parent / "yakiire-hook")
    assert invoke("telemetry", "hooks", "verify").exit_code == 0
    assert not marker.exists()


def test_only_the_absolute_entries_of_a_path_text_are_kept_in_their_order() -> None:
    text = os.pathsep.join(["", ".", "/b", "bin", "./bin", "../x", "~/bin", "/a", ""])
    assert telemetry_cli._absolute_entries(text) == os.pathsep.join(["/b", "/a"])
    assert telemetry_cli._absolute_entries("") == ""
    assert telemetry_cli._absolute_entries(".") == ""
