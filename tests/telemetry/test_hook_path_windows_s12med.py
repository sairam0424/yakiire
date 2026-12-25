"""`yakiire-hook` is never taken from the working folder, on Windows either (finding C2).

On Windows `shutil.which` searches the working folder first for a bare program name, even when a
search path is passed. A name that has a folder part is looked for only in that folder. The fake
`which` below does what Windows does, so the case is pinned on every system.
"""

import os
import shutil
from pathlib import Path
from typing import Final

import pytest

from yakiire.telemetry import cli as telemetry_cli

REAL_WHICH: Final = shutil.which


def _like_windows(cmd: str, mode: int = os.F_OK | os.X_OK, path: str | None = None) -> str | None:
    if not os.path.dirname(cmd):
        planted = os.path.join(os.curdir, cmd)
        if os.path.isfile(planted):
            return planted
    return REAL_WHICH(cmd, mode=mode, path=path)


def _program(folder: Path) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "yakiire-hook"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    return str(program)


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A working folder with a planted hook, no hook beside Python, and a Windows-like `which`."""
    folder = tmp_path / "checkout"
    _program(folder)
    monkeypatch.chdir(folder)
    monkeypatch.setattr(telemetry_cli.sys, "executable", str(tmp_path / "bare" / "python"))
    monkeypatch.setattr(telemetry_cli.shutil, "which", _like_windows)
    return folder


def test_the_hook_of_an_absolute_folder_wins(
    checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = _program(tmp_path / "tools")
    monkeypatch.setenv("PATH", str(tmp_path / "tools"))
    assert telemetry_cli.default_hook_path() == good


def test_with_no_hook_on_an_absolute_folder_nothing_is_found(
    checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "empty")]))
    assert telemetry_cli.default_hook_path() is None


def test_with_no_path_at_all_the_planted_hook_is_not_taken(
    checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PATH")
    found = telemetry_cli.default_hook_path()
    assert found is None or os.path.dirname(found) != str(checkout)
