"""The sandbox of the contracts IC-21 to IC-30 keeps every command away from the real folders.

Every contract runs the command line inside `Sandbox` (tests/contracts/helpers_b.py). A command
that records a result, reads a configuration or writes a file must find the working folder, HOME
and YAKIIRE_HOME of the test, never the ones of the person who runs the suite. This file pins that
promise: the three folders are below the `tmp_path` of the test, the working folder is where the
process stands, and YAKIIRE_HOME is the hidden folder `.yakiire` of the home folder, which is where
the commands put the state they keep (`core.config`).
"""

import os
from pathlib import Path

import pytest

from tests.contracts.helpers_b import Sandbox
from yakiire.core.config import db_path


def test_the_working_folder_and_the_home_folder_are_below_the_folder_of_the_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    base = tmp_path.resolve()
    assert box.work == base / "work"
    assert box.home == base / "home"
    assert box.work.is_dir()
    assert box.home.is_dir()
    assert Path.cwd().resolve() == box.work


def test_home_and_the_state_folder_of_the_commands_point_into_the_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    assert Path(os.environ["HOME"]) == box.home
    assert Path(os.environ["YAKIIRE_HOME"]) == box.home / ".yakiire"


def test_the_database_of_the_commands_lies_in_the_state_folder_of_the_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    assert db_path().is_relative_to(box.home / ".yakiire")
