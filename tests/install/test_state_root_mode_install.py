"""A state folder that the install code creates on the way to one of its folders is private.

`ensure_private_directory` gives its own folder mode 0700, but `os.makedirs` gives a mode to the
last folder only: a missing state folder above `state/`, `marketplaces/` or `native/` would get the
umask default. A state folder already there above one of those folders keeps its mode.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install import native_source
from yakiire.install.state_file import ensure_private_directory
from yakiire.install.sync.release import SyncLayout

world = fixtures.world

pytestmark = pytest.mark.usefixtures("world")

Creator = Callable[[Path], object]


def _state_folder(home: Path) -> None:
    ensure_private_directory(home / "state")


def _sync_root(home: Path) -> None:
    SyncLayout(home).ensure_root()


def _native_root(home: Path) -> None:
    native_source._ensure_root(home / "native" / "claude")


EVERY_CREATOR: Final = pytest.mark.parametrize(
    ("create", "made"),
    [
        pytest.param(_state_folder, "state", id="private-folder"),
        pytest.param(_sync_root, "marketplaces", id="sync-root"),
        pytest.param(_native_root, "native/claude", id="native-root"),
    ],
)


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
def test_a_missing_state_folder_is_created_0700(
    tmp_path: Path, create: Creator, made: str, mask: int
) -> None:
    home = tmp_path / "home"
    with umask(mask):
        create(home)
    assert _mode(home) == 0o700
    assert _mode(home / made) == 0o700


@EVERY_CREATOR
def test_an_existing_state_folder_keeps_its_mode(
    tmp_path: Path, create: Creator, made: str
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(0o755)
    with umask(0o022):
        create(home)
    assert _mode(home) == 0o755
    assert _mode(home / made) == 0o700
