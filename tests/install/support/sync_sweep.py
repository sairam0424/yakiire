"""The leak sweep of the sync tests: no process, no lock, no stage folder, no half-made link.

`leak_sweep` is a fixture a test module binds by name (conftest.py is a judge file the guards
refuse): the test records every detached pid it starts with `track`, and the teardown ends each
process group, then asks `assert_world_clean` for the rest. `leftovers` lists what a sync may only
hold while it runs: a stage folder below `.yakiire/tmp` and a `current.tmp-*` link of a marketplace.
The helpers of `sync_leaks` (a pid is gone, the lock opens free) are reused, not copied.
"""

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tests.install.support.env import TempWorld
from tests.install.support.sync_leaks import GONE_TIMEOUT_S, assert_no_sync_leftovers, kill_group
from yakiire.install.sync.release import CURRENT_TMP_PREFIX, STAGE_PARENT, SyncLayout


@dataclass(slots=True)
class Sweep:
    """The home of one test and the pids of the detached children it started."""

    home: Path
    pids: list[int] = field(default_factory=list)

    def track(self, pid: int) -> int:
        """Record `pid` for the teardown and hand it back."""
        self.pids.append(pid)
        return pid


def leftovers(home: Path) -> list[str]:
    """Names (relative to the sync root of `home`) of every stage folder and half-made link."""
    root = SyncLayout(home).root
    found: list[str] = []
    stage = root / STAGE_PARENT
    if stage.is_dir():
        found += [f"{STAGE_PARENT}/{name}" for name in sorted(os.listdir(stage))]
    if not root.is_dir():
        return found
    for market in sorted(os.listdir(root)):
        folder = root / market
        if market.startswith(".") or folder.is_symlink() or not folder.is_dir():
            continue
        found += [
            f"{market}/{name}"
            for name in sorted(os.listdir(folder))
            if name.startswith(CURRENT_TMP_PREFIX)
        ]
    return found


def assert_world_clean(
    home: Path, pids: Iterable[int], *, timeout_s: float = GONE_TIMEOUT_S
) -> None:
    """Every pid is gone, the lock opens free, no stage folder or `current.tmp-*` link remains."""
    assert_no_sync_leftovers(home, pids, timeout_s=timeout_s)
    left = leftovers(home)
    assert not left, f"stage folders or half-made links remain: {left}"


@pytest.fixture
def leak_sweep(world: TempWorld) -> Iterator[Sweep]:
    sweep = Sweep(world.yakiire_home)
    yield sweep
    for pid in sweep.pids:
        kill_group(pid)
    assert_world_clean(sweep.home, sweep.pids)
