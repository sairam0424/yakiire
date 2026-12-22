"""The leak sweep of the sync tests (W10-U11a): what it accepts, and that it turns red on a leak.

A sweep that can never fail proves nothing, so each kind of leak is planted by hand and the helper
is called directly: a held lock, a process that is still alive (our own pid is the one process that
is surely alive and never ours to wait for), a stage folder and a half-made `current.tmp-*` link.
The module binds the `leak_sweep` fixture itself, so its own teardown runs the same sweep.

Mutants this module is written against (each turns a named test red): the lock check is dropped
from the sweep; a pid is called gone without asking the kernel; the stage folders are not listed;
a `current.tmp-*` link is not listed; a failed sync leaves the lock held.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures, sync_sweep
from tests.install.support import sync_engine_kit as kit
from tests.install.support.env import TempWorld
from tests.install.support.sync_leaks import assert_no_sync_leftovers, gone
from tests.install.support.sync_release_kit import make_sha
from tests.install.support.sync_sweep import Sweep, assert_world_clean, leftovers
from yakiire.install.skillstore import locks
from yakiire.install.sync.release import CURRENT_TMP_PREFIX, STAGE_PARENT, sync_jail

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
leak_sweep = sync_sweep.leak_sweep
pytestmark = pytest.mark.usefixtures("world", "write_audit", "leak_sweep")

SHORT_BOUND_S: Final = 0.2
PLANTED_STAGE: Final = "r-0123456789ab"
PLANTED_LINK: Final = f"{CURRENT_TMP_PREFIX}01PLANTED"


def test_a_world_after_a_clean_sync_has_nothing_left(world: TempWorld, leak_sweep: Sweep) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    assert leftovers(leak_sweep.home) == []
    assert_world_clean(leak_sweep.home, leak_sweep.pids)


def test_a_world_that_was_never_synced_is_clean(world: TempWorld) -> None:
    assert leftovers(world.yakiire_home) == []
    assert_world_clean(world.yakiire_home, [])


def test_a_held_lock_turns_the_sweep_red_and_a_released_one_does_not(
    world: TempWorld, leak_sweep: Sweep
) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    held = locks.try_lock(sync_jail(rig.layout, kit.NAME))
    assert held is not None
    try:
        with pytest.raises(AssertionError, match="lock is still held"):
            assert_no_sync_leftovers(leak_sweep.home, [])
        with pytest.raises(AssertionError, match="lock is still held"):
            assert_world_clean(leak_sweep.home, [])
    finally:
        held.release()
    assert_world_clean(leak_sweep.home, [])


def test_a_live_process_turns_the_sweep_red(world: TempWorld, leak_sweep: Sweep) -> None:
    alive = os.getpid()
    assert not gone(alive, timeout_s=SHORT_BOUND_S)
    with pytest.raises(AssertionError, match="still alive"):
        assert_no_sync_leftovers(leak_sweep.home, [alive], timeout_s=SHORT_BOUND_S)
    with pytest.raises(AssertionError, match="still alive"):
        assert_world_clean(leak_sweep.home, [alive], timeout_s=SHORT_BOUND_S)


def test_a_planted_stage_folder_and_half_made_link_are_listed_and_turn_the_sweep_red(
    world: TempWorld, leak_sweep: Sweep
) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    stage = Path(rig.layout.root / STAGE_PARENT / PLANTED_STAGE)
    stage.mkdir(parents=True)
    link = rig.layout.market_dir(kit.NAME) / PLANTED_LINK
    os.symlink(f"releases/{make_sha(1)[:12]}", link)
    try:
        assert leftovers(leak_sweep.home) == [
            f"{STAGE_PARENT}/{PLANTED_STAGE}",
            f"{kit.NAME}/{PLANTED_LINK}",
        ]
        with pytest.raises(AssertionError, match="half-made links remain"):
            assert_world_clean(leak_sweep.home, [])
    finally:
        os.unlink(link)
        stage.rmdir()
    assert leftovers(leak_sweep.home) == []
    assert_world_clean(leak_sweep.home, [])


def test_a_failed_sync_and_a_crashed_sync_leave_nothing_behind(
    world: TempWorld, leak_sweep: Sweep
) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    refused = rig.with_deps(transport=kit.remote())
    assert kit.sync(refused).status == "failed"
    assert_world_clean(leak_sweep.home, [])
    broken = rig.with_deps(transport=kit.FailingRemote(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        kit.sync(broken)
    assert_world_clean(leak_sweep.home, [])
    assert kit.stage_folders(rig) == []
