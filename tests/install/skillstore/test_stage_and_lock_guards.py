"""Two guards of the swap and the lock that the first review left unpinned (installer step 7).

A staged skill whose folder is not this scope's `.yakiire/tmp/<ulid>` is refused as `bad_stage`
before any replace (M31), and `acquire_lock` waits exactly `timeout_s` on an injected clock (M47).
"""

import dataclasses
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import CANONICAL, make_scope, new_jail, staged
from tests.install.support import fixtures
from yakiire.core.ids import new_ulid
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.locks import acquire_lock, try_lock
from yakiire.install.skillstore.swap import install_staged

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TIMEOUT_S = 1.0
POLL_S = 0.25
POLLS_BEFORE_THE_DEADLINE = 4


class FakeClock:
    """Time moves only when `sleep` is called; `on_sleep` may act at each call (a test double)."""

    def __init__(self, on_sleep: Callable[[int], None] | None = None) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []
        self._on_sleep = on_sleep

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self._on_sleep is not None:
            self._on_sleep(len(self.sleeps))


@pytest.mark.parametrize("where", ["outside_scope", "in_skills_root", "not_a_ulid"])
def test_a_stage_folder_that_is_not_ours_is_refused_as_bad_stage_before_any_replace(
    tmp_path: Path, where: str
) -> None:
    """M31: without the parent check a ULID-named folder anywhere is taken for a stage."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    skill = staged(jail, tmp_path / "w1")
    foreign = {
        "outside_scope": tmp_path / "elsewhere" / new_ulid(),
        "in_skills_root": jail.path(f"{CANONICAL}/{new_ulid()}"),
        "not_a_ulid": jail.path(".yakiire/tmp/not-a-stage"),
    }[where]
    before = snapshot(scope)
    with pytest.raises(InstallError) as info:
        install_staged(jail, dataclasses.replace(skill, stage_dir=foreign), skills_root=CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details["reason"] == "bad_stage"
    assert snapshot(scope) == before


def test_a_busy_lock_is_waited_for_exactly_the_timeout_and_then_reported_busy(
    tmp_path: Path,
) -> None:
    """M47: a deadline test flipped to `<` gives up at once, one flipped to `>` waits too long."""
    jail = new_jail(make_scope(tmp_path))
    held = try_lock(jail)
    assert held is not None
    clock = FakeClock()
    with pytest.raises(InstallError) as info:
        acquire_lock(jail, timeout_s=TIMEOUT_S, poll_s=POLL_S, clock=clock, sleep=clock.sleep)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details["reason"] == "lock_busy"
    assert clock.sleeps == [POLL_S] * POLLS_BEFORE_THE_DEADLINE
    held.release()


def test_a_lock_released_while_waiting_is_acquired_on_the_next_poll(tmp_path: Path) -> None:
    jail = new_jail(make_scope(tmp_path))
    held = try_lock(jail)
    assert held is not None
    clock = FakeClock(on_sleep=lambda count: held.release() if count == 2 else None)
    lock = acquire_lock(jail, timeout_s=TIMEOUT_S, poll_s=POLL_S, clock=clock, sleep=clock.sleep)
    assert clock.sleeps == [POLL_S, POLL_S]
    assert try_lock(jail) is None
    lock.release()
    again = try_lock(jail)
    assert again is not None
    again.release()


def test_a_free_lock_is_acquired_without_sleeping(tmp_path: Path) -> None:
    jail = new_jail(make_scope(tmp_path))
    clock = FakeClock()
    lock = acquire_lock(jail, timeout_s=TIMEOUT_S, poll_s=POLL_S, clock=clock, sleep=clock.sleep)
    assert clock.sleeps == []
    lock.release()
