"""Leak checks for tests that start a detached sync: is a process gone, is the lock free.

`gone` reaps a child of ours first (a child that exited is a zombie until it is waited for, and
`os.kill(pid, 0)` still succeeds on a zombie), then asks the kernel whether the pid exists. It is
bounded, so a leaked process fails a test instead of hanging it.
"""

import contextlib
import os
import signal
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from yakiire.install.skillstore.locks import try_lock
from yakiire.install.sync.release import SyncLayout, sync_jail

POLL_S: Final = 0.02
GONE_TIMEOUT_S: Final = 5.0
LOCK_CHECK_NAME: Final = "leakcheck"


def gone(pid: int, *, timeout_s: float = GONE_TIMEOUT_S) -> bool:
    """True once `pid` no longer exists (reaped here if it is our child), False after the bound."""
    deadline = time.monotonic() + timeout_s
    while True:
        if _reaped_or_absent(pid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(POLL_S)


def kill_group(pid: int) -> None:
    """End the session a detached child leads (it is its own group leader); a gone one is fine."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


def assert_no_sync_leftovers(
    world: Path, pids: Iterable[int], *, timeout_s: float = GONE_TIMEOUT_S
) -> None:
    """Every recorded pid is gone and the lock of the sync jail below `world` can be taken."""
    alive = [pid for pid in pids if not gone(pid, timeout_s=timeout_s)]
    assert not alive, f"sync processes still alive: {alive}"
    layout = SyncLayout(world)
    if not layout.root.exists():
        return
    lock = try_lock(sync_jail(layout, LOCK_CHECK_NAME))
    assert lock is not None, "the sync lock is still held"
    lock.release()


def _reaped_or_absent(pid: int) -> bool:
    try:
        reaped, _status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        reaped = 0  # not our child, or reaped already: the kernel check below decides
    if reaped == pid:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return True  # the pid now belongs to another user: ours is gone
    return False
