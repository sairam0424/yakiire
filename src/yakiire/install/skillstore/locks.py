"""The install lock `<scope_root>/.yakiire/install.lock` (spec 5.5, review LENS-4).

Two installs on one scope root serialise on an exclusive `flock`. The file is opened through the
jail (`O_NOFOLLOW | O_NONBLOCK | O_CREAT`, then `fstat`), so a symlink or a FIFO planted at that
path is a typed error and never a hang. `flock` locks the open file description, so two opens of
the file in ONE process contend too: the contention logic is tested fast without a second process.
"""

import fcntl
import os
import time
from collections.abc import Callable
from types import TracebackType
from typing import Final

from yakiire.install.errors import install_error
from yakiire.install.fsjail import FsJail

LOCK_REL: Final = ".yakiire/install.lock"


class InstallLock:
    """A held lock; `release()` (or leaving the `with`) hands it over."""

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def release(self) -> None:
        if self._fd >= 0:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> "InstallLock":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


def try_lock(jail: FsJail, *, rel: str = LOCK_REL) -> InstallLock | None:
    """The lock at `rel` when it is free, None when another description holds it."""
    fd = jail.open_private_file(rel)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    return InstallLock(fd)


def acquire_lock(
    jail: FsJail,
    *,
    rel: str = LOCK_REL,
    timeout_s: float = 30.0,
    poll_s: float = 0.05,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> InstallLock:
    """Wait up to `timeout_s` for the lock; a busy lock is E_PATH_ESCAPE reason `lock_busy`."""
    deadline = clock() + timeout_s
    while True:
        lock = try_lock(jail, rel=rel)
        if lock is not None:
            return lock
        if clock() >= deadline:
            raise install_error(
                "E_PATH_ESCAPE",
                f"another install holds {rel}",
                {"reason": "lock_busy", "path": rel},
            )
        sleep(poll_s)
