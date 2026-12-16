"""S12 step 6: the locked, atomic write of `skills.lock` (S12 5.7).

The writer is `atomicfile.write_shared_file` (mode 0666 minus the umask, so 0644 under 022). The
read-modify-write is serialised by `flock` on `skills.lock.lck`, which has no staleness: the spec's
"stale after 5 s" is read as the wait limit, after which a typed error is raised (defect S-16).
"""

import errno
import fcntl
import os
import stat
import time
from pathlib import Path

import pytest

from tests.supplychain.lock_support import (
    BASIC_KEY,
    HEX_A,
    basic_entry,
    golden_text,
    lock_of,
    umask,
)


def _hold(path: Path) -> int:
    """Take the exclusive flock on the lock-file of `path` from this process and return the fd."""
    fd = os.open(path.with_name(path.name + ".lck"), os.O_RDWR | os.O_CREAT, 0o666)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_the_lock_is_written_as_the_dump_with_mode_0644_under_umask_022(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    with umask(0o022):
        write_lock(path, lock_of(basic_entry()))
    assert path.read_text(encoding="utf-8") == golden_text()
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o644


def test_the_mode_follows_the_umask(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    with umask(0o077):
        write_lock(path, lock_of(basic_entry()))
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600


def test_a_lock_that_would_not_read_back_is_refused_and_the_file_untouched(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    path.write_text(golden_text(), encoding="utf-8")
    broken = lock_of(basic_entry(name="other", folder_hash="not-a-hash"))
    with pytest.raises(LockCorrupt):
        write_lock(path, broken)
    assert path.read_text(encoding="utf-8") == golden_text()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skills.lock", "skills.lock.lck"]


def test_a_symlink_destination_is_refused_with_the_target_untouched(tmp_path: Path) -> None:
    from yakiire.core.safeio import UnsafeFile
    from yakiire.supplychain.lockfile import write_lock

    victim = tmp_path / "victim"
    victim.write_text("precious", encoding="utf-8")
    path = tmp_path / "skills.lock"
    path.symlink_to(victim)
    with pytest.raises(UnsafeFile):
        write_lock(path, lock_of(basic_entry()))
    assert victim.read_text(encoding="utf-8") == "precious"


def test_a_failing_fsync_leaves_the_old_lock_intact_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    write_lock(path, lock_of(basic_entry()))
    before = path.read_bytes()
    real = os.fsync

    def failing(fd: int) -> None:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "injected fsync failure")
        real(fd)

    monkeypatch.setattr(os, "fsync", failing)
    with pytest.raises(OSError, match="injected"):
        write_lock(path, lock_of(basic_entry(), basic_entry(name="other", folder_hash=HEX_A)))
    monkeypatch.undo()
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skills.lock", "skills.lock.lck"]


def test_the_writer_waits_for_the_flock_and_then_raises_a_typed_error(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import LockBusy, write_lock

    path = tmp_path / "skills.lock"
    path.write_text(golden_text(), encoding="utf-8")
    fd = _hold(path)
    try:
        started = time.monotonic()
        with pytest.raises(LockBusy) as caught:
            write_lock(path, lock_of(), wait_seconds=0.3)
        waited = time.monotonic() - started
    finally:
        os.close(fd)
    assert 0.25 <= waited < 3.0
    assert caught.value.reason == "lock_busy"
    assert path.read_text(encoding="utf-8") == golden_text()
    write_lock(path, lock_of(), wait_seconds=0.3)


def test_the_default_wait_is_five_seconds() -> None:
    import inspect

    from yakiire.supplychain.lockfile import LOCK_WAIT_SECONDS, update_lock, write_lock

    assert LOCK_WAIT_SECONDS == 5.0
    for function in (write_lock, update_lock):
        assert inspect.signature(function).parameters["wait_seconds"].default == 5.0


def test_a_writer_that_waits_gets_the_lock_when_the_holder_lets_go(tmp_path: Path) -> None:
    import threading

    from yakiire.supplychain.lockfile import load_lock, write_lock

    path = tmp_path / "skills.lock"
    fd = _hold(path)
    releaser = threading.Timer(0.3, os.close, args=(fd,))
    releaser.start()
    try:
        write_lock(path, lock_of(basic_entry()), wait_seconds=5.0)
    finally:
        releaser.join()
    assert load_lock(path) == lock_of(basic_entry())


def test_the_flock_is_released_after_a_write_and_after_a_failure(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import Lockfile, update_lock, write_lock

    path = tmp_path / "skills.lock"
    write_lock(path, lock_of(basic_entry()))
    other = os.open(path.with_name("skills.lock.lck"), os.O_RDWR)
    try:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(other, fcntl.LOCK_UN)

        def boom(_lock: Lockfile) -> Lockfile:
            raise RuntimeError("change failed")

        with pytest.raises(RuntimeError, match="change failed"):
            update_lock(path, boom)
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(other)


def test_update_lock_starts_from_an_empty_lock_and_applies_the_change(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import Lockfile, load_lock, update_lock, with_entry

    path = tmp_path / "skills.lock"

    def add(lock: Lockfile) -> Lockfile:
        return with_entry(lock, BASIC_KEY, basic_entry())

    update_lock(path, add)
    assert load_lock(path) == lock_of(basic_entry())
    update_lock(path, add)
    assert path.read_text(encoding="utf-8") == golden_text()


def test_update_lock_with_a_failing_change_leaves_the_file_untouched(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import Lockfile, update_lock

    path = tmp_path / "skills.lock"
    path.write_text(golden_text(), encoding="utf-8")

    def boom(_lock: Lockfile) -> Lockfile:
        raise RuntimeError("change failed")

    with pytest.raises(RuntimeError):
        update_lock(path, boom)
    assert path.read_text(encoding="utf-8") == golden_text()


def test_update_lock_over_a_corrupt_file_raises_and_leaves_it_alone(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lockfile import Lockfile, update_lock

    path = tmp_path / "skills.lock"
    path.write_text("{not json", encoding="utf-8")

    def keep(lock: Lockfile) -> Lockfile:
        return lock

    with pytest.raises(LockCorrupt):
        update_lock(path, keep)
    assert path.read_text(encoding="utf-8") == "{not json"


@pytest.mark.parametrize("mask", [0o022, 0o077, 0o002, 0o000])
def test_the_lock_file_beside_the_lock_is_0666_minus_the_umask(tmp_path: Path, mask: int) -> None:
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    with umask(mask):
        write_lock(path, lock_of(basic_entry()))
    lock_file = tmp_path / "skills.lock.lck"
    assert stat.S_IMODE(os.lstat(lock_file).st_mode) == 0o666 & ~mask


def test_the_lock_file_beside_the_lock_is_0644_under_the_usual_umask(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import write_lock

    path = tmp_path / "skills.lock"
    with umask(0o022):
        write_lock(path, lock_of(basic_entry()))
    assert stat.S_IMODE(os.lstat(tmp_path / "skills.lock.lck").st_mode) == 0o644
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o644
