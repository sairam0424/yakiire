"""Wave 2 S12-C, unit U3: the modes, the refused destinations and the concurrency of the write.

Modes (OD-W2-19 A, documented and not clamped): the lock is 0666 minus the umask; the ledger mirror
is 0600 and its folder 0700 whatever the umask. A lock destination that is a symlink or a folder is
refused with the target untouched: when it is there from the start the read of the old lock
refuses it (`LockCorrupt`, nothing written); when it is put there while the rows are appended the
write refuses it (`LockWriteFailed`, one `fail` row).
"""

import json
import os
import stat
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

from tests.supplychain.ledger_support import BASIC, make_store, mirror_lines, stored_rows
from tests.supplychain.lock_cli_support import (
    ProbeLedger,
    RecordingSink,
    adding,
    make_home,
    real_ledger,
)
from tests.supplychain.lock_support import BASIC_KEY, basic_entry, umask

if TYPE_CHECKING:
    from yakiire.supplychain.lock_txn import Announcement, LedgerAppender, LedgerStep

ACTOR: Final = "tester"
WRITERS: Final = 8
LEFTOVER_SUFFIXES: Final = (".tmp",)


def _steps(key: str = BASIC_KEY) -> "tuple[LedgerStep, ...]":
    from yakiire.supplychain.lock_txn import LedgerStep

    return (LedgerStep("install", key, BASIC, "external", {"decision": "allow"}),)


def _announce(key: str = BASIC_KEY) -> "Announcement":
    from yakiire.supplychain.lock_txn import Announcement

    return Announcement(key, "add", BASIC, "external")


def _commit_basic(lock_path: Path, ledger: "LedgerAppender") -> RecordingSink:
    from yakiire.supplychain.lock_txn import commit_change

    sink = RecordingSink()
    commit_change(
        lock_path,
        adding(basic_entry()),
        _steps(),
        ledger=ledger,
        actor=ACTOR,
        sink=sink,
        announce=_announce(),
    )
    return sink


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.parametrize(
    ("mask", "mode"), [(0o022, 0o644), (0o002, 0o664), (0o000, 0o666)], ids=["022", "002", "000"]
)
def test_the_lock_mode_is_0666_minus_the_umask_and_is_not_clamped(
    tmp_path: Path, mask: int, mode: int
) -> None:
    lock_path = make_home(tmp_path) / "skills.lock"
    ledger, _store = real_ledger(tmp_path)
    with umask(mask):
        _commit_basic(lock_path, ledger)
    assert _mode(lock_path) == mode


@pytest.mark.parametrize("mask", [0o022, 0o000, 0o077], ids=["022", "000", "077"])
def test_the_mirror_is_0600_and_its_folder_0700_whatever_the_umask(
    tmp_path: Path, mask: int
) -> None:
    ledger, store = real_ledger(tmp_path)
    from yakiire.supplychain.lock_txn import commit_change

    with umask(mask):
        commit_change(
            make_home(tmp_path) / "skills.lock",
            adding(basic_entry()),
            _steps(),
            ledger=ledger,
            actor=ACTOR,
            sink=RecordingSink(),
            announce=_announce(),
        )
    assert _mode(store.mirror) == 0o600
    assert _mode(store.mirror.parent) == 0o700
    assert len(mirror_lines(store.mirror)) == 1


def test_a_successful_write_leaves_no_temporary_file_and_an_empty_lock_file(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    ledger, _store = real_ledger(tmp_path)
    _commit_basic(home / "skills.lock", ledger)
    assert sorted(p.name for p in home.iterdir()) == ["skills.lock", "skills.lock.lck"]
    assert (home / "skills.lock.lck").stat().st_size == 0


def test_a_symlink_that_is_already_the_lock_is_refused_and_the_target_untouched(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    victim = tmp_path / "victim"
    victim.write_text("precious", encoding="utf-8")
    lock_path = home / "skills.lock"
    lock_path.symlink_to(victim)
    probe = ProbeLedger(ledger)
    with pytest.raises(LockCorrupt):
        _commit_basic(lock_path, probe)
    assert victim.read_text(encoding="utf-8") == "precious"
    assert lock_path.is_symlink()
    assert probe.calls == []
    assert stored_rows(store.conn) == []


def test_a_folder_that_is_already_the_lock_is_refused_and_left_alone(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    lock_path = home / "skills.lock"
    lock_path.mkdir()
    (lock_path / "keep").write_text("kept", encoding="utf-8")
    with pytest.raises(LockCorrupt):
        _commit_basic(lock_path, ProbeLedger(ledger))
    assert (lock_path / "keep").read_text(encoding="utf-8") == "kept"
    assert stored_rows(store.conn) == []


@pytest.mark.parametrize("kind", ["symlink", "folder"])
def test_a_destination_that_appears_during_the_change_is_refused_with_one_fail_row(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.supplychain.lock_errors import LockWriteFailed

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    victim = tmp_path / "victim"
    victim.write_text("precious", encoding="utf-8")
    lock_path = home / "skills.lock"
    target = victim if kind == "symlink" else None

    def swap(index: int) -> None:
        if index != 0:
            return
        if target is None:
            lock_path.mkdir()
        else:
            lock_path.symlink_to(target)

    probe = ProbeLedger(ledger, before=swap)
    with pytest.raises(LockWriteFailed):
        _commit_basic(lock_path, probe)
    assert victim.read_text(encoding="utf-8") == "precious"
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["install", "fail"]
    detail = json.loads(stored[1]["detail_json"])
    assert detail["stage"] == "lock_write"
    assert detail["error"] == "UnsafeFile"
    assert detail["ref"] == stored[0]["id"]
    assert not [p for p in home.iterdir() if p.name.endswith(LEFTOVER_SUFFIXES)]
    if kind == "symlink":
        assert lock_path.is_symlink()
    else:
        assert lock_path.is_dir()


def test_eight_concurrent_commits_lose_no_entry_and_the_chain_holds(tmp_path: Path) -> None:
    from yakiire.core.clock import SystemClock
    from yakiire.core.db import open_db
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.ledger import Ledger
    from yakiire.supplychain.lock_txn import commit_change
    from yakiire.supplychain.lockfile import load_lock

    store = make_store(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    barrier = threading.Barrier(WRITERS)
    sinks = [RecordingSink() for _ in range(WRITERS)]

    def write(index: int) -> None:
        entry = basic_entry(name=f"w{index}")
        conn = open_db(store.db_path)
        try:
            ledger = Ledger(conn, store.mirror, SystemClock(), UlidGenerator())
            barrier.wait(timeout=60)
            commit_change(
                lock_path,
                adding(entry),
                _steps(entry.key),
                ledger=ledger,
                actor=f"w{index}",
                sink=sinks[index],
                announce=_announce(entry.key),
            )
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=WRITERS) as pool:
        list(pool.map(write, range(WRITERS)))
    keys = {basic_entry(name=f"w{index}").key for index in range(WRITERS)}
    assert set(load_lock(lock_path).entries) == keys
    rows = stored_rows(store.conn)
    assert sorted(row["subject_key"] for row in rows) == sorted(keys)
    assert {row["event"] for row in rows} == {"install"}
    assert len(mirror_lines(store.mirror)) == WRITERS
    assert all(len(sink.events) == 1 for sink in sinks)
    home = lock_path.parent
    assert sorted(p.name for p in home.iterdir()) == ["skills.lock", "skills.lock.lck"]
