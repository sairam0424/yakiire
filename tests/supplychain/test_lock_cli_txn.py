"""Wave 2 S12-C, unit U3: the transactional lock-plus-ledger write and the append-only path.

Real lock files, a real ledger (store, chain, mirror) and a recording event sink; the only fake is
`ProbeLedger`, which wraps the real ledger to read the lock bytes at append time and to fail the
Nth append. The order proof: while the rows are appended the lock bytes are still the old ones and
no event is out; after the call the lock is the new one and exactly one event is out.
"""

import json
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

from tests.supplychain.ledger_support import BASIC, edit_column, fill, mirror_lines, stored_rows
from tests.supplychain.lock_cli_support import (
    GOLDEN_LOCK_CHANGED,
    HEAVY_MODULES,
    LOCK_CHANGED_NAME,
    SRC_PACKAGE,
    ProbeLedger,
    RecordingSink,
    adding,
    inert_rule_violations,
    loaded_after_import,
    make_home,
    real_ledger,
)
from tests.supplychain.lock_support import BASIC_KEY, basic_entry, lock_of

if TYPE_CHECKING:
    from yakiire.supplychain.lock_txn import Announcement, LedgerStep
    from yakiire.supplychain.lockfile import Lockfile

ACTOR: Final = "tester"
OLD_NAME: Final = "old"


def _steps(*events: str) -> "tuple[LedgerStep, ...]":
    from yakiire.supplychain.lock_txn import LedgerStep

    return tuple(
        LedgerStep(event, BASIC_KEY, BASIC, "external", {"decision": "allow"}) for event in events
    )


def _announce(action: str = "add") -> "Announcement":
    from yakiire.supplychain.lock_txn import Announcement

    return Announcement(BASIC_KEY, action, BASIC, "external")


def _seed_lock(path: Path) -> bytes:
    """Write a lock that holds one entry other than the golden one; return its bytes."""
    from yakiire.supplychain.lockfile import write_lock

    write_lock(path, lock_of(basic_entry(name=OLD_NAME)))
    return path.read_bytes()


def _failing_change(_lock: "Lockfile") -> "Lockfile":
    raise RuntimeError("the change failed")


def test_a_commit_writes_the_lock_the_rows_and_exactly_one_event(tmp_path: Path) -> None:
    from yakiire.supplychain.events import PAYLOAD_KEYS
    from yakiire.supplychain.lock_txn import commit_change
    from yakiire.supplychain.lockfile import dump_lock

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    sink = RecordingSink()
    rows = commit_change(
        lock_path,
        adding(basic_entry()),
        _steps("install"),
        ledger=ledger,
        actor=ACTOR,
        sink=sink,
        announce=_announce(),
    )
    assert lock_path.read_text(encoding="utf-8") == dump_lock(lock_of(basic_entry()))
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["install"]
    assert [row.id for row in rows] == [row["id"] for row in stored]
    assert stored[0]["subject_key"] == BASIC_KEY
    assert stored[0]["folder_hash"] == BASIC
    assert stored[0]["tier"] == "external"
    assert stored[0]["actor"] == ACTOR
    assert json.loads(stored[0]["detail_json"]) == {"decision": "allow"}
    assert ledger.verify_chain().ok
    assert sink.events == [(LOCK_CHANGED_NAME, GOLDEN_LOCK_CHANGED)]
    assert list(sink.events[0][1]) == list(PAYLOAD_KEYS[LOCK_CHANGED_NAME])


def test_the_golden_hash_is_the_hash_of_the_golden_entry() -> None:
    assert GOLDEN_LOCK_CHANGED["folder_hash"] == basic_entry().folder_hash == BASIC


def test_the_rows_are_appended_while_the_lock_is_old_and_the_event_comes_last(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_txn import commit_change
    from yakiire.supplychain.lockfile import dump_lock

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    sink = RecordingSink()
    seen: list[tuple[bytes, int]] = []
    probe = ProbeLedger(
        ledger, before=lambda _index: seen.append((lock_path.read_bytes(), len(sink.events)))
    )
    commit_change(
        lock_path,
        adding(basic_entry()),
        _steps("install", "approve"),
        ledger=probe,
        actor=ACTOR,
        sink=sink,
        announce=_announce(),
    )
    assert seen == [(old_bytes, 0), (old_bytes, 0)]
    new_lock = lock_of(basic_entry(name=OLD_NAME), basic_entry())
    assert lock_path.read_bytes() == dump_lock(new_lock).encode("utf-8")
    assert [row["event"] for row in stored_rows(store.conn)] == ["install", "approve"]
    assert len(sink.events) == 1


def test_a_change_that_raises_leaves_the_lock_no_row_and_no_event(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    sink = RecordingSink()
    probe = ProbeLedger(ledger)
    with pytest.raises(RuntimeError, match="the change failed"):
        commit_change(
            lock_path,
            _failing_change,
            _steps("install"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert lock_path.read_bytes() == old_bytes
    assert probe.calls == []
    assert stored_rows(store.conn) == []
    assert sink.events == []


def test_a_lock_that_would_not_read_back_leaves_zero_rows_and_the_original_error(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    sink = RecordingSink()
    probe = ProbeLedger(ledger)
    with pytest.raises(LockCorrupt):
        commit_change(
            lock_path,
            adding(basic_entry(folder_hash="not-a-hash")),
            _steps("install"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert lock_path.read_bytes() == old_bytes
    assert probe.calls == []
    assert stored_rows(store.conn) == []
    assert sink.events == []


def test_a_tampered_chain_passes_through_and_nothing_is_written(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    first = fill(ledger, 1)[0]
    edit_column(store.conn, first.id, "actor", "mallory")
    lock_path = make_home(tmp_path) / "skills.lock"
    sink = RecordingSink()
    with pytest.raises(LedgerTampered):
        commit_change(
            lock_path,
            adding(basic_entry()),
            _steps("install"),
            ledger=ledger,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert len(stored_rows(store.conn)) == 1
    assert not lock_path.exists()
    assert sink.events == []


def test_a_second_append_that_fails_leaves_one_fail_row_and_no_lock_and_no_event(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    sink = RecordingSink()
    probe = ProbeLedger(ledger, fail_before={1: StoreError("sec_ledger", "cannot be written")})
    with pytest.raises(LedgerWriteFailed) as caught:
        commit_change(
            lock_path,
            adding(basic_entry()),
            _steps("install", "approve"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert caught.value.reason == "ledger_write_failed"
    assert isinstance(caught.value.__cause__, StoreError)
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["install", "fail"]
    assert json.loads(stored[1]["detail_json"]) == {
        "stage": "ledger_append",
        "action": "add",
        "ref": stored[0]["id"],
        "error": "StoreError",
    }
    assert stored[1]["subject_key"] == BASIC_KEY
    assert lock_path.read_bytes() == old_bytes
    assert sink.events == []


def test_a_first_append_that_fails_writes_nothing_else(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    sink = RecordingSink()
    probe = ProbeLedger(ledger, fail_before={0: StoreError("sec_ledger", "cannot be written")})
    with pytest.raises(LedgerWriteFailed):
        commit_change(
            lock_path,
            adding(basic_entry()),
            _steps("install"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert probe.calls == [("install", BASIC_KEY)]
    assert stored_rows(store.conn) == []
    assert not lock_path.exists()
    assert sink.events == []


def test_a_mirror_failure_after_the_commit_leaves_the_row_stored_and_no_event(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    lock_path = make_home(tmp_path) / "skills.lock"
    sink = RecordingSink()
    mirror_error = StoreError("ledger mirror", "the row is stored and its line is not")
    probe = ProbeLedger(ledger, fail_after={0: mirror_error})
    with pytest.raises(LedgerWriteFailed):
        commit_change(
            lock_path,
            adding(basic_entry()),
            _steps("install"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    assert [row["event"] for row in stored_rows(store.conn)] == ["install"]
    assert not lock_path.exists()
    assert sink.events == []


def test_a_failed_lock_write_leaves_one_fail_row_with_the_class_name_and_no_event(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_errors import LockWriteFailed
    from yakiire.supplychain.lock_txn import commit_change

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    lock_path = home / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    sink = RecordingSink()
    home.chmod(0o500)
    try:
        if os.access(home, os.W_OK):
            pytest.skip("this user can write to a read-only folder (root): see the folder case")
        with pytest.raises(LockWriteFailed) as caught:
            commit_change(
                lock_path,
                adding(basic_entry()),
                _steps("install", "approve"),
                ledger=ledger,
                actor=ACTOR,
                sink=sink,
                announce=_announce(),
            )
    finally:
        home.chmod(0o700)
    assert caught.value.reason == "lock_write_failed"
    assert isinstance(caught.value.__cause__, PermissionError)
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["install", "approve", "fail"]
    detail = json.loads(stored[2]["detail_json"])
    assert detail == {
        "stage": "lock_write",
        "action": "add",
        "ref": stored[0]["id"],
        "error": "PermissionError",
    }
    assert str(tmp_path) not in stored[2]["detail_json"]
    assert "denied" not in stored[2]["detail_json"].lower()
    assert stored[2]["subject_key"] == BASIC_KEY
    assert stored[2]["folder_hash"] == BASIC
    assert lock_path.read_bytes() == old_bytes
    assert sink.events == []
    assert ledger.verify_chain().ok
    assert sorted(p.name for p in home.iterdir()) == ["skills.lock", "skills.lock.lck"]


def test_append_only_writes_the_row_publishes_once_and_leaves_the_lock_alone(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_txn import append_only

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    lock_path = home / "skills.lock"
    old_bytes = _seed_lock(lock_path)
    os.utime(lock_path, ns=(1_000_000_000, 1_000_000_000))
    before = os.lstat(lock_path)
    names_before = sorted(p.name for p in home.iterdir())
    sink = RecordingSink()
    rows = append_only(
        _steps("approve"),
        ledger=ledger,
        actor=ACTOR,
        sink=sink,
        announce=_announce("approve"),
    )
    after = os.lstat(lock_path)
    assert lock_path.read_bytes() == old_bytes
    assert (after.st_mtime_ns, after.st_ino, stat.S_IMODE(after.st_mode)) == (
        before.st_mtime_ns,
        before.st_ino,
        stat.S_IMODE(before.st_mode),
    )
    assert sorted(p.name for p in home.iterdir()) == names_before
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["approve"]
    assert [row.id for row in rows] == [stored[0]["id"]]
    assert sink.events == [(LOCK_CHANGED_NAME, {**GOLDEN_LOCK_CHANGED, "action": "approve"})]


def test_append_only_creates_no_lock_file_when_there_is_none(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_txn import append_only

    ledger, _store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    append_only(
        _steps("approve"),
        ledger=ledger,
        actor=ACTOR,
        sink=RecordingSink(),
        announce=_announce("approve"),
    )
    assert list(home.iterdir()) == []


def test_append_only_with_a_failing_second_append_leaves_a_fail_row_and_no_event(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_txn import append_only

    ledger, store = real_ledger(tmp_path)
    sink = RecordingSink()
    probe = ProbeLedger(ledger, fail_before={1: StoreError("sec_ledger", "cannot be written")})
    with pytest.raises(LedgerWriteFailed):
        append_only(
            _steps("approve", "approve"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce("approve"),
        )
    stored = stored_rows(store.conn)
    assert [row["event"] for row in stored] == ["approve", "fail"]
    assert json.loads(stored[1]["detail_json"])["stage"] == "ledger_append"
    assert sink.events == []


def test_append_only_after_a_mirror_failure_keeps_the_row_and_publishes_nothing(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_txn import append_only

    ledger, store = real_ledger(tmp_path)
    sink = RecordingSink()
    mirror_error = StoreError("ledger mirror", "the row is stored and its line is not")
    probe = ProbeLedger(ledger, fail_after={0: mirror_error})
    with pytest.raises(LedgerWriteFailed):
        append_only(
            _steps("approve"),
            ledger=probe,
            actor=ACTOR,
            sink=sink,
            announce=_announce("approve"),
        )
    assert [row["event"] for row in stored_rows(store.conn)] == ["approve"]
    assert len(mirror_lines(store.mirror)) == 1
    assert sink.events == []


def test_a_change_with_no_step_is_refused_before_anything_is_touched(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_txn import append_only, commit_change

    ledger, store = real_ledger(tmp_path)
    home = make_home(tmp_path)
    sink = RecordingSink()
    with pytest.raises(ValueError, match="at least one step"):
        commit_change(
            home / "skills.lock",
            adding(basic_entry()),
            (),
            ledger=ledger,
            actor=ACTOR,
            sink=sink,
            announce=_announce(),
        )
    with pytest.raises(ValueError, match="at least one step"):
        append_only((), ledger=ledger, actor=ACTOR, sink=sink, announce=_announce())
    assert list(home.iterdir()) == []
    assert stored_rows(store.conn) == []
    assert sink.events == []


def test_importing_the_module_loads_neither_typer_sqlite3_nor_ruamel(tmp_path: Path) -> None:
    loaded = loaded_after_import("yakiire.supplychain.lock_txn", cwd=tmp_path)
    assert {name for name in loaded if name.split(".")[0] in HEAVY_MODULES} == set()


def test_the_module_follows_the_inert_rule() -> None:
    assert inert_rule_violations(SRC_PACKAGE / "lock_txn.py") == []
