"""A reader of the ledger says `mirror_truncated` only about a reading that no append cut across.

`Ledger` reads the mirror and then the rows. Appends that land between the two reads (or one that
has committed its row and not yet written its line) look exactly like a mirror that was cut. The
reader then reads both again under the lock of the appender. What it answers comes from the reading
it verified: a row that left the table meanwhile is neither honoured nor forgotten.
"""

import fcntl
import os
import sqlite3
import stat
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    SUBJECT,
    Store,
    fill,
    make_store,
    mirror_lines,
    open_ledger,
)
from yakiire.core.db import open_db
from yakiire.supplychain import ledger as module
from yakiire.supplychain.errors import LedgerTampered, StoreError

WAIT_SECONDS: Final = 4.0


def _approved(store: Store) -> str:
    """Three events, the last one an approval; the id of the approval."""
    ledger = open_ledger(store)
    fill(ledger, 2)
    return ledger.append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={}
    ).id


def _cut_mirror(store: Store, kept: int) -> None:
    store.mirror.write_bytes(b"".join(line + b"\n" for line in mirror_lines(store.mirror)[:kept]))


@contextmanager
def _appender_lock(mirror: Path) -> Iterator[None]:
    fd = os.open(mirror, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def test_two_appends_between_the_reads_of_verify_chain_are_not_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    fill(open_ledger(store), 2)
    other = open_ledger(store, conn=open_db(store.db_path))
    real = module._read_mirror
    pending = [True]

    def read_then_append(path: Path) -> tuple[list[bytes], bytes]:
        found = real(path)
        if pending:
            pending.clear()
            fill(other, 2)
        return found

    monkeypatch.setattr(module, "_read_mirror", read_then_append)

    report = open_ledger(store).verify_chain()

    assert (report.ok, report.reason, report.rows, report.warnings) == (True, None, 4, ())


def test_approvals_for_beside_an_append_that_has_not_written_its_line_yet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    fill(open_ledger(store), 1)
    real_read, real_write = module._read_mirror, module._write_mirror
    committed, has_read = threading.Event(), threading.Event()
    written: list[str] = []

    def write_after_the_reader_has_read(fd: int, data: bytes) -> None:
        committed.set()
        has_read.wait(WAIT_SECONDS)
        real_write(fd, data)

    def read_and_tell(path: Path) -> tuple[list[bytes], bytes]:
        found = real_read(path)
        has_read.set()
        return found

    def approve() -> None:
        appender = open_ledger(store, conn=open_db(store.db_path))
        event = appender.append(
            "approve", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={}
        )
        written.append(event.id)

    monkeypatch.setattr(module, "_write_mirror", write_after_the_reader_has_read)
    monkeypatch.setattr(module, "_read_mirror", read_and_tell)
    thread = threading.Thread(target=approve)
    thread.start()
    try:
        assert committed.wait(WAIT_SECONDS)
        found = [event.id for event in open_ledger(store).approvals_for(BASIC, "external")]
    finally:
        has_read.set()
        thread.join(WAIT_SECONDS)

    assert found == written


def test_a_reader_that_cannot_get_a_settled_reading_says_busy_and_not_tampered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    _approved(store)
    _cut_mirror(store, 1)
    monkeypatch.setattr(module, "_LOCK_TIMEOUT_SECONDS", 0.05)
    ledger = open_ledger(store)

    with _appender_lock(store.mirror):
        with pytest.raises(StoreError, match="locked by another process"):
            ledger.verify_chain()
        with pytest.raises(StoreError, match="locked by another process"):
            ledger.approvals_for(BASIC, "external")


def test_a_mirror_that_was_cut_is_still_tampered_for_both_readers(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _approved(store)
    _cut_mirror(store, 1)
    ledger = open_ledger(store)

    assert ledger.verify_chain().reason == "mirror_truncated"
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        ledger.approvals_for(BASIC, "external")
    store.mirror.unlink()
    assert ledger.verify_chain().reason == "mirror_truncated"
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        ledger.approvals_for(BASIC, "external")
    assert not store.mirror.exists()  # a reader creates nothing


def test_a_reader_with_no_right_to_write_the_mirror_still_gets_the_verdict(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    _approved(store)
    _cut_mirror(store, 1)
    store.mirror.chmod(0o400)
    store.mirror.parent.chmod(0o500)
    try:
        ledger = open_ledger(store)
        assert ledger.verify_chain().reason == "mirror_truncated"
        with pytest.raises(LedgerTampered, match="mirror_truncated"):
            ledger.approvals_for(BASIC, "external")
        assert stat.S_IMODE(store.mirror.stat().st_mode) == 0o400
    finally:
        store.mirror.parent.chmod(0o700)
        store.mirror.chmod(0o600)


def test_a_reading_that_verifies_takes_no_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    approval = _approved(store)
    monkeypatch.setattr(module, "_LOCK_TIMEOUT_SECONDS", 0.05)
    ledger = open_ledger(store)

    with _appender_lock(store.mirror):
        assert ledger.verify_chain().ok
        assert [event.id for event in ledger.approvals_for(BASIC, "external")] == [approval]


def _delete_rows(store: Store, *ids: str) -> None:
    side = sqlite3.connect(store.db_path)
    with side:
        side.executemany("DELETE FROM sec_ledger WHERE id = ?", [(each,) for each in ids])
    side.close()


def test_a_row_that_leaves_while_the_reader_waits_for_the_lock_is_not_honoured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    approval = _approved(store)
    _cut_mirror(store, 2)  # a chained approval that the mirror does not hold
    real = module._lock

    def delete_then_lock(fd: int, kind: int = fcntl.LOCK_EX) -> None:
        _delete_rows(store, approval)
        real(fd, kind)

    monkeypatch.setattr(module, "_lock", delete_then_lock)

    with pytest.raises(LedgerTampered, match="rows_changed_during_read"):
        open_ledger(store).approvals_for(BASIC, "external")


def test_rows_that_leave_while_the_reader_waits_are_not_a_clean_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    events = fill(open_ledger(store), 4)
    _cut_mirror(store, 2)
    real = module._lock

    def delete_then_lock(fd: int, kind: int = fcntl.LOCK_EX) -> None:
        _delete_rows(store, events[2].id, events[3].id)
        real(fd, kind)

    monkeypatch.setattr(module, "_lock", delete_then_lock)

    report = open_ledger(store).verify_chain()

    assert (report.ok, report.reason) == (False, "rows_changed_during_read")


def test_approvals_for_answers_from_the_reading_it_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    approval = _approved(store)
    _cut_mirror(store, 2)
    real = module._read_mirror

    def delete_then_read(path: Path) -> tuple[list[bytes], bytes]:
        _delete_rows(store, approval)  # gone after it was found, before anything was checked
        return real(path)

    monkeypatch.setattr(module, "_read_mirror", delete_then_read)

    with pytest.raises(LedgerTampered, match="rows_changed_during_read"):
        open_ledger(store).approvals_for(BASIC, "external")


def test_a_row_after_the_approval_that_leaves_while_the_reader_waits_is_not_honoured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    _approved(store)
    after = fill(open_ledger(store), 1)[0]
    whole = store.mirror.read_bytes()
    _cut_mirror(store, 2)  # the lines of the approval and of the row after it are still to come
    real = module._lock

    def finish_and_delete_then_lock(fd: int, kind: int = fcntl.LOCK_EX) -> None:
        store.mirror.write_bytes(whole)  # the second reading verifies up to the approval
        _delete_rows(store, after.id)
        real(fd, kind)

    monkeypatch.setattr(module, "_lock", finish_and_delete_then_lock)

    with pytest.raises(LedgerTampered, match="rows_changed_during_read"):
        open_ledger(store).approvals_for(BASIC, "external")
