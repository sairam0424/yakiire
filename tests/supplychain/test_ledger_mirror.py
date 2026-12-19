"""S12 step 5 (S12 5.8): the JSONL mirror: mode, fsync, the crash window and the heal.

The mirror is one canonical line per event at `$YAKIIRE_HOME/security/ledger.jsonl`, mode 0600,
appended AFTER the commit and fsynced. The crash window is the time between the commit and that
write (injected here by replacing the module-level writer `_write_mirror`): it leaves the mirror
exactly one line behind, which `verify_chain` reports as the warning `mirror_behind` (never tamper)
and which the NEXT append heals under the same lock by first writing the missing line, after it
re-hashed that row. Anything else is refused and left as it is: a mirror two lines behind, an edited
or extra line, a row that does not re-hash. There is no repair flag (defect S-15): the public
surface is `append`, `approvals_for` and `verify_chain`, and nothing that rebuilds a mirror.
"""

import errno
import inspect
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.supplychain.ledger_support import (
    Store,
    edit_column,
    expected_line,
    fill,
    make_store,
    mirror_lines,
    open_ledger,
    stored_rows,
)
from yakiire.core.db import open_db

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger


class Crash(BaseException):
    """A crash that no `except Exception` may swallow (what a kill looks like from the inside)."""


def _fail_the_mirror_writes(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> None:
    from yakiire.supplychain import ledger as module

    def failing(fd: int, data: bytes) -> None:
        raise error

    monkeypatch.setattr(module, "_write_mirror", failing)


def _restore_the_mirror_writes(monkeypatch: pytest.MonkeyPatch, real: object) -> None:
    from yakiire.supplychain import ledger as module

    monkeypatch.setattr(module, "_write_mirror", real)


def _behind_by_one(store: Store, monkeypatch: pytest.MonkeyPatch) -> "Ledger":
    """Three events stored and mirrored, a fourth stored whose mirror write failed."""
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import StoreError

    ledger = open_ledger(store)
    fill(ledger, 3)
    real = module._write_mirror
    _fail_the_mirror_writes(monkeypatch, OSError(errno.ENOSPC, "disk full"))
    with pytest.raises(StoreError):
        fill(ledger, 1)
    _restore_the_mirror_writes(monkeypatch, real)
    return ledger


def _assert_mirror_equals_rows(store: Store, count: int) -> None:
    rows = stored_rows(store.conn)
    assert len(rows) == count
    assert mirror_lines(store.mirror) == [expected_line(row) for row in rows]


def test_the_mirror_is_created_0600_and_its_folder_0700_even_with_a_zero_umask(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    previous = os.umask(0)
    try:
        fill(open_ledger(store), 1)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(store.mirror.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.mirror.parent.stat().st_mode) == 0o700


def test_an_existing_mirror_with_wider_rights_is_made_0600(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.mirror.parent.mkdir(parents=True)
    store.mirror.write_bytes(b"")
    store.mirror.chmod(0o644)
    fill(open_ledger(store), 1)
    assert stat.S_IMODE(store.mirror.stat().st_mode) == 0o600


def test_each_append_writes_one_line_and_fsyncs_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    synced: list[int] = []
    real = os.fsync

    def spy(fd: int) -> None:
        synced.append(len(store.mirror.read_bytes()))
        real(fd)

    monkeypatch.setattr(os, "fsync", spy)
    fill(ledger, 2)
    assert len(synced) == 2
    assert synced[0] > 0  # the line was written before the fsync
    assert synced[1] > synced[0]
    _assert_mirror_equals_rows(store, 2)


def test_the_mirror_line_is_written_after_the_row_is_committed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    real = module._write_mirror
    seen: list[int] = []

    def spy(fd: int, data: bytes) -> None:
        seen.append(len(stored_rows(open_db(store.db_path))))  # another connection: committed rows
        real(fd, data)

    monkeypatch.setattr(module, "_write_mirror", spy)
    fill(ledger, 1)
    assert seen == [1]


def test_a_mirror_that_is_a_symlink_is_refused_and_its_target_left_alone(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    target = tmp_path / "elsewhere.jsonl"
    target.write_bytes(b"keep\n")
    store.mirror.parent.mkdir(parents=True)
    store.mirror.symlink_to(target)
    with pytest.raises(StoreError):
        fill(open_ledger(store), 1)
    assert target.read_bytes() == b"keep\n"
    assert stored_rows(store.conn) == []


def test_a_mirror_that_is_a_folder_is_refused(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    store.mirror.mkdir(parents=True)
    with pytest.raises(StoreError):
        fill(open_ledger(store), 1)
    assert stored_rows(store.conn) == []


def test_a_write_failure_after_the_commit_leaves_the_mirror_behind_and_the_next_append_heals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    ledger = _behind_by_one(store, monkeypatch)
    assert len(stored_rows(store.conn)) == 4
    assert len(mirror_lines(store.mirror)) == 3
    report = ledger.verify_chain()
    assert report.ok  # a warning, never tamper
    assert report.warnings == ("mirror_behind",)
    assert report.bad_id is None
    fill(ledger, 1)
    _assert_mirror_equals_rows(store, 5)
    assert ledger.verify_chain().warnings == ()


def test_a_crash_that_nothing_catches_leaves_the_same_state_and_releases_the_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 2)
    real = module._write_mirror
    _fail_the_mirror_writes(monkeypatch, Crash())
    with pytest.raises(Crash):
        fill(ledger, 1)
    _restore_the_mirror_writes(monkeypatch, real)
    assert (len(stored_rows(store.conn)), len(mirror_lines(store.mirror))) == (3, 2)
    assert ledger.verify_chain().warnings == ("mirror_behind",)
    fill(ledger, 1)  # would block for five seconds and fail if the crash had kept the lock
    _assert_mirror_equals_rows(store, 4)


def test_the_first_event_with_no_mirror_at_all_is_one_line_behind_and_heals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    real = module._write_mirror
    _fail_the_mirror_writes(monkeypatch, OSError(errno.EIO, "io"))
    with pytest.raises(StoreError):
        fill(ledger, 1)
    _restore_the_mirror_writes(monkeypatch, real)
    store.mirror.unlink()
    assert ledger.verify_chain().warnings == ("mirror_behind",)
    fill(ledger, 1)
    _assert_mirror_equals_rows(store, 2)


def test_a_failing_heal_stores_no_new_row_and_leaves_the_mirror_as_it_was(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    ledger = _behind_by_one(store, monkeypatch)
    before = store.mirror.read_bytes()
    real = module._write_mirror
    _fail_the_mirror_writes(monkeypatch, OSError(errno.EIO, "io"))
    with pytest.raises(StoreError):
        fill(ledger, 1)
    _restore_the_mirror_writes(monkeypatch, real)
    assert len(stored_rows(store.conn)) == 4
    assert store.mirror.read_bytes() == before
    fill(ledger, 1)
    _assert_mirror_equals_rows(store, 5)


def test_a_torn_last_line_that_is_the_start_of_the_missing_line_is_behind_and_heals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(tmp_path)
    ledger = _behind_by_one(store, monkeypatch)
    missing = expected_line(stored_rows(store.conn)[3])
    with store.mirror.open("ab") as handle:
        handle.write(missing[:25])
    assert ledger.verify_chain().warnings == ("mirror_behind",)
    fill(ledger, 1)
    _assert_mirror_equals_rows(store, 5)


def test_a_torn_last_line_that_is_not_the_start_of_the_missing_line_is_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = _behind_by_one(store, monkeypatch)
    with store.mirror.open("ab") as handle:
        handle.write(b'{"actor":"someone else"')
    before = store.mirror.read_bytes()
    report = ledger.verify_chain()
    assert (report.ok, report.reason) == (False, "mirror_line_mismatch")
    with pytest.raises(LedgerTampered, match="mirror_line_mismatch"):
        fill(ledger, 1)
    assert store.mirror.read_bytes() == before
    assert len(stored_rows(store.conn)) == 4


def test_the_heal_re_hashes_the_missing_row_and_refuses_one_that_was_edited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = _behind_by_one(store, monkeypatch)
    edit_column(store.conn, stored_rows(store.conn)[3]["id"], "actor", "mallory")
    before = store.mirror.read_bytes()
    with pytest.raises(LedgerTampered, match="hash_mismatch"):
        fill(ledger, 1)
    assert store.mirror.read_bytes() == before
    assert len(stored_rows(store.conn)) == 4


def test_a_mirror_two_lines_behind_is_not_healed_by_an_append(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 4)
    lines = mirror_lines(store.mirror)
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines[:2]))
    before = store.mirror.read_bytes()
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        fill(ledger, 1)
    assert store.mirror.read_bytes() == before
    assert len(stored_rows(store.conn)) == 4


def test_an_edited_last_mirror_line_or_an_extra_one_refuses_the_append(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 3)
    original = store.mirror.read_bytes()
    lines = mirror_lines(store.mirror)
    lines[2] = lines[2].replace(b'"actor":"local"', b'"actor":"zzzzz"')
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines))
    with pytest.raises(LedgerTampered, match="mirror_line_mismatch"):
        fill(ledger, 1)
    store.mirror.write_bytes(original + b"extra\n")
    with pytest.raises(LedgerTampered, match="mirror_extra"):
        fill(ledger, 1)
    assert len(stored_rows(store.conn)) == 3


def test_a_mirror_deleted_under_several_rows_refuses_the_append(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 3)
    store.mirror.unlink()
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        fill(ledger, 1)
    assert not store.mirror.exists() or store.mirror.read_bytes() == b""
    assert len(stored_rows(store.conn)) == 3


def test_there_is_no_repair_flag_and_no_method_that_rebuilds_a_mirror() -> None:
    from yakiire.supplychain.ledger import Ledger

    public = sorted(name for name in dir(Ledger) if not name.startswith("_"))
    assert public == ["append", "approvals_for", "verify_chain"]
    assert list(inspect.signature(Ledger.__init__).parameters) == [
        "self",
        "conn",
        "mirror_path",
        "clock",
        "ids",
    ]
    assert list(inspect.signature(Ledger.verify_chain).parameters) == ["self", "anchor"]
    assert list(inspect.signature(Ledger.append).parameters) == [
        "self",
        "event",
        "subject_key",
        "folder_hash",
        "tier",
        "actor",
        "detail",
    ]
