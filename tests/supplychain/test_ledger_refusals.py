"""S12 step 5, fix round: the refusals that each decide whether the gate sees an approval (S12G-4).

What is pinned here and nowhere else: `approvals_for` reads the rows in `id` order (a clock that
stepped back must not hide a tampered later approval), returns the `approve` events only, refuses
a malformed one instead of skipping it, refuses a mirror two lines behind and one line behind the
head approval (W5, S12G-4 option 1), and refuses a row spliced into the middle of the chain (the
row after it no longer links to it);
`verify_chain` treats an empty anchor as a mismatch and reads the mirror without following a
symbolic link; the heal refuses a torn tail with no missing row and a missing row that is not linked
to the last mirrored one; an error never echoes an id that is no ULID nor a value of the stored row;
a `BaseException` inside the transaction rolls it back.
The limit that remains is pinned too: a forger who rewrites every later row and the mirror is
revealed only by the external anchor, while a forged head approval that has no mirror line yet is
refused by `approvals_for` and still shown by the anchor.
The second fix round adds: a store error on the read of the rows after the approving row is
refused, the error of a broken link there never echoes the stored link, those rows are read in id
order, and an approving row that rows follow must have its mirror line.
"""

import errno
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    MINUTE,
    SUBJECT,
    T0,
    ScriptedIds,
    Store,
    approve_row,
    edit_column,
    expected_line,
    insert_row,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    spaced_id,
    stored_rows,
)

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger, LedgerEvent

_FORGED_ID = spaced_id(1)[:-2] + "15"  # sorts between the first and the second spaced id


class ListClock:
    """The readings in the order given, whatever they are: a clock that can step back."""

    def __init__(self, *values: int) -> None:
        self._values = list(values)

    def now_ms(self) -> int:
        return self._values.pop(0)


class InterruptedIds:
    def new(self) -> str:
        raise KeyboardInterrupt


class SuffixReadFails(sqlite3.Connection):
    """A connection on which only the read of the rows after the approving row fails."""

    def execute(self, sql: str, /, *args: Any) -> sqlite3.Cursor:
        if "WHERE id > ?" in sql:
            raise sqlite3.OperationalError("disk I/O error")
        return super().execute(sql, *args)


def _approve(ledger: "Ledger", actor: str) -> "LedgerEvent":
    return ledger.append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor=actor, detail={"note": "ok"}
    )


def _scan(ledger: "Ledger", name: str = "basic") -> "LedgerEvent":
    return ledger.append(
        "scan", f"skill:{name}@local", folder_hash=BASIC, tier="external", actor="local", detail={}
    )


def _scan_approve_approve(tmp_path: Path) -> tuple[Store, "Ledger"]:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(*(spaced_id(i) for i in range(1, 4))))
    _scan(ledger)
    _approve(ledger, "alice")
    _approve(ledger, "bob")
    return store, ledger


def _three_scans(tmp_path: Path) -> tuple[Store, "Ledger"]:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(*(spaced_id(i) for i in range(1, 4))))
    for name in ("a", "b", "c"):
        _scan(ledger, name)
    return store, ledger


def _write_mirror_lines(store: Store, lines: list[bytes]) -> None:
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines))


def test_a_tampered_later_approval_is_refused_even_when_its_ts_sorts_before_the_earlier_one(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    clock = ListClock(T0 + 10 * MINUTE, T0)  # the second event is stamped earlier than the first
    ledger = open_ledger(store, clock=clock, ids=ScriptedIds(spaced_id(1), spaced_id(2)))
    _approve(ledger, "alice")
    second = _approve(ledger, "bob")
    assert [e.actor for e in ledger.approvals_for(BASIC, "external")] == ["alice", "bob"]
    edit_column(store.conn, second.id, "detail_json", '{"note":"edited"}')
    with pytest.raises(LedgerTampered):
        ledger.approvals_for(BASIC, "external")


def test_approvals_for_refuses_a_mirror_two_lines_behind_the_approving_row(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger = _scan_approve_approve(tmp_path)
    _write_mirror_lines(store, mirror_lines(store.mirror)[:1])
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        ledger.approvals_for(BASIC, "external")


def test_approvals_for_refuses_a_mirror_one_line_behind_the_head_approval(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger = _scan_approve_approve(tmp_path)
    _write_mirror_lines(store, mirror_lines(store.mirror)[:2])
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        ledger.approvals_for(BASIC, "external")


def test_an_empty_anchor_fails_closed_as_a_mismatch_and_never_means_no_anchor(
    tmp_path: Path,
) -> None:
    _store, ledger = _scan_approve_approve(tmp_path)
    assert ledger.verify_chain(anchor=None).ok
    report = ledger.verify_chain(anchor="")
    assert report.tampered
    assert report.reason == "anchor_mismatch"


def test_the_error_of_a_row_whose_id_is_not_a_ulid_never_echoes_that_id(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger = _scan_approve_approve(tmp_path)
    head = stored_rows(store.conn)[-1]["id"]
    edit_column(store.conn, head, "id", "ghp_SECRETSECRETSECRET1234")
    with pytest.raises(LedgerTampered) as caught:
        _scan(ledger)
    assert "row_malformed" in str(caught.value)
    assert "SECRET" not in str(caught.value)


def test_verify_chain_refuses_a_mirror_that_is_a_symbolic_link(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    store, ledger = _scan_approve_approve(tmp_path)
    real = store.mirror.with_name("real.jsonl")
    store.mirror.rename(real)
    store.mirror.symlink_to(real)
    with pytest.raises(StoreError):
        ledger.verify_chain()


def test_approvals_for_returns_the_approve_events_and_never_an_override(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(2)))
    _approve(ledger, "alice")
    ledger.append(
        "override", SUBJECT, folder_hash=BASIC, tier="external", actor="bob", detail={"reason": "x"}
    )
    assert [e.event for e in ledger.approvals_for(BASIC, "external")] == ["approve"]


def test_a_malformed_approve_row_is_refused_and_not_skipped(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1)))
    only = _approve(ledger, "alice")
    edit_column(store.conn, only.id, "detail_json", "[1]")  # a valid id, a detail that is no object
    with pytest.raises(LedgerTampered, match="row_malformed"):
        ledger.approvals_for(BASIC, "external")


def test_a_non_exception_exit_inside_the_transaction_rolls_it_back(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        _scan(open_ledger(store, ids=InterruptedIds()))
    assert not store.conn.in_transaction
    follow_up = _scan(open_ledger(store, ids=ScriptedIds(spaced_id(1))))
    assert follow_up.id == spaced_id(1)


def test_a_torn_tail_with_no_missing_row_refuses_the_append_and_leaves_the_mirror(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(2)))
    _approve(ledger, "alice")
    with store.mirror.open("ab") as handle:
        handle.write(b'{"id":"01KB')
    before = store.mirror.read_bytes()
    with pytest.raises(LedgerTampered, match="mirror_extra"):
        _approve(ledger, "bob")
    assert store.mirror.read_bytes() == before
    assert len(stored_rows(store.conn)) == 1


def test_the_heal_refuses_a_missing_row_that_is_not_linked_to_the_last_mirrored_one(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(3)))
    _approve(ledger, "alice")
    insert_row(store.conn, approve_row(row_id=spaced_id(2), prev_hash="f" * 64))
    before = store.mirror.read_bytes()
    with pytest.raises(LedgerTampered, match="prev_hash_mismatch"):
        _approve(ledger, "bob")
    assert store.mirror.read_bytes() == before
    assert len(stored_rows(store.conn)) == 2


def test_the_error_after_a_failed_mirror_write_names_no_value_of_the_stored_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import StoreError

    def failing(fd: int, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "disk full")

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1)))
    monkeypatch.setattr(module, "_write_mirror", failing)
    with pytest.raises(StoreError) as caught:
        ledger.append(
            "approve",
            "skill:distinctive-subject@local",
            folder_hash=BASIC,
            tier="external",
            actor="distinctive-actor",
            detail={"note": "distinctive-note"},
        )
    text = str(caught.value)
    assert "the row is stored and its line is not" in text
    for value in (spaced_id(1), "distinctive-subject", "distinctive-actor", "distinctive-note"):
        assert value not in text
    assert BASIC not in text


def test_a_forged_approval_spliced_into_the_middle_of_the_chain_is_refused(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger = _three_scans(tmp_path)
    first = stored_rows(store.conn)[0]
    forged = approve_row(row_id=_FORGED_ID, prev_hash=first["hash"])
    insert_row(store.conn, forged)
    lines = mirror_lines(store.mirror)
    lines.insert(1, expected_line(forged))
    _write_mirror_lines(store, lines)
    assert ledger.verify_chain().tampered
    with pytest.raises(LedgerTampered, match="prev_hash_mismatch"):
        ledger.approvals_for(BASIC, "external")


def test_a_forged_approval_whose_next_row_was_re_sealed_is_refused_at_the_row_after_that(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger = _three_scans(tmp_path)
    original = stored_rows(store.conn)
    forged = approve_row(row_id=_FORGED_ID, prev_hash=original[0]["hash"])
    second = sealed({**original[1], "prev_hash": forged["hash"]})
    insert_row(store.conn, forged)
    store.conn.execute(
        "UPDATE sec_ledger SET prev_hash = ?, hash = ? WHERE id = ?",
        (second["prev_hash"], second["hash"], second["id"]),
    )
    store.conn.commit()
    lines = mirror_lines(store.mirror)
    lines.insert(1, expected_line(forged))
    _write_mirror_lines(store, lines)
    with pytest.raises(LedgerTampered, match="prev_hash_mismatch") as caught:
        ledger.approvals_for(BASIC, "external")
    assert original[2]["id"] in str(caught.value)  # the first row that no longer links


def test_a_forger_who_rewrites_every_later_row_and_the_mirror_is_the_limit_the_anchor_reveals(
    tmp_path: Path,
) -> None:
    store, ledger = _three_scans(tmp_path)
    original = stored_rows(store.conn)
    forged = approve_row(row_id=_FORGED_ID, prev_hash=original[0]["hash"])
    rebuilt = [original[0], forged]
    for row in original[1:]:
        rebuilt.append(sealed({**row, "prev_hash": rebuilt[-1]["hash"]}))
    store.conn.execute("DELETE FROM sec_ledger WHERE id > ?", (original[0]["id"],))
    store.conn.commit()
    for row in rebuilt[1:]:
        insert_row(store.conn, row)
    _write_mirror_lines(store, [expected_line(row) for row in rebuilt])
    assert ledger.verify_chain().ok  # no unkeyed chain can tell: this is why the anchor exists
    assert [e.actor for e in ledger.approvals_for(BASIC, "external")] == ["mallory"]
    report = ledger.verify_chain(anchor=original[-1]["hash"])
    assert report.tampered
    assert report.reason == "anchor_mismatch"


_LINK_TOKEN = ("gh" + "p_" + "Zz9Y" * 14)[:59]  # 59 characters: with the escape, 64 for the column
_STORED_LINK = "\x1b[31m" + _LINK_TOKEN


def test_a_store_error_on_the_read_of_the_rows_after_the_approving_row_is_refused(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError

    store, _ledger = _scan_approve_approve(tmp_path)
    failing = sqlite3.connect(store.db_path, factory=SuffixReadFails)
    try:
        ledger = open_ledger(store, conn=failing)
        assert ledger.verify_chain().ok  # only the read of the later rows fails
        with pytest.raises(StoreError, match="cannot be read"):
            ledger.approvals_for(BASIC, "external")
    finally:
        failing.close()


def test_the_error_of_a_broken_link_after_the_approving_row_never_echoes_the_stored_link(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(*(spaced_id(i) for i in range(1, 4))))
    _scan(ledger)
    _approve(ledger, "alice")
    later = _scan(ledger, "later")
    assert len(_STORED_LINK) == 64
    edit_column(store.conn, later.id, "prev_hash", _STORED_LINK)
    with pytest.raises(LedgerTampered) as caught:
        ledger.approvals_for(BASIC, "external")
    text = str(caught.value)
    assert text.endswith(f"prev_hash_mismatch at {later.id}")
    assert _LINK_TOKEN[:12] not in text
    assert "31m" not in text


def test_the_rows_after_the_approving_row_are_read_in_id_order_when_the_clock_stepped_back(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    # the third row is stamped after the first and before the second
    clock = ListClock(T0, T0 + 10 * MINUTE, T0 + MINUTE)
    ledger = open_ledger(store, clock=clock, ids=ScriptedIds(*(spaced_id(i) for i in range(1, 4))))
    _approve(ledger, "alice")
    _scan(ledger, "later-1")
    _scan(ledger, "later-2")
    assert [e.actor for e in ledger.approvals_for(BASIC, "external")] == ["alice"]


def test_approvals_for_refuses_an_approving_row_with_no_mirror_line_when_rows_follow_it(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(*(spaced_id(i) for i in range(1, 4))))
    _scan(ledger)
    approved = _approve(ledger, "alice")
    _scan(ledger, "later")
    _write_mirror_lines(store, mirror_lines(store.mirror)[:1])  # no line for the approval or after
    with pytest.raises(LedgerTampered, match="mirror_truncated") as caught:
        ledger.approvals_for(BASIC, "external")
    assert approved.id in str(caught.value)


def test_a_forged_head_approval_with_no_mirror_line_is_refused_and_the_anchor_still_reveals_it(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(3)))
    _scan(ledger)
    anchor = stored_rows(store.conn)[-1]["hash"]
    forged = approve_row(row_id=spaced_id(2), prev_hash=anchor)
    insert_row(store.conn, forged)  # the database only: the mirror has no line for it
    assert len(mirror_lines(store.mirror)) == 1
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        ledger.approvals_for(BASIC, "external")
    report = ledger.verify_chain()
    assert report.ok
    assert report.warnings == ("mirror_behind",)
    revealed = ledger.verify_chain(anchor=anchor)
    assert revealed.tampered
    assert revealed.reason == "anchor_mismatch"
    _scan(ledger, "next")  # the next append writes the line that the crash window needs
    assert mirror_lines(store.mirror)[1] == expected_line(forged)
    assert [e.actor for e in ledger.approvals_for(BASIC, "external")] == ["mallory"]
