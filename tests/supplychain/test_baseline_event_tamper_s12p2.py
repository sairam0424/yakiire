"""S12G-3 (D-7): one tamper test per check that `is_baseline_approved` relies on.

The reader answers True only when a `baseline` event approves exactly the hash, tier and ruleset
asked for AND the whole chain vouches for it. Every test here starts from an intact chain (and shows
that it approves what was approved), breaks exactly one thing, and then asks the reader for every
approval (the two real ones and one that was never approved). Each answer must be `LedgerTampered`
with the reason that belongs to the break (`StoreError` for a connection that does not work). It
must never be True, and never False either: a refusal is not "not approved". The folder, the
database and the mirror must be exactly as they were: a read repairs nothing (S12G-6).

The five rows are scan, approval of SHA (domain), scan, approval of OTHER (external), scan, so that
a break can sit before, between and after the approvals. The checks, in the order the reader runs
them: (1) rows read, (2) the chain and the mirror (`verify_chain`), (3) the same rows again,
(4) every row parses and recomputes, (5) shape and membership. The reasons are written as plain
text so that a rename of one shows here.
"""

import errno
import hashlib
import os
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    T0,
    StepClock,
    Store,
    canonical,
    delete_row,
    edit_column,
    insert_row,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    stored_rows,
    ulid_of_value,
    value_of,
)
from yakiire.core.clock import FixedClock
from yakiire.core.ids import UlidGenerator
from yakiire.supplychain.baseline_event import (
    LedgerHandle,
    is_baseline_approved,
    ledger_for,
    record_baseline_approval,
)
from yakiire.supplychain.errors import LedgerTampered, StoreError
from yakiire.supplychain.homecheck import ledger_mirror_path
from yakiire.supplychain.ledger import ChainReport, Ledger

SHA = hashlib.sha256(b"tamper baseline one").hexdigest()
OTHER = hashlib.sha256(b"tamper baseline two").hexdigest()
THIRD = hashlib.sha256(b"tamper baseline three, never approved").hexdigest()
RULESET = "1.0.0-test"
APPROVED = ((SHA, "domain"), (OTHER, "external"))
ASKS = (*APPROVED, (THIRD, "domain"))
FIRST, BASE_ONE, MIDDLE, BASE_TWO, LAST = range(5)
Rows = list[dict[str, Any]]
Hook = Callable[[], object]
Breaker = Callable[[Store, Rows], None]


def _approve(ledger: Ledger, sha: str, tier: str) -> None:
    record_baseline_approval(
        ledger,
        baseline_sha256=sha,
        tier=tier,
        ruleset_version=RULESET,
        entries=2,
        actor="alice",
        reason="reviewed",
    )


def _scan(ledger: Ledger, name: str) -> None:
    ledger.append(
        "scan", f"scan:{name}", folder_hash=None, tier=None, actor="local", detail={"run_id": name}
    )


def _chain(store: Store) -> Rows:
    """Five rows and five mirror lines: the layout is the one named in the module text."""
    ledger = open_ledger(store)
    _scan(ledger, "r1")
    _approve(ledger, SHA, "domain")
    _scan(ledger, "r2")
    _approve(ledger, OTHER, "external")
    _scan(ledger, "r3")
    return stored_rows(store.conn)


def _handle(store: Store) -> LedgerHandle:
    found = ledger_for(
        store.db_path.parent, StepClock(T0), UlidGenerator(FixedClock(T0)), write=False
    )
    assert found is not None
    return found


def _ask(handle: LedgerHandle, sha: str, tier: str) -> bool:
    return is_baseline_approved(handle, baseline_sha256=sha, tier=tier, ruleset_version=RULESET)


def _answer(store: Store, sha: str, tier: str) -> bool:
    handle = _handle(store)
    try:
        return _ask(handle, sha, tier)
    finally:
        handle.close()


class _Hooked(Ledger):
    """The real ledger, with an action before and one after its `verify_chain`, or a fixed report.

    The reader's own checks (3) and (4) run after `verify_chain` has answered; a hook after it is
    the only way to break the store at that point, and a fixed report shows that those checks do
    not depend on the answer of the ledger.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        mirror: Path,
        *,
        before: Hook | None = None,
        after: Hook | None = None,
        report: ChainReport | None = None,
    ) -> None:
        super().__init__(conn, mirror, StepClock(T0), UlidGenerator(FixedClock(T0)))
        self._before = before
        self._after = after
        self._report = report

    def verify_chain(self, *, anchor: str | None = None) -> ChainReport:
        if self._before is not None:
            self._before()
        report = self._report if self._report is not None else super().verify_chain(anchor=anchor)
        if self._after is not None:
            self._after()
        return report


def _hooked(
    store: Store,
    handle: LedgerHandle,
    *,
    before: Hook | None = None,
    after: Hook | None = None,
    report: ChainReport | None = None,
) -> LedgerHandle:
    mirror = ledger_mirror_path(store.db_path.parent)
    ledger = _Hooked(handle.conn, mirror, before=before, after=after, report=report)
    return LedgerHandle(handle.conn, ledger)


def _listing(folder: Path) -> list[str]:
    return sorted(str(each.relative_to(folder)) for each in folder.rglob("*"))


def _snapshot(store: Store) -> tuple[list[str], str, bytes | None]:
    """What a read must leave alone: the files, the database bytes and the mirror bytes."""
    mirror = store.mirror.read_bytes() if store.mirror.exists() else None
    database = hashlib.sha256(store.db_path.read_bytes()).hexdigest()
    return _listing(store.db_path.parent), database, mirror


def _refused_for_every_ask(store: Store, reason: str) -> None:
    """Each approval, real or not, is refused with `reason`; and the reader changed nothing."""
    for sha, tier in ASKS:
        before = _snapshot(store)
        with pytest.raises(LedgerTampered) as caught:
            _answer(store, sha, tier)
        assert reason in str(caught.value)
        assert _snapshot(store) == before


def _intact(store: Store) -> None:
    """The control of every test: the chain approves what was approved and only that."""
    assert _answer(store, SHA, "domain") is True
    assert _answer(store, OTHER, "external") is True
    assert _answer(store, THIRD, "domain") is False
    assert _answer(store, SHA, "external") is False


def _built(tmp_path: Path) -> tuple[Store, Rows]:
    store = make_store(tmp_path)
    rows = _chain(store)
    _intact(store)
    return store, rows


def _detail(sha: str, tier: str) -> dict[str, object]:
    return {
        "baseline_sha256": sha,
        "tier": tier,
        "ruleset_version": RULESET,
        "entries": 2,
        "reason": "reviewed",
    }


def _after_head(store: Store, *, row_id: str | None, detail_json: str, event: str) -> None:
    """A row after the head with the right link and any hash: `row_malformed` comes before it."""
    head = stored_rows(store.conn)[-1]
    row = {
        "id": ulid_of_value(value_of(head["id"]) + 1) if row_id is None else row_id,
        "ts": "2026-11-26T12:00:00Z",
        "event": event,
        "subject_key": f"baseline:{SHA}",
        "folder_hash": None,
        "tier": None,
        "actor": "mallory",
        "detail_json": detail_json,
        "prev_hash": head["hash"],
    }
    insert_row(store.conn, {**row, "hash": hashlib.sha256(repr(row).encode()).hexdigest()})


# --- the control ---------------------------------------------------------------------------------


def test_an_intact_chain_approves_what_was_approved_and_only_that(tmp_path: Path) -> None:
    store, _ = _built(tmp_path)
    assert open_ledger(store).verify_chain().ok


# --- row_malformed: a row that is not an event --------------------------------------------------


@pytest.mark.parametrize("detail_json", ["[1]", '"text"', "null", "42", "not json at all", ""])
@pytest.mark.parametrize("event", ["baseline", "scan"])
def test_a_row_whose_detail_is_not_a_json_object_is_refused(
    tmp_path: Path, detail_json: str, event: str
) -> None:
    store, _ = _built(tmp_path)
    _after_head(store, row_id=None, detail_json=detail_json, event=event)
    _refused_for_every_ask(store, "row_malformed")


@pytest.mark.parametrize("row_id", ["not-a-ulid", "", "01KB0000000000000000000", "x" * 26])
@pytest.mark.parametrize("event", ["baseline", "scan"])
def test_a_row_whose_id_is_not_a_ulid_is_refused_and_the_message_does_not_repeat_it(
    tmp_path: Path, row_id: str, event: str
) -> None:
    store, _ = _built(tmp_path)
    _after_head(store, row_id=row_id, detail_json='{"n":1}', event=event)
    _refused_for_every_ask(store, "row_malformed")
    if row_id:
        with pytest.raises(LedgerTampered) as caught:
            _answer(store, SHA, "domain")
        assert row_id not in str(caught.value)


# --- hash_mismatch: a row that was edited -----------------------------------------------------


def _retarget(store: Store, rows: Rows) -> None:
    edit_column(
        store.conn,
        rows[BASE_ONE]["id"],
        "detail_json",
        canonical(_detail(THIRD, "domain")).decode(),
    )


def _edit(column: str, value: object) -> Breaker:
    def edit(store: Store, rows: Rows) -> None:
        edit_column(store.conn, rows[BASE_ONE]["id"], column, value)

    return edit


@pytest.mark.parametrize(
    "tamper",
    [
        pytest.param(_edit("actor", "mallory"), id="actor"),
        pytest.param(_retarget, id="detail_retargeted_to_an_unapproved_hash"),
        pytest.param(_edit("ts", "2027-01-01T00:00:00Z"), id="ts"),
        pytest.param(_edit("subject_key", f"baseline:{THIRD}"), id="subject_key"),
        pytest.param(_edit("folder_hash", BASIC), id="folder_hash"),
        pytest.param(_edit("tier", "domain"), id="tier_column"),
        pytest.param(_edit("hash", "e" * 64), id="stored_hash"),
    ],
)
def test_an_edited_baseline_row_is_refused_whatever_column_was_edited(
    tmp_path: Path, tamper: Breaker
) -> None:
    store, rows = _built(tmp_path)
    tamper(store, rows)
    _refused_for_every_ask(store, "hash_mismatch")
    with pytest.raises(LedgerTampered) as caught:
        _answer(store, SHA, "domain")
    assert "mallory" not in str(caught.value)


# --- prev_hash_mismatch: a row that was removed or re-linked ------------------------------------


@pytest.mark.parametrize("index", [FIRST, MIDDLE])
def test_a_deleted_earlier_unrelated_row_is_refused(tmp_path: Path, index: int) -> None:
    store, rows = _built(tmp_path)
    delete_row(store.conn, rows[index]["id"])
    _refused_for_every_ask(store, "prev_hash_mismatch")


@pytest.mark.parametrize("index", [FIRST, BASE_ONE, MIDDLE, BASE_TWO, LAST])
def test_a_row_whose_link_was_edited_is_refused(tmp_path: Path, index: int) -> None:
    store, rows = _built(tmp_path)
    edit_column(store.conn, rows[index]["id"], "prev_hash", "1" * 64)
    _refused_for_every_ask(store, "prev_hash_mismatch")


# --- the mirror: line edited, extra, truncated, behind -------------------------------------------


def _rewrite_mirror(store: Store, lines: list[bytes]) -> None:
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines))


@pytest.mark.parametrize("index", [FIRST, BASE_ONE, MIDDLE, BASE_TWO, LAST])
def test_a_mirror_line_that_was_edited_is_refused(tmp_path: Path, index: int) -> None:
    store, _ = _built(tmp_path)
    lines = mirror_lines(store.mirror)
    changed = lines[index].replace(b'"actor":"', b'"actor":"x', 1)
    assert changed != lines[index]
    lines[index] = changed
    _rewrite_mirror(store, lines)
    _refused_for_every_ask(store, "mirror_line_mismatch")


@pytest.mark.parametrize(
    "extra",
    [b'{"id":"01KB0000000000000000009999"}\n', b'{"id":"01KB', b"\n", b"x\n"],
    ids=["a_whole_line", "a_torn_line", "an_empty_line", "a_text_line"],
)
def test_a_mirror_with_more_than_the_rows_is_refused(tmp_path: Path, extra: bytes) -> None:
    store, _ = _built(tmp_path)
    store.mirror.write_bytes(store.mirror.read_bytes() + extra)
    _refused_for_every_ask(store, "mirror_extra")


def _mirror_two_behind(store: Store) -> None:
    _rewrite_mirror(store, mirror_lines(store.mirror)[:-2])


def _mirror_first_line_only(store: Store) -> None:
    _rewrite_mirror(store, mirror_lines(store.mirror)[:1])


def _mirror_gone(store: Store) -> None:
    store.mirror.unlink()


@pytest.mark.parametrize(
    "cut",
    [
        pytest.param(_mirror_two_behind, id="two_lines_behind"),
        pytest.param(_mirror_first_line_only, id="first_line_only"),
        pytest.param(_mirror_gone, id="mirror_deleted"),
    ],
)
def test_a_mirror_missing_more_than_one_line_is_refused(
    tmp_path: Path, cut: Callable[[Store], None]
) -> None:
    store, _ = _built(tmp_path)
    cut(store)
    _refused_for_every_ask(store, "mirror_truncated")


def test_a_mirror_one_line_behind_is_refused_for_every_ask(tmp_path: Path) -> None:
    store, _ = _built(tmp_path)
    _rewrite_mirror(store, mirror_lines(store.mirror)[:-1])
    _refused_for_every_ask(store, "mirror_behind")


def _cut_after(fraction: float) -> Callable[[int, bytes], None]:
    """A stand-in for the `_write_mirror` seam: part of the line is written, then the I/O fails."""

    def cut(fd: int, data: bytes) -> None:
        written = data[: int(len(data) * fraction)]
        if written:
            os.write(fd, written)
        raise OSError(errno.EIO, "the write was cut")

    return cut


@pytest.mark.parametrize("fraction", [0.0, 0.5, 0.99])
@pytest.mark.parametrize("cut_row", ["an_approval", "a_later_unrelated_row"])
def test_an_append_whose_mirror_write_is_cut_leaves_the_reader_refusing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fraction: float, cut_row: str
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    _scan(ledger, "r1")
    _approve(ledger, SHA, "domain")
    _approve(ledger, OTHER, "external")
    assert _answer(store, SHA, "domain") is True
    assert _answer(store, OTHER, "external") is True
    with monkeypatch.context() as patch:
        patch.setattr("yakiire.supplychain.ledger._write_mirror", _cut_after(fraction))
        with pytest.raises(StoreError):
            if cut_row == "an_approval":
                _approve(ledger, THIRD, "domain")
            else:
                _scan(ledger, "r2")
    report = open_ledger(store).verify_chain()
    assert not report.tampered
    assert report.warnings == ("mirror_behind",)
    _refused_for_every_ask(store, "mirror_behind")


# --- the rows must not change between the two reads ---------------------------------------------


def _changed_actor(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[BASE_ONE]["id"], "actor", "mallory")


def _changed_deleted(store: Store, rows: Rows) -> None:
    delete_row(store.conn, rows[BASE_TWO]["id"])


def _changed_appended(store: Store, rows: Rows) -> None:
    _approve(open_ledger(store), THIRD, "domain")


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_changed_actor, id="a_row_edited"),
        pytest.param(_retarget, id="a_row_retargeted"),
        pytest.param(_changed_deleted, id="a_row_deleted"),
        pytest.param(_changed_appended, id="an_approval_appended"),
    ],
)
@pytest.mark.parametrize(("sha", "tier"), ASKS)
def test_baseline_rows_changed_after_the_chain_was_verified_are_refused(
    tmp_path: Path, change: Breaker, sha: str, tier: str
) -> None:
    """The hook makes the change once the ledger has said "fine", before the second read."""
    store, rows = _built(tmp_path)
    handle = _handle(store)
    try:
        hooked = _hooked(store, handle, after=lambda: change(store, rows))
        with pytest.raises(LedgerTampered) as caught:
            _ask(hooked, sha, tier)
    finally:
        handle.close()
    assert "rows_changed_during_read" in str(caught.value)


# --- a store that cannot be read is an error, never an empty answer ----------------------------


def test_a_closed_connection_is_a_store_error_never_an_empty_answer(tmp_path: Path) -> None:
    store, _ = _built(tmp_path)
    for sha, tier in ASKS:
        handle = _handle(store)
        handle.close()
        with pytest.raises(StoreError):
            _ask(handle, sha, tier)
        handle.close()


@pytest.mark.parametrize("when", ["before_the_chain_check", "after_the_chain_check"])
def test_a_connection_that_closes_during_the_read_is_a_store_error(
    tmp_path: Path, when: str
) -> None:
    store, _ = _built(tmp_path)
    for sha, tier in ASKS:
        handle = _handle(store)
        hooked = _hooked(
            store,
            handle,
            before=handle.conn.close if when == "before_the_chain_check" else None,
            after=handle.conn.close if when == "after_the_chain_check" else None,
        )
        with pytest.raises(StoreError):
            _ask(hooked, sha, tier)
        handle.close()


# --- a break anywhere in the chain blocks every approval ------------------------------------------


def _unrelated(index: int, tamper: Breaker) -> Breaker:
    def run(store: Store, rows: Rows) -> None:
        tamper(store, [rows[index]] * len(rows))

    return run


def _actor(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[0]["id"], "actor", "mallory")


def _stored_hash(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[0]["id"], "hash", "e" * 64)


def _detail_a_list(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[0]["id"], "detail_json", "[1]")


def _detail_other_object(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[0]["id"], "detail_json", '{"run_id":"forged"}')


def _id_not_a_ulid(store: Store, rows: Rows) -> None:
    """One character more: not a ULID, and the row keeps its place in the id order."""
    edit_column(store.conn, rows[0]["id"], "id", rows[0]["id"] + "x")


def _mirror_line_of(index: int) -> Breaker:
    def run(store: Store, rows: Rows) -> None:
        lines = mirror_lines(store.mirror)
        lines[index] = lines[index].replace(b'"actor":"', b'"actor":"x', 1)
        _rewrite_mirror(store, lines)

    return run


_UNRELATED_BREAKS = [
    pytest.param(_actor, "hash_mismatch", id="actor_edited"),
    pytest.param(_stored_hash, "hash_mismatch", id="stored_hash_edited"),
    pytest.param(_detail_a_list, "row_malformed", id="detail_not_an_object"),
    pytest.param(_detail_other_object, "hash_mismatch", id="detail_edited"),
    pytest.param(_id_not_a_ulid, "row_malformed", id="id_not_a_ulid"),
]


@pytest.mark.parametrize("index", [FIRST, MIDDLE, LAST])
@pytest.mark.parametrize(("tamper", "reason"), _UNRELATED_BREAKS)
def test_a_break_in_an_unrelated_row_blocks_every_approval(
    tmp_path: Path, index: int, tamper: Breaker, reason: str
) -> None:
    """Before, between and after the approvals: the rows after the last approval count too."""
    store, rows = _built(tmp_path)
    _unrelated(index, tamper)(store, rows)
    _refused_for_every_ask(store, reason)


@pytest.mark.parametrize("index", [MIDDLE, LAST])
def test_a_break_in_the_mirror_line_of_an_unrelated_row_blocks_every_approval(
    tmp_path: Path, index: int
) -> None:
    store, rows = _built(tmp_path)
    _mirror_line_of(index)(store, rows)
    _refused_for_every_ask(store, "mirror_line_mismatch")


def test_a_deleted_head_row_that_leaves_its_mirror_line_blocks_every_approval(
    tmp_path: Path,
) -> None:
    store, rows = _built(tmp_path)
    delete_row(store.conn, rows[LAST]["id"])
    _refused_for_every_ask(store, "mirror_extra")


def test_a_forged_head_row_without_a_mirror_line_blocks_every_approval(tmp_path: Path) -> None:
    store, _ = _built(tmp_path)
    head = stored_rows(store.conn)[-1]
    forged = sealed(
        {
            "id": ulid_of_value(value_of(head["id"]) + 1),
            "ts": "2026-11-26T12:00:00Z",
            "event": "scan",
            "subject_key": "scan:forged",
            "folder_hash": None,
            "tier": None,
            "actor": "mallory",
            "detail_json": '{"run_id":"forged"}',
            "prev_hash": head["hash"],
        }
    )
    insert_row(store.conn, forged)
    _refused_for_every_ask(store, "mirror_behind")


# --- the reader's own row checks do not lean on the ledger's answer ------------------------------


def _ok_report(rows: int) -> ChainReport:
    return ChainReport(rows=rows, head_hash="0" * 64, tampered=False)


@pytest.mark.parametrize(
    ("column", "value", "reason"),
    [
        pytest.param("hash", "e" * 64, "hash_mismatch", id="stored_hash"),
        pytest.param("actor", "mallory", "hash_mismatch", id="actor"),
        pytest.param("detail_json", "[1]", "row_malformed", id="detail_a_list"),
        pytest.param("detail_json", "not json", "row_malformed", id="detail_not_json"),
        pytest.param("id", "zzz-not-a-ulid", "row_malformed", id="id_not_a_ulid"),
    ],
)
@pytest.mark.parametrize("index", [BASE_ONE, BASE_TWO])
def test_every_baseline_row_is_parsed_and_recomputed_whatever_the_chain_check_said(
    tmp_path: Path, column: str, value: str, reason: str, index: int
) -> None:
    """The ledger is made to say "fine"; a row the reader reads must still parse and recompute,
    also when it is not the row that was asked about."""
    store, rows = _built(tmp_path)
    edit_column(store.conn, rows[index]["id"], column, value)
    for sha, tier in ASKS:
        handle = _handle(store)
        try:
            hooked = _hooked(store, handle, report=_ok_report(len(rows)))
            with pytest.raises(LedgerTampered) as caught:
                _ask(hooked, sha, tier)
        finally:
            handle.close()
        assert reason in str(caught.value)
