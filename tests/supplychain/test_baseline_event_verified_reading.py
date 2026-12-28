"""`is_baseline_approved` honours a `baseline` row only when it is in the reading that was verified.

The hooked ledger of the tamper tests acts just before and just after `verify_chain`, so the rows
and the mirror that the check sees can be chosen apart from what the reader read before and after.
"""

from pathlib import Path
from typing import Any

import pytest

from tests.supplychain import test_baseline_event_tamper_s12p2 as base
from tests.supplychain.ledger_support import (
    ScriptedIds,
    Store,
    delete_row,
    insert_row,
    make_store,
    open_ledger,
    sealed,
    spaced_id,
    stored_rows,
    ulid_of_value,
    value_of,
)
from yakiire.supplychain.errors import LedgerTampered


def _head_approval(tmp_path: Path) -> Store:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    base._scan(ledger, "r1")
    base._approve(ledger, base.SHA, "domain")
    assert base._answer(store, base.SHA, "domain") is True
    return store


def test_an_approval_that_the_verified_reading_does_not_hold_is_not_honoured(
    tmp_path: Path,
) -> None:
    store = _head_approval(tmp_path)
    head = stored_rows(store.conn)[-1]
    mirror = store.mirror.read_bytes()

    def take_out() -> None:
        delete_row(store.conn, head["id"])
        store.mirror.write_bytes(b"".join(mirror.splitlines(keepends=True)[:-1]))

    def put_back() -> None:
        insert_row(store.conn, head)
        store.mirror.write_bytes(mirror)

    handle = base._handle(store)
    try:
        hooked = base._hooked(store, handle, before=take_out, after=put_back)
        with pytest.raises(LedgerTampered, match="rows_changed_during_read"):
            base._ask(hooked, base.SHA, "domain")
    finally:
        handle.close()


@pytest.mark.parametrize("when", ["before", "after"])
def test_another_event_appended_during_the_check_leaves_the_approval_honoured(
    tmp_path: Path, when: str
) -> None:
    store = _head_approval(tmp_path)

    def append() -> None:
        base._scan(open_ledger(store), "r2")

    handle = base._handle(store)
    try:
        hooked = base._hooked(
            store,
            handle,
            before=append if when == "before" else None,
            after=append if when == "after" else None,
        )
        assert base._ask(hooked, base.SHA, "domain") is True
    finally:
        handle.close()


# where the forged row goes: the row it follows, and the real row whose place it takes, if any
PLACES = {"between_two_rows": (1, None), "for_a_middle_row": (1, 2), "for_the_head": (2, 3)}


def _forged(model: dict[str, Any], *, row_id: str, prev_hash: str) -> dict[str, Any]:
    """An approval of a hash that was never approved, sealed over the given link."""
    return sealed(
        {
            **model,
            "id": row_id,
            "prev_hash": prev_hash,
            "subject_key": model["subject_key"].replace(base.OTHER, base.THIRD),
            "detail_json": model["detail_json"].replace(base.OTHER, base.THIRD),
        }
    )


@pytest.mark.parametrize("place", PLACES)
def test_a_forged_row_among_real_rows_taken_out_during_the_verification_is_not_honoured(
    tmp_path: Path, place: str
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(*(spaced_id(index) for index in range(1, 5))))
    base._scan(ledger, "r1")
    base._approve(ledger, base.OTHER, "external")
    base._scan(ledger, "r2")
    base._scan(ledger, "r3")
    rows = stored_rows(store.conn)
    follows, replaces = PLACES[place]
    displaced = None if replaces is None else rows[replaces]
    forged = _forged(
        rows[1],
        row_id=ulid_of_value(value_of(rows[follows]["id"]) + 1),
        prev_hash=rows[follows]["hash"],
    )

    def put_in() -> None:
        if displaced is not None:
            delete_row(store.conn, displaced["id"])
        insert_row(store.conn, forged)

    def take_out() -> None:
        delete_row(store.conn, forged["id"])
        if displaced is not None:
            insert_row(store.conn, displaced)

    put_in()
    handle = base._handle(store)
    try:
        hooked = base._hooked(store, handle, before=take_out, after=put_in)
        with pytest.raises(LedgerTampered, match="rows_changed_during_read"):
            base._ask(hooked, base.THIRD, "external")
    finally:
        handle.close()
