"""`is_baseline_approved` honours a `baseline` row only when it is in the reading that was verified.

The hooked ledger of the tamper tests acts just before and just after `verify_chain`, so the rows
and the mirror that the check sees can be chosen apart from what the reader read before and after.
"""

from pathlib import Path

import pytest

from tests.supplychain import test_baseline_event_tamper_s12p2 as base
from tests.supplychain.ledger_support import (
    Store,
    delete_row,
    insert_row,
    make_store,
    open_ledger,
    stored_rows,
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
