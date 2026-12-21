"""W5-U4, S12G-4 option 1: a head approval row without its mirror line fails closed.

`approvals_for` asks of the mirror the line of the NEWEST approve row, the head included. A row
that only the database holds (a forger that can write the database but not the mirror, a crash
between the commit and the mirror write, or a reader that meets a concurrent append in that
window) is refused with `LedgerTampered` (`mirror_truncated`, naming that row) until the next
append writes the line. `verify_chain` keeps its answer for a mirror one line behind: ok, with the
warning `mirror_behind`.
"""

import errno
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    SUBJECT,
    ScriptedIds,
    Store,
    approve_row,
    expected_line,
    insert_row,
    make_store,
    mirror_lines,
    open_ledger,
    spaced_id,
    stored_rows,
)

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger, LedgerEvent


def _scan(ledger: "Ledger", name: str = "basic") -> "LedgerEvent":
    return ledger.append(
        "scan", f"skill:{name}@local", folder_hash=BASIC, tier="external", actor="local", detail={}
    )


def _approve(ledger: "Ledger", actor: str) -> "LedgerEvent":
    return ledger.append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor=actor, detail={"note": "ok"}
    )


def _forge_head_approval(store: Store, row_id: str) -> dict[str, object]:
    """Insert, into the database only, an approve row with the right hash and link."""
    head_hash = stored_rows(store.conn)[-1]["hash"]
    forged = approve_row(row_id=row_id, prev_hash=head_hash)
    insert_row(store.conn, forged)
    return forged


def _actors(ledger: "Ledger") -> list[str]:
    return [event.actor for event in ledger.approvals_for(BASIC, "external")]


def test_a_forged_head_approval_with_no_mirror_line_is_refused_and_names_that_row(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(3)))
    _scan(ledger)
    _forge_head_approval(store, spaced_id(2))
    assert len(mirror_lines(store.mirror)) == 1
    with pytest.raises(LedgerTampered, match="mirror_truncated") as caught:
        ledger.approvals_for(BASIC, "external")
    assert spaced_id(2) in str(caught.value)


def test_the_forged_head_approval_is_returned_once_the_next_honest_append_wrote_its_line(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(3)))
    _scan(ledger)
    forged = _forge_head_approval(store, spaced_id(2))
    _scan(ledger, "next")  # the heal writes the missing line first
    assert mirror_lines(store.mirror)[1] == expected_line(forged)
    assert _actors(ledger) == ["mallory"]


def test_an_approval_whose_mirror_write_failed_is_refused_while_verify_chain_only_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import LedgerTampered, StoreError

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(2), spaced_id(3)))
    _scan(ledger)
    real = module._write_mirror

    def failing(fd: int, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "disk full")

    monkeypatch.setattr(module, "_write_mirror", failing)
    with pytest.raises(StoreError):
        _approve(ledger, "alice")
    monkeypatch.setattr(module, "_write_mirror", real)
    assert (len(stored_rows(store.conn)), len(mirror_lines(store.mirror))) == (2, 1)
    with pytest.raises(LedgerTampered, match="mirror_truncated") as caught:
        ledger.approvals_for(BASIC, "external")
    assert spaced_id(2) in str(caught.value)
    report = ledger.verify_chain()
    assert report.ok
    assert report.warnings == ("mirror_behind",)
    _scan(ledger, "next")  # the next append heals the mirror and the approval counts again
    assert _actors(ledger) == ["alice"]
    assert ledger.verify_chain().warnings == ()


def test_an_approval_that_a_later_row_follows_is_unaffected_by_the_later_rows_own_lag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(2), spaced_id(3)))
    _scan(ledger)
    _approve(ledger, "alice")
    assert _actors(ledger) == ["alice"]  # honest head approval, its line is written
    real = module._write_mirror

    def failing(fd: int, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "disk full")

    monkeypatch.setattr(module, "_write_mirror", failing)
    with pytest.raises(StoreError):
        _scan(ledger, "later")  # stored, its mirror line is not
    monkeypatch.setattr(module, "_write_mirror", real)
    assert (len(stored_rows(store.conn)), len(mirror_lines(store.mirror))) == (3, 2)
    assert _actors(ledger) == ["alice"]  # the approval has its line; only the later row lags


def test_two_approvals_the_older_one_settled_and_a_forged_head_refuse_with_the_head_named(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(spaced_id(1), spaced_id(2), spaced_id(4)))
    _scan(ledger)
    _approve(ledger, "alice")
    assert _actors(ledger) == ["alice"]
    _forge_head_approval(store, spaced_id(3))
    with pytest.raises(LedgerTampered, match="mirror_truncated") as caught:
        ledger.approvals_for(BASIC, "external")
    assert spaced_id(3) in str(caught.value)
    assert spaced_id(2) not in str(caught.value)  # the older approval is not the one refused
    _scan(ledger, "next")
    assert _actors(ledger) == ["alice", "mallory"]
