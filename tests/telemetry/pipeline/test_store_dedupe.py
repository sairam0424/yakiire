"""S05 pipeline M1, unit U11: the hook upsert keeps the minimum copy and moves its batch with it.

Four copies of one hook row (same `tool_use_id`, different `ts`, `envelope_id`, batch and receive
time) are written in all 24 arrival orders into a fresh database each. The expected stored row is
typed by hand: the copy with the smallest `(ts, envelope_id)`. The expected outcome of every write
follows from the hand typed ranking of the copies (a write is `updated` exactly when its copy is
smaller than every copy written before it). No guard module is imported, nothing is mocked.
"""

from __future__ import annotations

import itertools
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from typing import Any

import pytest

from tests.telemetry.pipeline.store_support import add_batch, make_record, memory_db
from yakiire.telemetry import store_rows
from yakiire.telemetry.pipeline_types import LogRecord

EVENT_SQL = "SELECT * FROM tel_event"


@dataclass(frozen=True)
class Copy:
    """One arrival of the hook row: where it came from and what it carries."""

    name: str
    ts: str
    envelope_id: str
    batch_id: str
    received_at: str
    rank: int  # 1 = the copy that must win, by (ts, envelope_id), typed by hand


# Order by (ts, envelope_id): B (01, e-b) < C (01, e-c) < D (02, e-0) < A (03, e-a).
COPY_A = Copy("A", "2026-11-26T10:00:03.000Z", "e-a", "b-a", "2026-11-26T10:05:01.000Z", 4)
COPY_B = Copy("B", "2026-11-26T10:00:01.000Z", "e-b", "b-b", "2026-11-26T10:05:02.000Z", 1)
COPY_C = Copy("C", "2026-11-26T10:00:01.000Z", "e-c", "b-c", "2026-11-26T10:05:03.000Z", 2)
COPY_D = Copy("D", "2026-11-26T10:00:02.000Z", "e-0", "b-d", "2026-11-26T10:05:04.000Z", 3)
COPIES = (COPY_A, COPY_B, COPY_C, COPY_D)
ORDERS = list(itertools.permutations(COPIES))


def _label(order: tuple[Copy, ...]) -> str:
    return "".join(copy.name for copy in order)


ORDER_IDS = [_label(order) for order in ORDERS]


def _record(copy: Copy) -> LogRecord:
    return make_record(
        source="hook",
        event_name="tool.called",
        ts=copy.ts,
        tool_use_id="tu-1",
        attrs={
            "envelope_id": copy.envelope_id,
            "tool_use_id": "tu-1",
            "skill": "alpha",
            "skill_version": copy.name,
        },
    )


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    with closing(memory_db()) as connection:
        for copy in COPIES:
            add_batch(connection, copy.batch_id, received_at=copy.received_at)
        yield connection


def _write(conn: sqlite3.Connection, copy: Copy, new_id: str) -> str:
    return store_rows.insert_event(
        conn,
        new_id=new_id,
        batch_id=copy.batch_id,
        received_at=copy.received_at,
        rec=_record(copy),
    )


def _stored(conn: sqlite3.Connection) -> dict[str, Any]:
    cursor = conn.execute(EVENT_SQL)
    names = [column[0] for column in cursor.description]
    rows = cursor.fetchall()
    assert len(rows) == 1
    return dict(zip(names, tuple(rows[0]), strict=True))


def _assert_holds(stored: dict[str, Any], copy: Copy) -> None:
    assert stored["dedupe_key"] == "t:tool.called:tu-1"
    assert stored["ts"] == copy.ts
    assert stored["batch_id"] == copy.batch_id
    assert stored["received_at"] == copy.received_at
    expected = (
        f'{{"envelope_id":"{copy.envelope_id}","skill":"alpha","skill_version":"{copy.name}"}}'
    )
    assert stored["attrs_json"] == expected


@pytest.mark.parametrize("order", ORDERS, ids=ORDER_IDS)
def test_four_copies_of_one_hook_row_in_all_24_orders_store_one_row_with_the_minimum_ts_envelope_id(
    conn: sqlite3.Connection, order: tuple[Copy, ...]
) -> None:
    for position, copy in enumerate(order):
        _write(conn, copy, f"id-{position}")
    _assert_holds(_stored(conn), COPY_B)


@pytest.mark.parametrize("order", ORDERS, ids=ORDER_IDS)
def test_the_outcome_is_updated_when_a_copy_wins_and_duplicate_otherwise(
    conn: sqlite3.Connection, order: tuple[Copy, ...]
) -> None:
    outcomes = [_write(conn, copy, f"id-{position}") for position, copy in enumerate(order)]
    expected = ["inserted"]
    best = order[0].rank
    for copy in order[1:]:
        if copy.rank < best:
            expected.append("updated")
            best = copy.rank
        else:
            expected.append("duplicate")
    assert outcomes == expected


def test_inserted_is_reported_for_the_first_copy(conn: sqlite3.Connection) -> None:
    assert _write(conn, COPY_A, "id-first") == "inserted"
    stored = _stored(conn)
    assert stored["id"] == "id-first"
    _assert_holds(stored, COPY_A)


def test_the_winning_later_copy_moves_batch_id_and_received_at_to_its_own_batch(
    conn: sqlite3.Connection,
) -> None:
    _write(conn, COPY_A, "id-0")
    assert _stored(conn)["batch_id"] == "b-a"
    assert _write(conn, COPY_D, "id-1") == "updated"
    after_d = _stored(conn)
    assert (after_d["batch_id"], after_d["received_at"]) == ("b-d", COPY_D.received_at)
    assert _write(conn, COPY_B, "id-2") == "updated"
    after_b = _stored(conn)
    assert (after_b["batch_id"], after_b["received_at"]) == ("b-b", COPY_B.received_at)
    # the row keeps the id of its first writer: only the four columns move
    assert after_b["id"] == "id-0"


@pytest.mark.parametrize("order", ORDERS, ids=ORDER_IDS)
def test_in_every_order_the_stored_batch_id_is_the_winners(
    conn: sqlite3.Connection, order: tuple[Copy, ...]
) -> None:
    for position, copy in enumerate(order):
        _write(conn, copy, f"id-{position}")
    stored = _stored(conn)
    assert stored["batch_id"] == COPY_B.batch_id
    assert stored["received_at"] == COPY_B.received_at


def test_a_replay_of_the_winner_or_of_a_larger_copy_changes_nothing(
    conn: sqlite3.Connection,
) -> None:
    for position, copy in enumerate((COPY_A, COPY_D, COPY_B, COPY_C)):
        _write(conn, copy, f"id-{position}")
    before = _stored(conn)
    for copy in (COPY_B, COPY_C, COPY_D, COPY_A, COPY_B):
        assert _write(conn, copy, "id-replay") == "duplicate"
    assert _stored(conn) == before
    _assert_holds(before, COPY_B)


def test_equal_ts_ties_break_on_the_smaller_envelope_id(conn: sqlite3.Connection) -> None:
    # B and C share the timestamp: e-b is the smaller envelope id.
    assert _write(conn, COPY_C, "id-0") == "inserted"
    assert _write(conn, COPY_B, "id-1") == "updated"
    _assert_holds(_stored(conn), COPY_B)
    assert _write(conn, COPY_C, "id-2") == "duplicate"
    _assert_holds(_stored(conn), COPY_B)


def test_an_equal_ts_and_an_equal_envelope_id_is_a_plain_replay(conn: sqlite3.Connection) -> None:
    assert _write(conn, COPY_B, "id-0") == "inserted"
    other_batch = Copy("B", COPY_B.ts, COPY_B.envelope_id, "b-c", COPY_C.received_at, 1)
    assert _write(conn, other_batch, "id-1") == "duplicate"
    stored = _stored(conn)
    assert (stored["batch_id"], stored["received_at"]) == ("b-b", COPY_B.received_at)


def test_a_smaller_ts_wins_even_with_a_larger_envelope_id(conn: sqlite3.Connection) -> None:
    # ts is compared first: D (02, e-0) has the smallest envelope id but a later ts than B.
    assert _write(conn, COPY_D, "id-0") == "inserted"
    assert _write(conn, COPY_B, "id-1") == "updated"
    assert _write(conn, COPY_D, "id-2") == "duplicate"
    _assert_holds(_stored(conn), COPY_B)
