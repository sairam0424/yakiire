"""S12 step 5 (critic finding): the id of a ledger event never sorts before the head.

The chain is walked in `id` order, so an id that sorts before the head breaks the chain although
nothing was tampered with. Two processes that share one millisecond each have their own
`UlidGenerator` (`core.ids` is per instance), and a clock may step back: inside the `BEGIN
IMMEDIATE` transaction the new id is `max(new, next_after(head_id))`. The tests are deterministic:
two generators with the same fixed clock and scripted random parts stand for two processes.

`next_after` (the smallest valid ULID strictly greater than the one given) is checked against an
independent 128-bit successor, including the carry of the 80-bit random part into the millisecond
field and the largest ULID.
"""

import random
from pathlib import Path

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    ID_1,
    MAX_MS,
    MAX_RANDOM,
    SUBJECT,
    T0,
    ScriptedIds,
    StepClock,
    fill,
    make_store,
    open_ledger,
    stored_rows,
    ulid_of_value,
    value_of,
)
from yakiire.core.clock import FixedClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator, is_ulid

HOUR = 3_600_000


def test_next_after_is_the_successor_of_the_128_bit_value() -> None:
    from yakiire.supplychain.ulid_next import next_after

    rng = random.Random(20261216)
    values = [
        0,
        1,
        MAX_RANDOM - 1,
        MAX_RANDOM,
        MAX_RANDOM + 1,
        (MAX_MS << 80) | (MAX_RANDOM - 1),
        *(rng.getrandbits(127) for _ in range(300)),
    ]
    for value in values:
        ulid = ulid_of_value(value)
        following = next_after(ulid)
        assert is_ulid(following)
        assert following > ulid
        assert value_of(following) == value + 1


def test_the_carry_of_the_random_part_rolls_the_millisecond_field() -> None:
    from yakiire.supplychain.ulid_next import next_after

    assert next_after("01KB000000" + "Z" * 16) == "01KB000001" + "0" * 16
    assert next_after("01KB000000" + "Z" * 15 + "Y") == "01KB000000" + "Z" * 15 + "Z"
    assert next_after("01KB0000000000000000000009") == "01KB000000000000000000000A"


def test_the_largest_ulid_has_no_successor() -> None:
    from yakiire.supplychain.ulid_next import next_after

    assert next_after("7" + "Z" * 24 + "Y") == "7" + "Z" * 25
    with pytest.raises(OverflowError):
        next_after("7" + "Z" * 25)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "abc",
        "01kb0000000000000000000001",
        "8" + "0" * 25,
        "0" * 25 + "I",
        "x\x1b[31m" + "0" * 20,
    ],
)
def test_next_after_refuses_what_is_not_a_ulid_and_does_not_repeat_it(text: str) -> None:
    from yakiire.supplychain.ulid_next import next_after

    with pytest.raises(ValueError) as caught:
        next_after(text)
    assert "\x1b" not in str(caught.value)


def test_a_second_process_in_the_same_millisecond_never_sorts_before_the_head(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    clock = FixedClock(T0)
    first = open_ledger(
        store, ids=UlidGenerator(clock, randbits=lambda _bits: 5), clock=StepClock(T0)
    )
    second = open_ledger(
        store,
        ids=UlidGenerator(clock, randbits=lambda _bits: 3),
        clock=StepClock(T0 + 10 * 60_000),
        conn=open_db(store.db_path),
    )
    early = fill(first, 3)
    head_id = early[-1].id
    assert UlidGenerator(clock, randbits=lambda _bits: 3).new() < head_id  # the real situation
    late = fill(second, 2)
    assert late[0].id == ulid_of_value(value_of(head_id) + 1)
    assert late[1].id > late[0].id
    ids = [row["id"] for row in stored_rows(store.conn)]
    assert ids == [event.id for event in (*early, *late)]
    report = first.verify_chain()
    assert report.ok
    assert report.rows == 5
    assert report.warnings == ()


def test_a_clock_that_stepped_back_still_gives_a_valid_chain_ordered_by_id_not_by_ts(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    later = open_ledger(store, clock=StepClock(T0 + HOUR), ids=UlidGenerator(FixedClock(T0 + HOUR)))
    head = fill(later, 1)[0]
    earlier = open_ledger(
        store,
        clock=StepClock(T0),
        ids=UlidGenerator(FixedClock(T0)),
        conn=open_db(store.db_path),
    )
    after = fill(earlier, 1)[0]
    assert after.ts < head.ts  # the time order and the id order disagree
    assert after.id == ulid_of_value(value_of(head.id) + 1)
    rows = stored_rows(store.conn)
    assert [row["id"] for row in rows] == [head.id, after.id]
    assert [row["ts"] for row in rows] == sorted((head.ts, after.ts), reverse=True)
    assert rows[1]["prev_hash"] == head.hash
    report = earlier.verify_chain()
    assert report.ok
    assert report.head_hash == after.hash


def test_an_id_that_already_sorts_after_the_head_is_used_as_it_is(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    far_ahead = "01KC0000000000000000000000"
    ledger = open_ledger(store, ids=ScriptedIds(ID_1, far_ahead))
    events = fill(ledger, 2)
    assert [event.id for event in events] == [ID_1, far_ahead]


def test_a_repeated_id_from_the_source_never_collides(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds(ID_1, ID_1, ID_1))
    events = fill(ledger, 3)
    ids = [event.id for event in events]
    assert ids[0] == ID_1
    assert ids[1] == ulid_of_value(value_of(ID_1) + 1)
    assert ids[2] == ulid_of_value(value_of(ID_1) + 2)
    assert ledger.verify_chain().ok


def test_an_id_source_that_gives_no_ulid_stores_nothing(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store, ids=ScriptedIds("not-a-ulid"))
    with pytest.raises(ValueError, match="ULID"):
        ledger.append("scan", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={})
    assert stored_rows(store.conn) == []
    assert not store.mirror.exists() or store.mirror.read_bytes() == b""
