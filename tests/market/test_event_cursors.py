"""The event outbox (`yakiire.market.events`): `emit`, `read_events`, `ack` and the cursors.

What is pinned here, against this file's own copy of S02 4.5 and of the cursor rules:

- the six event names, the exact key set of each payload and the five consumer names;
- `emit` writes one row with canonical payload text, takes the id and the time it is given, never
  commits (the caller's rollback removes the event; a second connection sees nothing before the
  caller's commit) and consumes no id when it refuses;
- every refusal is an `EventError` with exit code 2 that holds no payload value: an unknown name,
  a missing or an extra key, a bool, a float, a path, free text, an empty or an over-long token,
  a non-ASCII digit, a trailing newline, an integer out of range, a bad time, a bad id source;
- a consumer without a cursor row reads the whole stream, oldest first; after `ack` it reads only
  what is newer, so each consumer sees each event once; two consumers never disturb each other;
  `ack` creates the row on its first call, moves forward only, keeps an older or equal id as a
  no-op (the stored time included) and refuses an id that is not an event;
- reading changes nothing, the `names` filter and the `limit` behave, and no cursor exists for a
  consumer that never acknowledged (no `security` cursor in wave 2, OD-W2-39 A);
- a stored row that is not a flat object is an `EventError`, not a crash.

Mutation check, each turns the named tests red (and none of them can hang the run: the `drain`
helper is bounded and fails when a cursor does not move): `conn.commit()` inside `emit` (the
rollback test and the emit-only second-connection test), `conn.commit()` inside `ack` (the cursor
rollback test and the ack second-connection test), `>` turned into `<` in the cursor statement
(the forward-only tests and the drain tests), no token pattern on the payload values (the
path-like and free-text cases), a read that ignores the cursor (the once-per-consumer and the
drain tests), a cursor keyed by the event name instead of the consumer (the two-consumer tests).
"""

import dataclasses
import json
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fixtures, m3db, m3world
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.market import events
from yakiire.market.errors import MarketError, exit_code_of
from yakiire.market.events import EventError, StoredEvent, ack, emit, read_events

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = m3world.FIXED_NOW
LATER: Final = "2026-12-21T10:30:00Z"
HASH: Final = "sha256:" + "ab" * 32
COMMIT: Final = "0123456789abcdef0123456789abcdef01234567"
MARKET_EXIT: Final = 2

CONTRACT_NAMES: Final = {
    "RELEASE_PUBLISHED": "market.release.published",
    "VERSION_PUBLISHED": "market.plugin.version_published",
    "TIER_CHANGED": "market.tier.changed",
    "AREA_CHANGED": "market.area.changed",
    "GATE_EVALUATED": "market.gate.evaluated",
    "INTEGRITY": "market.integrity.violation",
}
CONTRACT_KEYS: Final = {
    "market.release.published": ("release_id", "source_commit", "index_sha256", "plugin_count"),
    "market.plugin.version_published": ("plugin", "version", "content_hash", "tier", "tag"),
    "market.tier.changed": ("plugin", "from_tier", "to_tier", "kind", "evidence_sha256"),
    "market.area.changed": ("area", "reviewers_count"),
    "market.gate.evaluated": ("plugin", "target_tier", "outcome", "evidence_sha256"),
    "market.integrity.violation": ("plugin", "version", "expected_hash", "observed_hash"),
}
SAMPLES: Final[dict[str, dict[str, str | int | None]]] = {
    "market.release.published": {
        "release_id": "01TEST00000000000000000009",
        "source_commit": COMMIT,
        "index_sha256": "ab" * 32,
        "plugin_count": 2,
    },
    "market.plugin.version_published": {
        "plugin": "pr-tools",
        "version": "1.0.0+build.5",
        "content_hash": HASH,
        "tier": "always-on",
        "tag": "pr-tools--v1.0.0",
    },
    "market.tier.changed": {
        "plugin": "data-analyst",
        "from_tier": "domain",
        "to_tier": "core",
        "kind": "graduate",
        "evidence_sha256": HASH,
    },
    "market.area.changed": {"area": "data", "reviewers_count": 3},
    "market.gate.evaluated": {
        "plugin": "data-analyst",
        "target_tier": "core",
        "outcome": "passed",
        "evidence_sha256": HASH,
    },
    "market.integrity.violation": {
        "plugin": "pr-tools",
        "version": "1.0.0",
        "expected_hash": HASH,
        "observed_hash": "sha256:" + "cd" * 32,
    },
}
AREA: Final = "market.area.changed"
TIER: Final = "market.tier.changed"


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    yield connection
    connection.close()


def area_payload(number: int) -> dict[str, str | int | None]:
    return {"area": f"area-{number}", "reviewers_count": number}


def fixed_id(value: str) -> Callable[[], str]:
    return lambda: value


def put(connection: sqlite3.Connection, ids: m3world.FakeIds, number: int = 0) -> str:
    return emit(connection, AREA, area_payload(number), new_id=ids, now=NOW)


def cursor_rows(connection: sqlite3.Connection) -> list[tuple[str, str, str]]:
    query = "SELECT consumer, last_event_id, updated_at FROM mk_event_cursors ORDER BY consumer"
    return [(str(r[0]), str(r[1]), str(r[2])) for r in connection.execute(query)]


def event_count(connection: sqlite3.Connection) -> int:
    return int(connection.execute("SELECT COUNT(*) FROM mk_events").fetchone()[0])


def drain(connection: sqlite3.Connection, consumer: str, limit: int = 2) -> list[str]:
    """Read and acknowledge batch by batch until the consumer is caught up; return what it saw.

    A correct cursor needs at most one round per event plus the final empty read. A cursor that
    never moves (or a read that ignores it) would loop for ever, so the loop is bounded by that
    number and fails the test instead of hanging the run.
    """
    seen: list[str] = []
    for _ in range(event_count(connection) + 1):
        batch = read_events(connection, consumer, limit=limit)
        if not batch:
            return seen
        seen.extend(event.event_id for event in batch)
        ack(connection, consumer, batch[-1].event_id, now=NOW)
    pytest.fail(f"consumer {consumer!r} never caught up: the cursor did not move past what it read")


# --- the contract ------------------------------------------------------------------------------


def test_the_names_the_keys_and_the_consumers_are_the_contract() -> None:
    constants = {short: getattr(events, f"EVENT_{short}") for short in CONTRACT_NAMES}
    assert constants == CONTRACT_NAMES
    assert {name: tuple(keys) for name, keys in events.PAYLOAD_KEYS.items()} == CONTRACT_KEYS
    assert {
        events.CONSUMER_CATALOG,
        events.CONSUMER_VERSIONS,
        events.CONSUMER_COST,
        events.CONSUMER_PAGES,
        events.CONSUMER_GATEWAY,
    } == {"catalog", "versions", "cost", "pages", "gateway"}
    assert set(SAMPLES) == set(CONTRACT_KEYS)
    assert all(tuple(SAMPLES[name]) == keys for name, keys in CONTRACT_KEYS.items())


def test_the_event_error_is_a_market_error_with_exit_code_two() -> None:
    assert issubclass(EventError, MarketError)
    assert exit_code_of(EventError("x")) == MARKET_EXIT


# --- emit ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_emit_writes_one_row_with_the_canonical_payload(
    conn: sqlite3.Connection, name: str
) -> None:
    ids = m3world.FakeIds()
    event_id = emit(conn, name, SAMPLES[name], new_id=ids, now=NOW)
    canonical = json.dumps(SAMPLES[name], sort_keys=True, separators=(",", ":"))
    rows = [tuple(r) for r in conn.execute("SELECT * FROM mk_events")]
    assert rows == [(event_id, name, NOW, canonical)]
    assert ids.calls == 1


def test_the_payload_text_does_not_depend_on_the_key_order_of_the_caller(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    forward = dict(SAMPLES[TIER])
    backward = dict(reversed(list(forward.items())))
    emit(conn, TIER, forward, new_id=ids, now=NOW)
    emit(conn, TIER, backward, new_id=ids, now=NOW)
    texts = {str(r[0]) for r in conn.execute("SELECT payload_json FROM mk_events")}
    assert len(texts) == 1


def test_a_none_and_integer_values_survive_the_round_trip(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    payload: dict[str, str | int | None] = dict(SAMPLES[TIER])
    payload["evidence_sha256"] = None
    emit(conn, TIER, payload, new_id=ids, now=NOW)
    emit(conn, AREA, {"area": "data", "reviewers_count": 0}, new_id=ids, now=NOW)
    first, second = read_events(conn, "catalog")
    assert dict(first.payload) == payload
    assert first.payload["evidence_sha256"] is None
    assert dict(second.payload) == {"area": "data", "reviewers_count": 0}
    assert type(second.payload["reviewers_count"]) is int


@pytest.mark.parametrize(
    "value",
    [
        "x" * 128,
        "plugins.core_x-1:2+3",
        HASH,
        0,
        -7,
        events.MAX_INT_VALUE,
        -events.MAX_INT_VALUE,
        None,
    ],
)
def test_the_accepted_value_shapes(conn: sqlite3.Connection, value: str | int | None) -> None:
    payload: dict[str, str | int | None] = {"area": "data", "reviewers_count": value}
    emit(conn, AREA, payload, new_id=m3world.FakeIds(), now=NOW)
    assert dict(read_events(conn, "catalog")[0].payload) == payload


REFUSED_VALUES: Final[list[Any]] = [
    pytest.param(True, id="bool-true"),
    pytest.param(False, id="bool-false"),
    pytest.param(1.5, id="float"),
    pytest.param(["a"], id="list"),
    pytest.param({"a": 1}, id="dict"),
    pytest.param(b"abc", id="bytes"),
    pytest.param("plugins/core/secret-name", id="relative-path"),
    pytest.param("/etc/passwd", id="absolute-path"),
    pytest.param("..\\secret", id="backslash"),
    pytest.param("user@example.com", id="at-sign"),
    pytest.param("free text here", id="space"),
    pytest.param("secret\n", id="trailing-newline"),
    pytest.param("sec\nret", id="inner-newline"),
    pytest.param("", id="empty"),
    pytest.param("x" * 129, id="too-long"),
    pytest.param("caf\u00e9", id="non-ascii-letter"),
    pytest.param("\u0663", id="non-ascii-digit"),
    pytest.param(events.MAX_INT_VALUE + 1, id="int-too-large"),
    pytest.param(-events.MAX_INT_VALUE - 1, id="int-too-small"),
]


@pytest.mark.parametrize("value", REFUSED_VALUES)
def test_a_value_outside_the_token_rule_is_refused_and_not_quoted(
    conn: sqlite3.Connection, value: Any
) -> None:
    ids = m3world.FakeIds()
    before = m3db.table_rows(conn)
    with pytest.raises(EventError) as caught:
        emit(conn, AREA, {"area": value, "reviewers_count": 1}, new_id=ids, now=NOW)
    assert exit_code_of(caught.value) == MARKET_EXIT
    assert "area" in str(caught.value)
    if isinstance(value, str) and len(value) > 3:
        assert value not in str(caught.value)
    assert ids.calls == 0
    assert m3db.table_rows(conn) == before


def test_an_unknown_name_is_refused_before_an_id_is_used(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    with pytest.raises(EventError):
        emit(conn, "market.nothing.happened", {"area": "x"}, new_id=ids, now=NOW)
    assert ids.calls == 0
    assert event_count(conn) == 0


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_a_missing_key_is_refused_by_name(conn: sqlite3.Connection, name: str) -> None:
    ids = m3world.FakeIds()
    for key in CONTRACT_KEYS[name]:
        payload = {k: v for k, v in SAMPLES[name].items() if k != key}
        with pytest.raises(EventError) as caught:
            emit(conn, name, payload, new_id=ids, now=NOW)
        assert key in str(caught.value)
    assert ids.calls == 0
    assert event_count(conn) == 0


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_an_extra_key_is_refused_without_naming_it(conn: sqlite3.Connection, name: str) -> None:
    ids = m3world.FakeIds()
    payload = {**SAMPLES[name], "note": "extra-secret-key-value"}
    with pytest.raises(EventError) as caught:
        emit(conn, name, payload, new_id=ids, now=NOW)
    assert "extra-secret-key-value" not in str(caught.value)
    assert ids.calls == 0
    assert event_count(conn) == 0


@pytest.mark.parametrize(
    "now",
    [
        "",
        "2026-12-21",
        "2026-12-21 09:00:00Z",
        "2026-12-21T09:00:00",
        "2026-12-21T09:00:00+00:00",
        "2026-13-45T25:61:61Z",
        "2026-12-21T09:00:00Z\n",
    ],
)
def test_a_time_that_is_not_the_stamp_form_is_refused(conn: sqlite3.Connection, now: str) -> None:
    ids = m3world.FakeIds()
    with pytest.raises(EventError):
        emit(conn, AREA, area_payload(1), new_id=ids, now=now)
    assert ids.calls == 0
    assert event_count(conn) == 0


def test_an_id_source_that_repeats_an_id_is_refused_and_keeps_the_first_event(
    conn: sqlite3.Connection,
) -> None:
    first = emit(conn, AREA, area_payload(1), new_id=lambda: "ID1", now=NOW)
    with pytest.raises(EventError):
        emit(conn, AREA, area_payload(2), new_id=lambda: "ID1", now=NOW)
    assert [event.event_id for event in read_events(conn, "catalog")] == [first]


def test_an_id_source_that_returns_no_text_is_refused(conn: sqlite3.Connection) -> None:
    with pytest.raises(EventError):
        emit(conn, AREA, area_payload(1), new_id=lambda: "", now=NOW)
    assert event_count(conn) == 0


def test_a_failing_id_source_leaves_nothing_behind(conn: sqlite3.Connection) -> None:
    with pytest.raises(m3world.PlannedIdFailure):
        emit(conn, AREA, area_payload(1), new_id=m3world.FakeIds(fail_on_call=1), now=NOW)
    assert event_count(conn) == 0


# --- the transaction belongs to the caller -----------------------------------------------------


def test_a_rollback_of_the_callers_transaction_removes_the_event(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    kept = put(conn, ids, 1)
    conn.commit()
    put(conn, ids, 2)
    assert conn.in_transaction
    assert event_count(conn) == 2
    conn.rollback()
    assert [event.event_id for event in read_events(conn, "catalog")] == [kept]


def test_a_rollback_removes_the_cursor_move_too(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    first, second = put(conn, ids, 1), put(conn, ids, 2)
    conn.commit()
    ack(conn, "catalog", first, now=NOW)
    conn.commit()
    ack(conn, "catalog", second, now=LATER)
    assert conn.in_transaction
    conn.rollback()
    assert cursor_rows(conn) == [("catalog", first, NOW)]


def test_emit_alone_is_invisible_to_a_second_connection_until_the_caller_commits(
    tmp_path: Path,
) -> None:
    path = tmp_path / "market.db"
    writer = open_db(path)
    reader = open_db(path)
    try:
        put(writer, m3world.FakeIds())
        assert writer.in_transaction
        assert event_count(reader) == 0
        writer.commit()
        assert event_count(reader) == 1
    finally:
        writer.close()
        reader.close()


def test_emit_and_ack_commit_nothing_for_a_second_connection(tmp_path: Path) -> None:
    path = tmp_path / "market.db"
    writer = open_db(path)
    reader = open_db(path)
    try:
        event_id = put(writer, m3world.FakeIds())
        writer.commit()
        ack(writer, "catalog", event_id, now=NOW)
        assert writer.in_transaction
        assert event_count(reader) == 1
        assert cursor_rows(reader) == []
        writer.commit()
        assert cursor_rows(reader) == [("catalog", event_id, NOW)]
    finally:
        writer.close()
        reader.close()


# --- reading and cursors -----------------------------------------------------------------------


def test_a_consumer_without_a_cursor_reads_the_whole_stream_oldest_first(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    emitted = [put(conn, ids, number) for number in range(5)]
    got = read_events(conn, "catalog")
    assert [event.event_id for event in got] == emitted
    assert emitted == sorted(emitted)
    assert [dict(event.payload) for event in got] == [area_payload(n) for n in range(5)]
    assert {event.name for event in got} == {AREA}
    assert {event.created_at for event in got} == {NOW}


def test_the_order_is_the_id_text_order_not_the_insert_order(conn: sqlite3.Connection) -> None:
    for event_id in ("B", "C", "A"):
        emit(conn, AREA, area_payload(1), new_id=fixed_id(event_id), now=NOW)
    assert [event.event_id for event in read_events(conn, "catalog")] == ["A", "B", "C"]


def test_real_ulids_read_back_in_the_order_they_were_emitted(conn: sqlite3.Connection) -> None:
    generator = UlidGenerator()
    emitted = [emit(conn, AREA, area_payload(n), new_id=generator.new, now=NOW) for n in range(20)]
    assert [event.event_id for event in read_events(conn, "catalog", limit=50)] == emitted


def test_reading_changes_nothing_and_creates_no_cursor(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    for number in range(3):
        put(conn, ids, number)
    before = m3db.table_rows(conn)
    read_events(conn, "catalog")
    read_events(conn, "security", names=[AREA])
    assert m3db.table_rows(conn) == before
    assert cursor_rows(conn) == []


def test_each_consumer_sees_each_event_once_after_ack(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    emitted = [put(conn, ids, number) for number in range(5)]
    assert drain(conn, "catalog") == emitted
    assert drain(conn, "catalog") == []
    more = [put(conn, ids, number) for number in range(5, 7)]
    assert drain(conn, "catalog") == more
    assert cursor_rows(conn) == [("catalog", more[-1], NOW)]


def test_without_an_ack_the_same_events_come_again(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    emitted = [put(conn, ids, number) for number in range(3)]
    first = [event.event_id for event in read_events(conn, "catalog")]
    second = [event.event_id for event in read_events(conn, "catalog")]
    assert first == second == emitted


def test_two_consumers_do_not_disturb_each_other(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    emitted = [put(conn, ids, number) for number in range(4)]
    ack(conn, "catalog", emitted[2], now=NOW)
    assert [e.event_id for e in read_events(conn, "catalog")] == emitted[3:]
    assert [e.event_id for e in read_events(conn, "pages")] == emitted
    ack(conn, "pages", emitted[0], now=LATER)
    assert [e.event_id for e in read_events(conn, "catalog")] == emitted[3:]
    assert [e.event_id for e in read_events(conn, "pages")] == emitted[1:]
    assert cursor_rows(conn) == [("catalog", emitted[2], NOW), ("pages", emitted[0], LATER)]


def test_the_cursor_is_per_consumer_not_per_event_name(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    first_area = put(conn, ids, 1)
    tier = emit(conn, TIER, SAMPLES[TIER], new_id=ids, now=NOW)
    second_area = put(conn, ids, 2)
    ack(conn, "pages", first_area, now=NOW)
    ack(conn, "catalog", tier, now=NOW)
    assert [e.event_id for e in read_events(conn, "pages")] == [tier, second_area]
    assert [e.event_id for e in read_events(conn, "catalog")] == [second_area]
    assert [row[0] for row in cursor_rows(conn)] == ["catalog", "pages"]


def test_the_limit_caps_the_batch_from_the_oldest(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    emitted = [put(conn, ids, number) for number in range(5)]
    assert [e.event_id for e in read_events(conn, "catalog", limit=2)] == emitted[:2]
    assert [e.event_id for e in read_events(conn, "catalog", limit=1)] == emitted[:1]
    assert len(read_events(conn, "catalog", limit=99)) == 5


@pytest.mark.parametrize("limit", [0, -1, True])
def test_a_limit_that_is_not_a_positive_integer_is_refused(
    conn: sqlite3.Connection, limit: int
) -> None:
    with pytest.raises(EventError):
        read_events(conn, "catalog", limit=limit)


def test_the_names_filter_keeps_only_those_events(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    area_one = put(conn, ids, 1)
    tier = emit(conn, TIER, SAMPLES[TIER], new_id=ids, now=NOW)
    area_two = put(conn, ids, 2)
    assert [e.event_id for e in read_events(conn, "catalog", names=[AREA])] == [area_one, area_two]
    assert [e.event_id for e in read_events(conn, "catalog", names={TIER})] == [tier]
    both = read_events(conn, "catalog", names=(AREA, TIER, AREA))
    assert [e.event_id for e in both] == [area_one, tier, area_two]
    assert read_events(conn, "catalog", names=[]) == ()
    assert [e.event_id for e in read_events(conn, "catalog", limit=1, names=[AREA])] == [area_one]


def test_the_names_filter_and_the_cursor_work_together(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    area_one = put(conn, ids, 1)
    emit(conn, TIER, SAMPLES[TIER], new_id=ids, now=NOW)
    area_two = put(conn, ids, 2)
    ack(conn, "catalog", area_one, now=NOW)
    assert [e.event_id for e in read_events(conn, "catalog", names=[AREA])] == [area_two]


@pytest.mark.parametrize("names", [["market.nothing"], AREA, ["market.area.changed", "x"]])
def test_a_filter_with_an_unknown_name_or_one_bare_text_is_refused(
    conn: sqlite3.Connection, names: Any
) -> None:
    with pytest.raises(EventError):
        read_events(conn, "catalog", names=names)


# --- ack -----------------------------------------------------------------------------------------


def test_there_is_no_cursor_row_before_the_first_ack(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    put(conn, ids)
    read_events(conn, "catalog")
    assert cursor_rows(conn) == []
    ack(conn, "catalog", read_events(conn, "catalog")[0].event_id, now=NOW)
    assert [row[0] for row in cursor_rows(conn)] == ["catalog"]


def test_an_older_or_equal_ack_changes_nothing_and_a_newer_one_moves_forward(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    first, second, third = (put(conn, ids, number) for number in range(3))
    ack(conn, "catalog", second, now=NOW)
    ack(conn, "catalog", first, now=LATER)
    assert cursor_rows(conn) == [("catalog", second, NOW)]
    ack(conn, "catalog", second, now=LATER)
    assert cursor_rows(conn) == [("catalog", second, NOW)]
    ack(conn, "catalog", third, now=LATER)
    assert cursor_rows(conn) == [("catalog", third, LATER)]
    ack(conn, "catalog", first, now="2026-12-22T00:00:00Z")
    assert cursor_rows(conn) == [("catalog", third, LATER)]
    assert read_events(conn, "catalog") == ()


def test_an_id_that_is_not_an_event_is_refused_and_creates_no_cursor(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    first = put(conn, ids)
    for unknown in ("NOPE", "01TEST99999999999999999999", first + "0", first.lower()):
        with pytest.raises(EventError) as caught:
            ack(conn, "catalog", unknown, now=NOW)
        assert exit_code_of(caught.value) == MARKET_EXIT
    assert cursor_rows(conn) == []
    ack(conn, "catalog", first, now=NOW)
    with pytest.raises(EventError):
        ack(conn, "catalog", "NOPE", now=LATER)
    assert cursor_rows(conn) == [("catalog", first, NOW)]


@pytest.mark.parametrize("event_id", ["", None, 5])
def test_an_ack_without_an_id_text_is_refused(conn: sqlite3.Connection, event_id: Any) -> None:
    with pytest.raises(EventError):
        ack(conn, "catalog", event_id, now=NOW)


@pytest.mark.parametrize("now", ["", "yesterday", "2026-12-21T09:00:00"])
def test_an_ack_with_a_bad_time_is_refused(conn: sqlite3.Connection, now: str) -> None:
    event_id = put(conn, m3world.FakeIds())
    with pytest.raises(EventError):
        ack(conn, "catalog", event_id, now=now)
    assert cursor_rows(conn) == []


VALID_CONSUMERS: Final = ["catalog", "versions", "cost", "pages", "gateway", "a", "x" * 32, "a_1"]
BAD_CONSUMERS: Final = ["", "Catalog", "1a", "_a", "a-b", "a b", "x" * 33, "catalog\n", "caf\u00e9"]


@pytest.mark.parametrize("consumer", VALID_CONSUMERS)
def test_a_consumer_name_in_the_pattern_is_accepted(
    conn: sqlite3.Connection, consumer: str
) -> None:
    event_id = put(conn, m3world.FakeIds())
    assert [e.event_id for e in read_events(conn, consumer)] == [event_id]
    ack(conn, consumer, event_id, now=NOW)
    assert cursor_rows(conn) == [(consumer, event_id, NOW)]


@pytest.mark.parametrize("consumer", BAD_CONSUMERS)
def test_a_consumer_name_outside_the_pattern_is_refused_everywhere(
    conn: sqlite3.Connection, consumer: str
) -> None:
    event_id = put(conn, m3world.FakeIds())
    with pytest.raises(EventError):
        read_events(conn, consumer)
    with pytest.raises(EventError):
        ack(conn, consumer, event_id, now=NOW)
    assert cursor_rows(conn) == []


def test_no_security_cursor_exists_unless_someone_acknowledges_as_that_consumer(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    for number in range(3):
        put(conn, ids, number)
    for consumer in ("catalog", "versions", "cost", "pages", "gateway"):
        drain(conn, consumer)
    assert [row[0] for row in cursor_rows(conn)] == [
        "catalog",
        "cost",
        "gateway",
        "pages",
        "versions",
    ]


# --- rows that were not written by emit ----------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    ["not json", "[1, 2]", '{"a": {"b": 1}}', '{"a": [1]}', '{"a": true}', '{"a": 1.5}', "null"],
)
def test_a_stored_payload_that_is_not_a_flat_object_is_an_event_error(
    conn: sqlite3.Connection, body: str
) -> None:
    conn.execute(
        "INSERT INTO mk_events (event_id, name, created_at, payload_json) VALUES (?, ?, ?, ?)",
        ("E1", AREA, NOW, body),
    )
    with pytest.raises(EventError) as caught:
        read_events(conn, "catalog")
    assert exit_code_of(caught.value) == MARKET_EXIT


def test_a_stored_event_of_a_later_name_is_still_readable(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO mk_events (event_id, name, created_at, payload_json) VALUES (?, ?, ?, ?)",
        ("E1", "market.future.thing", NOW, '{"count":2,"label":"x","none":null}'),
    )
    (event,) = read_events(conn, "catalog")
    assert isinstance(event, StoredEvent)
    assert (event.event_id, event.name, event.created_at) == ("E1", "market.future.thing", NOW)
    assert dict(event.payload) == {"count": 2, "label": "x", "none": None}


def test_a_stored_event_and_its_payload_are_read_only(conn: sqlite3.Connection) -> None:
    put(conn, m3world.FakeIds())
    (event,) = read_events(conn, "catalog")
    loose_event: Any = event
    loose_payload: Any = event.payload
    with pytest.raises(TypeError):
        loose_payload["area"] = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        loose_event.name = "other"
    assert dict(event.payload) == area_payload(0)
