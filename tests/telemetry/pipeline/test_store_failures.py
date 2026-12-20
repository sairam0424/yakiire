"""S05 pipeline M1, unit U12b: how `TelemetryStore.ingest` fails.

Every fault is real: a second connection holds `BEGIN IMMEDIATE` (or `BEGIN EXCLUSIVE`) on a file
database whose busy timeout is lowered to 50 ms, a table is dropped under the store, a record with a
denylisted key reaches the writer as if the decoder had a bug. The code under test is never
mocked. The batch level 24 order test sends four copies of one hook envelope through four separate
ingests, each with its own clock, in every arrival order, and reads the stored row back with plain
SQL. No conftest and no guard module is imported (this module is outside the four judge-guard
families).
"""

from __future__ import annotations

import itertools
import json
import sqlite3
import traceback
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import cast

import pytest

from tests.telemetry.pipeline.otlp_fixtures import PSEUDONYM_KEY, USER_REF
from tests.telemetry.pipeline.store_support import make_record
from yakiire.core.clock import FixedClock
from yakiire.core.errors import YakiireError
from yakiire.telemetry import otlp
from yakiire.telemetry.otlp_wrap import wrap_envelopes
from yakiire.telemetry.pipeline_types import (
    DecodeResult,
    IngestSummary,
    LogRecord,
    PrivacyViolation,
    Scalar,
    StoreBusy,
    TelemetryError,
)
from yakiire.telemetry.store import TelemetryStore, open_store

JSON_TYPE = "application/json"
NOW_MS = 1795687203000
RECEIVE_MS = 1795687203456
FAST_BUSY_MS = 50
TABLES = ("tel_batch", "tel_event", "tel_api_request", "tel_session", "tel_user_alias")
CANARY = "SECRET-VALUE-6f1d9c20b7a4e815"
CANARY_SESSION = "S-canary-77d2e4a1c9b0"
RAW_IDS = (USER_REF, "u-9")


def result_of(*records: LogRecord) -> DecodeResult:
    return DecodeResult(
        records=list(records),
        rejected={},
        ignored=0,
        attrs_dropped=0,
        unknown_events={},
        bytes_in=1,
    )


def good_records() -> tuple[LogRecord, LogRecord]:
    """Two clean records of two sessions: a hook row with a user and an OTel API request."""
    started = make_record(session_id="S1", user_candidates=((1, USER_REF),))
    request = make_record(
        source="otel",
        event_name="api_request",
        session_id="S2",
        attrs=MappingProxyType({"model": "claude-haiku-5-5"}),
    )
    return (started, request)


def counts(conn: sqlite3.Connection, tables: tuple[str, ...] = TABLES) -> dict[str, int]:
    return {
        table: int(conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"])
        for table in tables
    }


def empty(tables: tuple[str, ...] = TABLES) -> dict[str, int]:
    return dict.fromkeys(tables, 0)


def new_store(conn: sqlite3.Connection, now_ms: int = NOW_MS) -> TelemetryStore:
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(now_ms))


@contextmanager
def held_lock(db_path: Path, statement: str) -> Iterator[None]:
    """A second connection holds a write lock on the database until the block ends."""
    holder = sqlite3.connect(db_path, timeout=0, isolation_level=None)
    try:
        holder.execute(statement)
        yield
    finally:
        holder.close()  # closing a connection with an open transaction rolls it back


class _Exploding(Mapping[str, Scalar]):
    """An attribute mapping that raises the given error as soon as it is read."""

    def __init__(self, error: BaseException) -> None:
        self._error = error

    def __getitem__(self, key: str) -> Scalar:
        raise self._error

    def __iter__(self) -> Iterator[str]:
        raise self._error

    def __len__(self) -> int:
        return 1


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "home" / "yakiire.db"


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    opened = open_store(db_path)
    opened.execute(f"PRAGMA busy_timeout={FAST_BUSY_MS}")
    try:
        yield opened
    finally:
        opened.close()


@pytest.mark.parametrize("lock", ["BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"])
def test_busy_database_raises_store_busy_and_rolls_back_including_the_batch_row(
    conn: sqlite3.Connection, db_path: Path, lock: str
) -> None:
    store = new_store(conn)
    with held_lock(db_path, lock), pytest.raises(StoreBusy) as caught:
        store.ingest(result_of(*good_records()), channel="otlp-logs")
    cause = caught.value.__cause__
    assert isinstance(cause, sqlite3.OperationalError)
    assert "locked" in str(cause)
    assert not conn.in_transaction
    assert counts(conn) == empty()


def test_store_busy_carries_retry_after_2(conn: sqlite3.Connection, db_path: Path) -> None:
    assert StoreBusy.retry_after == 2
    with held_lock(db_path, "BEGIN IMMEDIATE"), pytest.raises(StoreBusy) as caught:
        new_store(conn).ingest(result_of(*good_records()), channel="spool")
    assert caught.value.retry_after == 2
    assert "2 seconds" in str(caught.value)
    assert isinstance(caught.value, TelemetryError)
    assert isinstance(caught.value, YakiireError)
    assert caught.value.exit_code == 1


PRIVACY_CASES = {
    "denylisted-otel-key": make_record(
        source="otel",
        event_name="tool_result",
        session_id="S-bad",
        attrs=MappingProxyType({"prompt": CANARY}),
    ),
    "denylisted-hook-key": make_record(
        source="hook",
        event_name="tool.called",
        session_id="S-bad",
        attrs=MappingProxyType({"cwd": CANARY}),
    ),
    "otel-key-outside-the-event-list": make_record(
        source="otel",
        event_name="tool_result",
        session_id="S-bad",
        attrs=MappingProxyType({"mystery_key": CANARY}),
    ),
    "otel-event-without-a-list": make_record(
        source="otel",
        event_name="never_heard_of_it",
        session_id="S-bad",
        attrs=MappingProxyType({"anything": CANARY}),
    ),
}


@pytest.mark.parametrize("case", sorted(PRIVACY_CASES))
def test_privacy_violation_aborts_the_batch_and_leaves_zero_rows(
    conn: sqlite3.Connection, case: str
) -> None:
    store = new_store(conn)
    with pytest.raises(PrivacyViolation) as caught:
        store.ingest(result_of(*good_records(), PRIVACY_CASES[case]), channel="otlp-logs")
    assert CANARY not in str(caught.value)
    assert not conn.in_transaction
    assert counts(conn) == empty()
    summary = store.ingest(result_of(*good_records()), channel="otlp-logs")
    assert (summary.accepted, summary.duplicate) == (2, 0)
    assert counts(conn)["tel_batch"] == 1


def _drop_session_table(conn: sqlite3.Connection) -> None:
    conn.execute("DROP TABLE tel_session")


def _no_setup(conn: sqlite3.Connection) -> None:
    return None


@dataclass(frozen=True)
class OtherFault:
    """One failure that is not busy: how to set it up and what must come out unchanged."""

    setup: Callable[[sqlite3.Connection], None]
    bad: LogRecord
    error: type[BaseException]
    tables: tuple[str, ...]


OTHER_FAULTS = {
    "missing-table": OtherFault(
        _drop_session_table,
        make_record(session_id="S-bad"),
        sqlite3.OperationalError,
        ("tel_batch", "tel_event", "tel_api_request", "tel_user_alias"),
    ),
    "not-null-agent": OtherFault(
        _no_setup,
        make_record(session_id="S-bad", agent=cast(str, None)),
        sqlite3.IntegrityError,
        TABLES,
    ),
    "failing-attribute-mapping": OtherFault(
        _no_setup,
        make_record(session_id="S-bad", attrs=_Exploding(ZeroDivisionError("boom"))),
        ZeroDivisionError,
        TABLES,
    ),
    "keyboard-interrupt": OtherFault(
        _no_setup,
        make_record(session_id="S-bad", attrs=_Exploding(KeyboardInterrupt())),
        KeyboardInterrupt,
        TABLES,
    ),
}


@pytest.mark.parametrize("case", sorted(OTHER_FAULTS))
def test_other_exceptions_still_roll_back_and_reraise_unchanged(
    conn: sqlite3.Connection, case: str
) -> None:
    fault = OTHER_FAULTS[case]
    fault.setup(conn)
    with pytest.raises(fault.error) as caught:
        new_store(conn).ingest(result_of(*good_records(), fault.bad), channel="otlp-logs")
    assert type(caught.value) is fault.error  # raised unchanged: not StoreBusy, not wrapped
    assert not isinstance(caught.value, StoreBusy)
    assert not conn.in_transaction
    assert counts(conn, fault.tables) == empty(fault.tables)


def test_a_lost_race_after_the_busy_error_can_be_retried_and_succeeds(
    conn: sqlite3.Connection, db_path: Path
) -> None:
    store = new_store(conn)
    result = result_of(*good_records())
    with held_lock(db_path, "BEGIN IMMEDIATE"), pytest.raises(StoreBusy):
        store.ingest(result, channel="spool")
    assert counts(conn) == empty()
    summary = store.ingest(result, channel="spool")
    assert (summary.accepted, summary.duplicate, summary.rejected) == (2, 0, 0)
    assert counts(conn)["tel_batch"] == 1
    assert counts(conn)["tel_session"] == 2
    again = store.ingest(result, channel="spool")
    assert (again.accepted, again.duplicate) == (0, 2)


def _busy(conn: sqlite3.Connection, db_path: Path) -> BaseException:
    record = make_record(session_id=CANARY_SESSION, user_candidates=((1, USER_REF), (3, "u-9")))
    with held_lock(db_path, "BEGIN IMMEDIATE"), pytest.raises(StoreBusy) as caught:
        new_store(conn).ingest(result_of(record), channel="otlp-logs")
    return caught.value


def _privacy(attribute: str) -> Callable[[sqlite3.Connection, Path], BaseException]:
    def raised(conn: sqlite3.Connection, db_path: Path) -> BaseException:
        record = make_record(
            source="otel",
            event_name="tool_result",
            session_id=CANARY_SESSION,
            attrs=MappingProxyType({attribute: CANARY}),
            user_candidates=((1, USER_REF), (3, "u-9")),
        )
        with pytest.raises(PrivacyViolation) as caught:
            new_store(conn).ingest(result_of(record), channel="otlp-logs")
        return caught.value

    return raised


def _integrity(conn: sqlite3.Connection, db_path: Path) -> BaseException:
    record = make_record(
        session_id=CANARY_SESSION, agent=cast(str, None), user_candidates=((1, USER_REF),)
    )
    with pytest.raises(sqlite3.IntegrityError) as caught:
        new_store(conn).ingest(result_of(record), channel="otlp-logs")
    return caught.value


ERROR_SOURCES: dict[str, Callable[[sqlite3.Connection, Path], BaseException]] = {
    "busy": _busy,
    "denylisted-key": _privacy("prompt"),
    "key-outside-the-list": _privacy("mystery_key"),
    "integrity": _integrity,
}


@pytest.mark.parametrize("source", sorted(ERROR_SOURCES))
def test_no_error_message_contains_a_record_value(
    conn: sqlite3.Connection, db_path: Path, source: str
) -> None:
    error = ERROR_SOURCES[source](conn, db_path)
    text = "\n".join([str(error), repr(error), *traceback.format_exception(error)])
    for value in (CANARY, CANARY_SESSION, *RAW_IDS):
        assert value not in text
    assert counts(conn) == empty()


@dataclass(frozen=True)
class Copy:
    """One arrival of the hook row: what it carries and when it reaches the store."""

    name: str
    emitted_at: str
    envelope_id: str
    arrives_ms: int  # the clock of the ingest that carries this copy, distinct per copy
    rank: int  # 1 = the copy that must win, by (ts, envelope_id), typed by hand


# Order by (ts, envelope_id): B (.001, ...B) < C (.001, ...C) < D (.002) < A (.003).
COPY_A = Copy("A", "2026-11-26T10:00:00.003Z", "01HZX3K8Q1V5N7M2R4T6W8Y0AA", NOW_MS + 4000, 4)
COPY_B = Copy("B", "2026-11-26T10:00:00.001Z", "01HZX3K8Q1V5N7M2R4T6W8Y0AB", NOW_MS + 1000, 1)
COPY_C = Copy("C", "2026-11-26T10:00:00.001Z", "01HZX3K8Q1V5N7M2R4T6W8Y0AC", NOW_MS + 2000, 2)
COPY_D = Copy("D", "2026-11-26T10:00:00.002Z", "01HZX3K8Q1V5N7M2R4T6W8Y0AD", NOW_MS + 3000, 3)
COPIES = (COPY_A, COPY_B, COPY_C, COPY_D)
WINNER = COPY_B
TOOL_USE_ID = "tu-1"
DEDUPE_KEY = "t:tool.called:tu-1"
ORDERS = list(itertools.permutations(COPIES))
ORDER_IDS = ["".join(copy.name for copy in order) for order in ORDERS]


def ingest_copy(conn: sqlite3.Connection, copy: Copy) -> IngestSummary:
    """Decode one copy of the envelope with the real decoder and ingest it as its own batch."""
    envelope = {
        "schema": 1,
        "envelope_id": copy.envelope_id,
        "emitted_at": copy.emitted_at,
        "agent": "claude-code",
        "event": "tool.called",
        "session_id": "S3",
        "tool_use_id": TOOL_USE_ID,
        "tool_name": "Bash",
        "user_ref": "ur-3",
        "team": "team-a",
        "is_eval": False,
    }
    decoded = otlp.decode_logs(wrap_envelopes([envelope]), JSON_TYPE, None, receive_ms=RECEIVE_MS)
    assert len(decoded.records) == 1
    return new_store(conn, copy.arrives_ms).ingest(decoded, channel="spool")


def test_the_hand_typed_ranking_is_a_ranking_of_the_four_copies() -> None:
    by_key = sorted(COPIES, key=lambda copy: (copy.emitted_at, copy.envelope_id))
    assert [copy.rank for copy in by_key] == [1, 2, 3, 4]
    assert by_key[0] is WINNER
    assert len(ORDERS) == 24
    assert len({copy.arrives_ms for copy in COPIES}) == 4


@pytest.mark.parametrize("order", ORDERS, ids=ORDER_IDS)
def test_four_hook_copies_in_all_24_orders_give_accepted_1_duplicate_3_and_the_winners_batch_id(
    order: tuple[Copy, ...],
) -> None:
    with closing(open_store(":memory:")) as conn:
        summaries = {copy.name: ingest_copy(conn, copy) for copy in order}
        rows = conn.execute("SELECT * FROM tel_event").fetchall()
        assert len(rows) == 1
        row = rows[0]
        assert row["dedupe_key"] == DEDUPE_KEY
        assert row["ts"] == WINNER.emitted_at
        assert json.loads(row["attrs_json"])["envelope_id"] == WINNER.envelope_id
        assert row["batch_id"] == summaries[WINNER.name].batch_id
        batches = {
            batch["id"]: batch
            for batch in conn.execute(
                "SELECT id, received_at, records_total, records_accepted, records_duplicate"
                " FROM tel_batch"
            )
        }
        assert len(batches) == 4
        assert len({batch["received_at"] for batch in batches.values()}) == 4
        assert row["received_at"] == batches[summaries[WINNER.name].batch_id]["received_at"]
        first = order[0]
        assert sum(summary.accepted for summary in summaries.values()) == 1
        assert sum(summary.duplicate for summary in summaries.values()) == 3
        assert (summaries[first.name].accepted, summaries[first.name].duplicate) == (1, 0)
        for copy in order[1:]:
            assert (summaries[copy.name].accepted, summaries[copy.name].duplicate) == (0, 1)
        for summary in summaries.values():
            stored = batches[summary.batch_id]
            assert stored["records_total"] == summary.records_total == 1
            assert stored["records_accepted"] == summary.accepted
            assert stored["records_duplicate"] == summary.duplicate
        session = conn.execute("SELECT * FROM tel_session").fetchall()
        assert len(session) == 1
        assert session[0]["started_at"] == WINNER.emitted_at
        assert session[0]["last_event_at"] == COPY_A.emitted_at
        assert session[0]["has_hook"] == 1
