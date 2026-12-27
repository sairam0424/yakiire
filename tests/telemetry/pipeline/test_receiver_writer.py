"""The writer thread of the OTLP receiver: answer after commit, retryable faults, quota, rollup.

The store, SQLite and the thread are real. Faults are injected at the SQLite boundary only: the
writer is given an `open_connection` that returns the real connection behind a thin proxy.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, cast

import pytest

from tests.telemetry.pipeline.store_support import make_record
from yakiire.core.clock import parse_utc
from yakiire.core.errors import ConfigError
from yakiire.telemetry.pipeline_types import DecodeResult, LogRecord
from yakiire.telemetry.receiver_writer import ReceiverWriter, WriteOutcome
from yakiire.telemetry.store import open_store

START_MS = parse_utc("2026-12-26T10:00:00Z")
HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS
OK = WriteOutcome(200, None, 2, 0, 0)
FAULT = WriteOutcome(503, 5)
BUSY = WriteOutcome(503, 2)

Fault = Callable[[str, Sequence[object]], BaseException | None]


def no_fault(sql: str, values: Sequence[object]) -> BaseException | None:
    return None


def from_sqlite(message: str, code: int) -> sqlite3.OperationalError:
    """An error as SQLite raises it: with its result code, which the store reads."""
    error = sqlite3.OperationalError(message)
    error.sqlite_errorcode = code
    return error


def disk_full() -> sqlite3.OperationalError:
    return from_sqlite("database or disk is full", sqlite3.SQLITE_FULL)


class Ticker:
    """A clock that moves only when a test moves it."""

    def __init__(self) -> None:
        self.ms = START_MS

    def now_ms(self) -> int:
        return self.ms


class Faulty:
    """A real connection with faults and a commit gate in front of it."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self.commit_errors: list[BaseException] = []
        self.gate = threading.Event()
        self.gate.set()
        self.committing = threading.Event()
        self.fault: Fault = no_fault
        self.closed = False
        self.statements: list[str] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def execute(self, sql: str, parameters: Any = ()) -> sqlite3.Cursor:
        self.statements.append(sql)
        values = list(parameters.values() if isinstance(parameters, Mapping) else parameters)
        error = self.fault(sql, values)
        if error is not None:
            raise error
        return self._conn.execute(sql, parameters)

    def commit(self) -> None:
        self.committing.set()
        assert self.gate.wait(10), "the test never opened the commit gate"
        if self.commit_errors:
            raise self.commit_errors.pop(0)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
        self.closed = True


@dataclass
class Harness:
    writer: ReceiverWriter
    home: Path
    clock: Ticker
    proxies: list[Faulty]
    reports: list[str] = field(default_factory=list)

    @property
    def db(self) -> Path:
        return self.home / "yakiire.db"

    @property
    def conn(self) -> Faulty:
        return self.proxies[0]

    def query(self, sql: str) -> list[tuple[Any, ...]]:
        with contextlib.closing(sqlite3.connect(self.db)) as reader:
            return [tuple(row) for row in reader.execute(sql).fetchall()]

    def count(self, table: str) -> int:
        return int(self.query(f"SELECT count(*) FROM {table}")[0][0])

    def sessions(self) -> set[str]:
        return {str(row[0]) for row in self.query("SELECT session_id FROM tel_event")}

    def send(self, *names: str) -> WriteOutcome:
        return self.writer.submit(body(*names), channel="otlp-logs")


Build = Callable[..., Harness]


@pytest.fixture
def build(tmp_path: Path) -> Iterator[Build]:
    made: list[Harness] = []

    def make(**options: Any) -> Harness:
        proxies: list[Faulty] = []
        reports: list[str] = []
        clock = cast(Ticker, options.pop("clock", None) or Ticker())

        def open_faulty(path: Path) -> sqlite3.Connection:
            proxies.append(Faulty(open_store(path)))
            return cast(sqlite3.Connection, proxies[-1])

        options.setdefault("wait_seconds", 10.0)
        options.setdefault("report", reports.append)
        writer = ReceiverWriter(
            tmp_path / "yakiire.db",
            tmp_path / "telemetry",
            clock=clock,
            open_connection=open_faulty,
            poll_seconds=0.01,
            **options,
        )
        harness = Harness(writer, tmp_path, clock, proxies, reports)
        made.append(harness)
        writer.start()
        return harness

    yield make
    for harness in made:
        for proxy in harness.proxies:
            proxy.gate.set()
        harness.writer.stop()


def record(name: str, **changes: Any) -> LogRecord:
    return make_record(session_id=name, **changes)


def result_of(*records: LogRecord, **changes: Any) -> DecodeResult:
    values: dict[str, Any] = {
        "records": records,
        "rejected": {},
        "ignored": 0,
        "attrs_dropped": 0,
        "unknown_events": {},
        "bytes_in": 100,
        "content_type": "application/json",
    }
    return DecodeResult(**{**values, **changes})


def body(*names: str) -> DecodeResult:
    return result_of(*(record(name) for name in names))


def until(check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 5
    while not check():
        assert time.monotonic() < deadline, "the condition never became true"
        time.sleep(0.005)


def settle() -> None:
    """Many turns of the writer loop (it polls every 10 ms)."""
    time.sleep(0.1)


def test_a_good_request_is_stored_and_answered_200(build: Build) -> None:
    h = build()

    assert h.send("a", "b") == OK
    assert h.sessions() == {"a", "b"}


def test_the_caller_is_answered_only_after_the_commit(build: Build) -> None:
    h = build()
    h.conn.gate.clear()
    with ThreadPoolExecutor(1) as pool:
        answer = pool.submit(h.send, "a", "b")
        assert h.conn.committing.wait(5)
        settle()
        assert not answer.done()
        assert h.count("tel_event") == 0
        h.conn.gate.set()
        assert answer.result(5) == OK
    assert h.count("tel_event") == 2


@pytest.mark.parametrize(
    "error",
    [
        disk_full(),
        from_sqlite("attempt to write a readonly database", sqlite3.SQLITE_READONLY),
        from_sqlite("disk I/O error", sqlite3.SQLITE_IOERR),
        sqlite3.DatabaseError("database disk image is malformed"),
        sqlite3.ProgrammingError("a bug"),
        OSError("no space"),
        RuntimeError("a bug"),
    ],
    ids=["full", "readonly", "io", "corrupt", "programming", "oserror", "runtime"],
)
def test_a_server_fault_is_retryable_rejects_nothing_and_leaves_the_writer_alive(
    build: Build, error: BaseException
) -> None:
    h = build()
    h.conn.commit_errors.append(error)

    assert h.send("a", "b") == FAULT
    assert (h.count("tel_batch"), h.count("tel_event")) == (0, 0)
    assert h.reports == [f"write failed: {type(error).__name__}"]
    assert h.send("a", "b") == OK
    assert h.query("SELECT sum(records_rejected) FROM tel_batch") == [(0,)]


def raise_on_poison(kind: type[Exception]) -> Fault:
    return lambda sql, values: kind("refused") if "poison" in values else None


@pytest.mark.parametrize(
    ("poison", "fault"),
    [
        (record("poison", attrs={"prompt": "x"}), no_fault),
        (record("poison", seq=2**70), no_fault),
        (record("poison\ud800"), no_fault),
        (record("poison"), raise_on_poison(ValueError)),
        (record("poison"), raise_on_poison(TypeError)),
        (record("poison"), raise_on_poison(sqlite3.DataError)),
        (record("poison"), raise_on_poison(sqlite3.IntegrityError)),
    ],
    ids=["privacy", "overflow", "surrogate", "value", "type", "data", "integrity"],
)
def test_a_poison_record_is_rejected_alone_and_every_count_stays_right(
    build: Build, poison: LogRecord, fault: Fault
) -> None:
    h = build()
    h.conn.fault = fault
    first = result_of(
        record("a"),
        record("b"),
        poison,
        record("c"),
        record("d"),
        rejected={"bad_time": 2},
        ignored=1,
        attrs_dropped=3,
        bytes_in=500,
    )

    assert h.writer.submit(first, channel="otlp-logs") == WriteOutcome(200, None, 4, 0, 3)
    assert h.send("other") == WriteOutcome(200, None, 1, 0, 0)

    assert h.sessions() == {"a", "b", "c", "d", "other"}
    assert h.query(
        "SELECT sum(records_total), sum(records_accepted), sum(records_rejected),"
        " sum(attrs_dropped), sum(bytes) FROM tel_batch"
    ) == [(9, 5, 3, 3, 600)]
    reasons: dict[str, int] = {}
    for (text,) in h.query("SELECT reject_reasons_json FROM tel_batch"):
        for name, number in json.loads(text).items():
            reasons[name] = reasons.get(name, 0) + number
    assert reasons == {"bad_time": 2, "store_refused": 1}


def test_a_request_that_is_only_poison_is_answered_with_it_rejected(build: Build) -> None:
    h = build()

    outcome = h.writer.submit(result_of(record("p", seq=2**70)), channel="otlp-logs")

    assert outcome == WriteOutcome(200, None, 0, 0, 1)
    assert h.query("SELECT records_total, records_rejected FROM tel_batch") == [(1, 1)]


def test_an_error_on_every_write_is_a_fault_and_not_a_pile_of_bad_records(build: Build) -> None:
    h = build()
    h.conn.fault = lambda sql, values: ValueError("x") if "tel_batch" in sql else None

    assert h.send("a", "b") == FAULT
    assert h.count("tel_batch") == 0


def test_a_fault_while_splitting_is_retryable_and_counts_nothing_as_rejected(
    build: Build,
) -> None:
    h = build()
    h.conn.commit_errors.append(disk_full())
    mixed = result_of(record("a"), record("p", seq=2**70))

    assert h.writer.submit(mixed, channel="otlp-logs") == FAULT
    assert h.count("tel_batch") == 0


def test_one_request_above_the_queue_cap_is_too_large(build: Build) -> None:
    h = build(queue_cap=3)

    assert h.send("a", "b", "c", "d") == WriteOutcome(413)
    assert h.count("tel_batch") == 0
    assert h.send("a", "b", "c").status == 200


def test_a_full_queue_is_retryable_and_writes_nothing(build: Build) -> None:
    h = build(queue_cap=3)
    h.conn.gate.clear()
    with ThreadPoolExecutor(2) as pool:
        in_hand = pool.submit(h.send, "a")
        assert h.conn.committing.wait(5)
        queued = pool.submit(h.send, "b", "c", "d")
        until(lambda: h.writer.pending_records == 3)

        assert h.send("refused") == FAULT

        h.conn.gate.set()
        assert (in_hand.result(5).status, queued.result(5).status) == (200, 200)
    assert h.sessions() == {"a", "b", "c", "d"}


def test_the_busy_timeout_is_half_the_callers_wait(build: Build) -> None:
    """Pinned here: the lock test below waits too long to notice a timeout that ignores the wait."""
    h = build(wait_seconds=1.0)

    assert "PRAGMA busy_timeout=500" in h.conn.statements


def test_a_held_write_lock_gives_the_busy_answer_and_leaves_no_rows(build: Build) -> None:
    # The busy timeout stops at 5 s, so a 30 s wait leaves room on a slow machine: SQLite adds up
    # the sleeps it asked for, not the time that passed.
    h = build(wait_seconds=30.0)
    with contextlib.closing(sqlite3.connect(h.db, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")

        assert h.send("a", "b") == BUSY

        other.execute("ROLLBACK")
    assert h.count("tel_batch") == 0
    assert h.send("a", "b") == OK


def test_a_job_whose_caller_gave_up_before_the_writer_took_it_is_dropped(build: Build) -> None:
    h = build(wait_seconds=2.0)  # the last request has to commit within this
    h.conn.gate.clear()
    with ThreadPoolExecutor(1) as pool:
        in_hand = pool.submit(h.send, "a")
        assert h.conn.committing.wait(5)

        assert h.send("gave-up") == FAULT
        assert h.writer.pending_records == 0

        h.conn.gate.set()
        in_hand.result(5)
    assert h.send("c").status == 200
    assert h.sessions() == {"a", "c"}


def test_stop_finishes_the_job_in_hand_refuses_the_rest_and_closes(build: Build) -> None:
    h = build()
    h.conn.gate.clear()
    with ThreadPoolExecutor(3) as pool:
        in_hand = pool.submit(h.send, "a", "b")
        assert h.conn.committing.wait(5)
        queued = pool.submit(h.send, "queued")
        until(lambda: h.writer.pending_records == 1)
        stopping = pool.submit(h.writer.stop)
        settle()
        assert not stopping.done()
        h.conn.gate.set()
        stopping.result(5)
        assert in_hand.result(5) == OK
        assert queued.result(5) == FAULT
    assert h.conn.closed
    assert h.sessions() == {"a", "b"}
    assert h.send("late") == FAULT


def test_the_daily_row_quota_refuses_survives_a_restart_and_ends_with_the_day(
    build: Build,
) -> None:
    h = build(daily_row_quota=3)
    assert h.send("a", "b") == OK

    assert h.send("c") == FAULT
    assert (h.count("tel_batch"), h.count("tel_event")) == (1, 2)
    h.writer.stop()

    again = build(daily_row_quota=3, clock=h.clock)
    assert again.send("c") == FAULT
    h.clock.ms += DAY_MS
    assert again.send("c").status == 200


def resent(session: str) -> DecodeResult:
    """One API request sent again under another session id: a duplicate that adds a session row."""
    changes = {"event_name": "api_request", "source": "otel", "request_id": "req-1"}
    return result_of(record(session, **changes))


def test_duplicates_count_toward_the_daily_row_quota(build: Build) -> None:
    h = build(daily_row_quota=10)

    statuses = [h.writer.submit(resent(f"s{n}"), channel="otlp-logs").status for n in range(40)]

    assert statuses == [200] * 5 + [503] * 35
    assert (h.count("tel_api_request"), h.count("tel_session")) == (1, 5)


def test_a_restarted_writer_counts_the_duplicates_already_stored(build: Build) -> None:
    h = build(daily_row_quota=100)
    for n in range(3):
        assert h.writer.submit(resent(f"s{n}"), channel="otlp-logs").status == 200
    h.writer.stop()

    again = build(daily_row_quota=8, clock=h.clock)

    assert again.writer.submit(resent("s3"), channel="otlp-logs").status == 200
    assert again.writer.submit(resent("s4"), channel="otlp-logs").status == 503


def test_rows_committed_before_a_fault_still_count_toward_the_quota(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = build(daily_row_quota=10)

    def refuse(path: Path) -> None:
        raise PermissionError("the mode cannot be changed")

    monkeypatch.setattr("yakiire.telemetry.store.tighten_modes", refuse)

    statuses = [h.send(f"s{n}").status for n in range(20)]

    assert statuses == [503] * 20
    assert h.count("tel_batch") == 5


def test_a_report_that_raises_leaves_the_writer_alive(build: Build) -> None:
    def broken_report(what: str) -> None:
        raise RuntimeError("the report failed")

    h = build(report=broken_report)
    h.conn.commit_errors.append(disk_full())

    assert h.send("a", "b") == FAULT
    assert h.send("a", "b") == OK


def test_a_job_without_records_takes_one_place_in_the_queue(build: Build) -> None:
    h = build(queue_cap=1)
    h.conn.gate.clear()
    send_metrics = partial(h.writer.submit_metrics, 7, bytes_in=1, content_type=None)
    with ThreadPoolExecutor(2) as pool:
        in_hand = pool.submit(h.send, "a")
        assert h.conn.committing.wait(5)
        queued = pool.submit(send_metrics)
        until(lambda: h.writer.pending_records == 1)

        assert send_metrics() == FAULT

        h.conn.gate.set()
        assert (in_hand.result(5).status, queued.result(5).status) == (200, 200)


def test_a_record_error_without_records_is_a_fault_and_writes_nothing(build: Build) -> None:
    h = build()
    h.conn.commit_errors.append(ValueError("x"))

    assert h.writer.submit_metrics(7, bytes_in=1, content_type=None) == FAULT
    assert h.count("tel_batch") == 0
    assert h.reports == ["write failed: ValueError"]


def test_a_metrics_request_is_one_batch_row_that_counts_the_data_points(build: Build) -> None:
    h = build()

    outcome = h.writer.submit_metrics(7, bytes_in=123, content_type="application/json")

    assert outcome == WriteOutcome(200, None, 0, 0, 0)
    assert h.query(
        "SELECT channel, records_total, records_accepted, records_rejected, bytes FROM tel_batch"
    ) == [("otlp-metrics", 7, 0, 0, 123)]
    assert h.count("tel_event") == 0


def seed_install(h: Harness) -> None:
    identity = {"enabled": True, "user_ref": "ur-1", "team": "platform"}
    (h.home / "telemetry" / "identity.json").write_text(json.dumps(identity), encoding="utf-8")
    with contextlib.closing(sqlite3.connect(h.db)) as writer, writer:
        writer.execute(
            "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, actor)"
            " VALUES ('e1', '2026-12-01T10:00:00.000Z', 'item_installed', 'claude-code',"
            " 'plug', 'plug:skill-a', 'user')"
        )


def test_the_rollup_runs_every_three_hours_and_drains_the_installs(build: Build) -> None:
    h = build()
    seed_install(h)
    h.clock.ms += 3 * HOUR_MS - 1
    settle()
    assert h.count("tel_rollup_run") == 0

    h.clock.ms += 1
    until(lambda: h.query("SELECT status FROM tel_rollup_run") == [("ok",)])
    assert h.count("tel_install_event") == 1
    settle()
    assert h.count("tel_rollup_run") == 1

    h.clock.ms += 3 * HOUR_MS
    until(lambda: h.count("tel_rollup_run") == 2)


def test_a_disabled_rollup_never_runs(build: Build) -> None:
    h = build(rollup_every_ms=None)
    h.clock.ms += 30 * DAY_MS

    assert h.send("a", "b") == OK
    settle()
    assert h.count("tel_rollup_run") == 0


def test_a_failed_rollup_is_reported_by_class_name_and_the_writer_goes_on(build: Build) -> None:
    h = build(rollup_every_ms=HOUR_MS)
    h.conn.fault = lambda sql, values: (
        sqlite3.OperationalError("secret text") if "tel_rollup_run" in sql else None
    )
    h.clock.ms += HOUR_MS
    until(lambda: h.reports == ["rollup failed: OperationalError"])
    assert h.send("a", "b") == OK

    h.conn.fault = no_fault
    h.clock.ms += HOUR_MS
    until(lambda: h.query("SELECT status FROM tel_rollup_run") == [("ok",)])


def test_a_store_that_cannot_open_fails_start_and_takes_no_work(tmp_path: Path) -> None:
    key_file = tmp_path / "telemetry" / "pseudonym.key"
    key_file.parent.mkdir()
    key_file.write_bytes(bytes(32))
    key_file.chmod(0o644)
    writer = ReceiverWriter(tmp_path / "yakiire.db", tmp_path / "telemetry")

    with pytest.raises(ConfigError):
        writer.start()

    assert writer.submit(body("a"), channel="otlp-logs") == FAULT
    writer.stop()


def test_a_writer_that_was_not_started_takes_no_work(tmp_path: Path) -> None:
    writer = ReceiverWriter(tmp_path / "yakiire.db", tmp_path / "telemetry")

    assert writer.submit(body("a"), channel="otlp-logs") == FAULT
    writer.stop()
    assert not (tmp_path / "yakiire.db").exists()
