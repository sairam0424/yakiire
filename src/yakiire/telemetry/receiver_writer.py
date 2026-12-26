"""The writer thread of the OTLP receiver (S05 milestone M2).

One `ReceiverWriter` owns the only write connection. Its thread opens the store itself (a sqlite3
connection belongs to the thread that made it), reads or creates the pseudonym key, then takes one
request at a time. A request is one `TelemetryStore.ingest` transaction, unless its records have
to be split (below): then it commits in parts. The caller is answered only after the last commit.

What a request is answered with (`WriteOutcome`):

- 200: committed.
- 413: more records than the queue holds, so it could never fit.
- 503 with Retry-After 2: the database is busy (`StoreBusy`).
- 503 with Retry-After 5: the queue is full, the caller waited `wait_seconds`, the daily row quota
  is reached, the writer is not running, or the server failed (disk full, read-only, corrupt, I/O,
  a programming error). A server fault counts nothing as rejected.

A caller that gives up takes its job out of the queue. A job the writer already has runs on and may
still commit; the records are duplicates when the sender retries.

Only an error of the record data (`_RECORD_ERRORS`) splits a request: its records are stored in
halves until each failing one is alone, which is counted as rejected (`store_refused`). The other
counts of the request go into one last batch row, so the batch rows add up to the request. A server
fault on the way answers 503 and leaves the parts already committed; they are duplicates when the
sender retries.

The same thread runs the rollup every `rollup_every_ms` (None: never), as `telemetry rollup` does.

PROPOSALS (spec silent): the quota counts, for a UTC day, the batch rows and every record the
store took, new or already stored, because a duplicate still writes its session and alias rows
(read from `tel_batch` again after a restart); the writer's busy timeout is at most half the
caller's wait, so that the busy answer arrives in time.

No network and no process start. What is reported is an error class name, never a message.
"""

from __future__ import annotations

import contextlib
import sqlite3
import sys
import threading
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from yakiire.core.clock import Clock, SystemClock, format_utc_ms
from yakiire.core.db import BUSY_TIMEOUT_MS
from yakiire.telemetry.inv_write import read_install_identity
from yakiire.telemetry.invocations import DeriveConfig
from yakiire.telemetry.pipeline_types import (
    DecodeResult,
    IngestSummary,
    LogRecord,
    PrivacyViolation,
    StoreBusy,
)
from yakiire.telemetry.pseudonym import load_or_create_key
from yakiire.telemetry.rollup import ROLLUP_EVERY_HOURS, rollup
from yakiire.telemetry.store import TelemetryStore, open_store

__all__ = ["ReceiverWriter", "WriteOutcome"]

STATUS_OK: Final[int] = 200
STATUS_TOO_LARGE: Final[int] = 413
STATUS_UNAVAILABLE: Final[int] = 503
FAULT_RETRY_SECONDS: Final[int] = 5
QUEUE_CAP_RECORDS: Final[int] = 10_000
#: Our own number, a bound and not an exact row count: batch rows and records are charged, the
#: session and alias rows of a record are not (a few each at most), and one request that had to
#: be split can pass the ceiling by its extra batch rows.
DAILY_ROW_QUOTA: Final[int] = 2_000_000
WAIT_SECONDS: Final[float] = 2.0
ROLLUP_EVERY_MS: Final[int] = ROLLUP_EVERY_HOURS * 3_600_000
REFUSED_REASON: Final[str] = "store_refused"
_METRICS_CHANNEL: Final[str] = "otlp-metrics"
_RECORD_ERRORS: Final[tuple[type[Exception], ...]] = (
    ValueError,
    TypeError,
    OverflowError,
    sqlite3.DataError,
    sqlite3.IntegrityError,
    PrivacyViolation,
)
_ROWS_OF_DAY_SQL: Final[str] = (
    "SELECT count(*) + COALESCE(sum(records_accepted + records_duplicate), 0) FROM tel_batch"
    " WHERE substr(received_at, 1, 10) = ? AND channel IN ('otlp-logs', 'otlp-metrics')"
)


@dataclass(frozen=True, slots=True)
class WriteOutcome:
    """The answer to one request: the status, the retry delay and the record counts."""

    status: int
    retry_after: int | None = None
    accepted: int = 0
    duplicate: int = 0
    rejected: int = 0


_FAULT: Final[WriteOutcome] = WriteOutcome(STATUS_UNAVAILABLE, FAULT_RETRY_SECONDS)


@dataclass(frozen=True, slots=True, eq=False)  # eq=False: a queued job is found by identity
class _Job:
    result: DecodeResult
    channel: str
    answer: Future[WriteOutcome]

    @property
    def weight(self) -> int:
        """The places the job takes in the queue: its records, and one for a job without any."""
        return max(1, len(self.result.records))


def _report_to_stderr(what: str) -> None:
    sys.stderr.write(f"yakiire receiver: {what}\n")


class ReceiverWriter:
    """One thread that writes the requests of the receiver and runs the rollup."""

    def __init__(
        self,
        db_path: Path,
        telemetry_dir: Path,
        *,
        clock: Clock | None = None,
        open_connection: Callable[[Path], sqlite3.Connection] = open_store,
        queue_cap: int = QUEUE_CAP_RECORDS,
        daily_row_quota: int = DAILY_ROW_QUOTA,
        wait_seconds: float = WAIT_SECONDS,
        rollup_every_ms: int | None = ROLLUP_EVERY_MS,
        poll_seconds: float = 0.5,
        report: Callable[[str], None] = _report_to_stderr,
    ) -> None:
        self._db_path = db_path
        self._telemetry_dir = telemetry_dir
        self._clock: Clock = SystemClock() if clock is None else clock
        self._open_connection = open_connection
        self._queue_cap = queue_cap
        self._daily_row_quota = daily_row_quota
        self._wait_seconds = wait_seconds
        self._rollup_every_ms = rollup_every_ms
        self._poll_seconds = poll_seconds
        self._report = report
        self._wake = threading.Condition()  # guards the four fields below
        self._jobs: deque[_Job] = deque()
        self._pending = 0
        self._accepting = False
        self._stopping = False
        self._thread: threading.Thread | None = None
        self._day = ""  # the writer thread's own: the UTC day `_rows` counts
        self._rows = 0

    @property
    def pending_records(self) -> int:
        """The queue places taken by the jobs the writer has not taken yet."""
        with self._wake:
            return self._pending

    def start(self) -> None:
        """Start the thread and wait until the store is open; a failure to open it is raised."""
        if self._thread is not None:
            raise RuntimeError("the receiver writer was already started")
        opened: Future[None] = Future()
        self._thread = threading.Thread(
            target=self._run, args=(opened,), name="yakiire-receiver-writer", daemon=True
        )
        self._thread.start()
        opened.result()

    def stop(self) -> None:
        """Finish the job in hand, answer the waiting ones 503 and close the connection."""
        with self._wake:
            self._stopping = True
            self._wake.notify_all()
        if self._thread is not None:
            self._thread.join()

    def submit(self, result: DecodeResult, *, channel: str) -> WriteOutcome:
        """Queue one decoded request and wait, at most `wait_seconds`, for its commit."""
        job = _Job(result, channel, Future())
        if job.weight > self._queue_cap:
            return WriteOutcome(STATUS_TOO_LARGE)
        with self._wake:
            if not self._accepting or self._pending + job.weight > self._queue_cap:
                return _FAULT
            self._jobs.append(job)
            self._pending += job.weight
            self._wake.notify_all()
        try:
            return job.answer.result(timeout=self._wait_seconds)
        except TimeoutError:
            self._withdraw(job)
            return _FAULT

    def submit_metrics(
        self, data_points: int, *, bytes_in: int, content_type: str | None
    ) -> WriteOutcome:
        """Store one metrics request: a batch row whose `records_total` is its data points."""
        result = DecodeResult(
            records=(),
            rejected={},
            ignored=data_points,
            attrs_dropped=0,
            unknown_events={},
            bytes_in=bytes_in,
            content_type=content_type,
        )
        return self.submit(result, channel=_METRICS_CHANNEL)

    def _withdraw(self, job: _Job) -> None:
        """Drop a job the writer has not taken."""
        with self._wake:
            if job in self._jobs:
                self._jobs.remove(job)
                self._pending -= job.weight

    def _run(self, opened: Future[None]) -> None:
        try:
            conn = self._open_connection(self._db_path)
            try:
                key = load_or_create_key(self._telemetry_dir)
                busy_ms = min(BUSY_TIMEOUT_MS, int(self._wait_seconds * 500))
                conn.execute(f"PRAGMA busy_timeout={busy_ms}")
                store = TelemetryStore(conn, pseudonym_key=key, clock=self._clock)
                due = self._next_rollup()  # before `start` returns: counted from the start
                with self._wake:
                    self._accepting = True
                opened.set_result(None)
                self._serve(conn, store, key, due)
            finally:
                conn.close()
        except BaseException as exc:
            if opened.done():
                raise
            opened.set_exception(exc)
        finally:
            self._refuse_waiting()

    def _serve(
        self, conn: sqlite3.Connection, store: TelemetryStore, key: bytes, due: int | None
    ) -> None:
        while not self._stopping:
            if due is not None and self._clock.now_ms() >= due:
                self._run_rollup(conn, key)
                due = self._next_rollup()
            job = self._take()
            if job is not None:
                job.answer.set_result(self._answer(conn, store, job))

    def _take(self) -> _Job | None:
        """The next job, or None after one poll; nothing is taken once `stop` was called."""
        with self._wake:
            if not self._jobs and not self._stopping:
                self._wake.wait(self._poll_seconds)
            if self._stopping or not self._jobs:
                return None
            job = self._jobs.popleft()
            self._pending -= job.weight
            return job

    def _refuse_waiting(self) -> None:
        """Answer every job still queued when the thread ends."""
        with self._wake:
            self._accepting = False
            waiting = tuple(self._jobs)
            self._jobs.clear()
            self._pending = 0
        for job in waiting:
            job.answer.set_result(_FAULT)

    def _answer(self, conn: sqlite3.Connection, store: TelemetryStore, job: _Job) -> WriteOutcome:
        try:
            if self._rows_today(conn) + 1 + len(job.result.records) > self._daily_row_quota:
                return _FAULT
            return self._store(store, job.result, job.channel)
        except StoreBusy:
            return WriteOutcome(STATUS_UNAVAILABLE, StoreBusy.retry_after)
        except Exception as exc:  # a server fault: retryable, and the thread must live on
            self._fail(conn, "write", exc)
            return _FAULT

    def _rows_today(self, conn: sqlite3.Connection) -> int:
        day = format_utc_ms(self._clock.now_ms())[:10]
        if day != self._day:
            self._rows = int(conn.execute(_ROWS_OF_DAY_SQL, (day,)).fetchone()[0])
            self._day = day
        return self._rows

    def _ingest(self, store: TelemetryStore, result: DecodeResult, channel: str) -> IngestSummary:
        try:
            summary = store.ingest(result, channel=channel)
        except BaseException:
            self._day = ""  # a fault can come after the commit: count the day again
            raise
        self._rows += 1 + summary.accepted + summary.duplicate
        return summary

    def _store(self, store: TelemetryStore, result: DecodeResult, channel: str) -> WriteOutcome:
        try:
            summary = self._ingest(store, result, channel)
        except _RECORD_ERRORS:
            if not result.records:
                raise
            return self._store_apart(store, result, channel)
        return WriteOutcome(STATUS_OK, None, summary.accepted, summary.duplicate, summary.rejected)

    def _store_apart(
        self, store: TelemetryStore, result: DecodeResult, channel: str
    ) -> WriteOutcome:
        """Store a request that holds bad records: the good ones first, then its other counts.

        The last batch row is what makes the answer 200: when it cannot be written either, the
        failure was not one of the records and the request is a server fault.
        """
        accepted, duplicate, refused = self._halve(store, result, channel, result.records)
        reasons = dict(result.rejected)
        reasons[REFUSED_REASON] = reasons.get(REFUSED_REASON, 0) + refused
        summary = self._ingest(store, replace(result, records=(), rejected=reasons), channel)
        return WriteOutcome(STATUS_OK, None, accepted, duplicate, summary.rejected)

    def _halve(
        self,
        store: TelemetryStore,
        result: DecodeResult,
        channel: str,
        failing: Sequence[LogRecord],
    ) -> tuple[int, int, int]:
        """Store what can be of `failing`, records that failed together, in body order.

        Returns how many were accepted, were duplicates and were refused.
        """
        if len(failing) == 1:
            return (0, 0, 1)
        accepted = duplicate = refused = 0
        middle = len(failing) // 2
        for half in (failing[:middle], failing[middle:]):
            part = replace(
                result,
                records=half,
                rejected={},
                ignored=0,
                attrs_dropped=0,
                unknown_events={},
                bytes_in=0,
            )
            try:
                summary = self._ingest(store, part, channel)
            except _RECORD_ERRORS:
                counts = self._halve(store, result, channel, half)
            else:
                counts = (summary.accepted, summary.duplicate, 0)
            accepted += counts[0]
            duplicate += counts[1]
            refused += counts[2]
        return (accepted, duplicate, refused)

    def _next_rollup(self) -> int | None:
        every = self._rollup_every_ms
        return None if every is None else self._clock.now_ms() + every

    def _run_rollup(self, conn: sqlite3.Connection, key: bytes) -> None:
        try:
            rollup(
                conn,
                since=None,
                cfg=DeriveConfig(now=format_utc_ms(self._clock.now_ms())),
                identity=read_install_identity(self._telemetry_dir),
                pseudonym_key=key,
            )
        except Exception as exc:  # the next run tries again
            self._fail(conn, "rollup", exc)

    def _fail(self, conn: sqlite3.Connection, what: str, exc: Exception) -> None:
        """Leave no transaction behind and report the class name of the failure."""
        with contextlib.suppress(sqlite3.Error):
            conn.rollback()
        with contextlib.suppress(Exception):  # a report that fails must not end the thread
            self._report(f"{what} failed: {type(exc).__name__}")
