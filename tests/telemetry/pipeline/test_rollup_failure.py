"""S05 pipeline M2, unit U19b: what `rollup` does when a step fails, the lock is held, modes slip.

Decision D12: a failure after the run row exists turns the row `failed` with the CLASS NAME of the
exception only (never its message, which can carry a record value), sends the completed event with
status `failed`, and raises the ORIGINAL exception. When the bookkeeping itself fails the original
is still the exception raised and the bookkeeping error is its `__context__`. Committed sessions
stay (a rebuild is idempotent). `db`, `-wal` and `-shm` stay 0600 after every commit (S05-11).

The failures are real: SQL triggers that refuse a write with a sentinel in the message, a second
connection that takes the write lock (through the trace hook of the connection under test), a
SQL function that loosens the file modes inside the last transaction, and a pseudonym key whose
length probe raises. The only fake is a recording sink. No guard module is imported and no code
under test is mocked. Files live under `tmp_path`.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline.inv_support import (
    at,
    hook_event,
    ingest,
    make_store,
    read_invocations,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.telemetry.invocations import HOOK_TYPED, DeriveConfig
from yakiire.telemetry.pipeline_types import StoreBusy
from yakiire.telemetry.rollup import InstallIdentity, rollup
from yakiire.telemetry.store import TelemetryStore

NOW1: Final[str] = "2026-11-26T12:00:00Z"
NOW1_MS: Final[str] = "2026-11-26T12:00:00.000Z"
NOW2: Final[str] = "2026-11-26T13:00:00Z"
EPOCH: Final[str] = "1970-01-01T00:00:00.000Z"
EVENT_NAME: Final[str] = "telemetry.rollup.completed"
EVENT_KEYS: Final[frozenset[str]] = frozenset(
    {"run_id", "from_ts", "to_ts", "sessions_built", "status"}
)
USER: Final[str] = "ur-1"
KEY: Final[bytes] = bytes(range(32))
IDENTITY: Final[InstallIdentity] = InstallIdentity(user_ref="raw-user-ref-xyz", team="platform")
PAYLOAD_SENTINEL: Final[str] = "payload-sentinel-4711"
BOOKKEEPING_SENTINEL: Final[str] = "bookkeeping-sentinel-0815"
FILE_NAMES: Final[tuple[str, ...]] = ("t.db", "t.db-wal", "t.db-shm")


class RecordingSink:
    """An event sink that keeps what it was given (implements `EventSink`; not a test class)."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        self.events.append((name, dict(payload)))


class BrokenSink:
    """An event sink whose emit always fails (implements `EventSink`; not a test class)."""

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        raise RuntimeError("the sink is broken")


class ProbeFailure(RuntimeError):
    """The original failure of the cases that do not come from the database."""


class RaisingKey(bytes):
    """A pseudonym key whose length probe raises `raises`, as a failing install step would."""

    raises: type[BaseException] = ProbeFailure

    def __len__(self) -> int:
        raise self.raises(PAYLOAD_SENTINEL)


class InterruptingKey(RaisingKey):
    """The same key, raising an interrupt as a signal could at any point."""

    raises = KeyboardInterrupt


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = memory_db()
    yield db
    db.close()


def _cfg(now: str) -> DeriveConfig:
    return DeriveConfig(now=now)


def _add_session(store: TelemetryStore, session: str, offset_ms: int = 0) -> None:
    record = hook_event(
        HOOK_TYPED,
        session=session,
        ts=at(offset_ms),
        prompt=f"P-{session}",
        skill="alpha",
        envelope_id=f"env-{session}",
    )
    ingest(store, [record], user=USER)


def _runs(conn: sqlite3.Connection) -> list[dict[str, object]]:
    cursor = conn.execute("SELECT * FROM tel_rollup_run ORDER BY started_at, id")
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, tuple(row), strict=True)) for row in cursor.fetchall()]


def _refuse(conn: sqlite3.Connection, name: str, when: str, message: str) -> None:
    """Add a trigger that aborts the statement `when` (an event clause) with `message`."""
    conn.execute(f"CREATE TRIGGER {name} {when} BEGIN SELECT RAISE(ABORT, '{message}'); END")
    conn.commit()


def _built_sessions(conn: sqlite3.Connection) -> list[str]:
    return [str(row["session_id"]) for row in read_invocations(conn)]


# --- the run row: the class name and nothing else -----------------------------------------------


def test_the_error_column_is_the_class_name_and_the_payload_sentinel_never_reaches_the_row(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
    sink = RecordingSink()
    with pytest.raises(sqlite3.DatabaseError, match=PAYLOAD_SENTINEL) as excinfo:
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    [row] = _runs(conn)
    assert row["status"] == "failed"
    assert row["error"] == excinfo.type.__name__
    assert str(row["error"]).isidentifier()
    assert PAYLOAD_SENTINEL not in repr((row, sink.events))


def test_a_failure_that_is_not_a_database_error_is_recorded_by_its_class_name_too(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    with pytest.raises(ProbeFailure, match=PAYLOAD_SENTINEL):
        rollup(
            conn,
            since=None,
            cfg=_cfg(NOW1),
            identity=IDENTITY,
            pseudonym_key=RaisingKey(KEY),
        )
    [row] = _runs(conn)
    assert (row["status"], row["error"], row["sessions_built"]) == ("failed", "ProbeFailure", 0)
    assert PAYLOAD_SENTINEL not in repr(row)


@pytest.mark.parametrize(
    ("trigger", "key", "raised"),
    [
        pytest.param("BEFORE INSERT ON tel_invocation", None, sqlite3.DatabaseError, id="sessions"),
        pytest.param(
            "BEFORE INSERT ON tel_measure_window", None, sqlite3.DatabaseError, id="windows"
        ),
        pytest.param("BEFORE INSERT ON tel_measure_daily", None, sqlite3.DatabaseError, id="daily"),
        pytest.param(None, RaisingKey(KEY), ProbeFailure, id="installs"),
        pytest.param(None, InterruptingKey(KEY), KeyboardInterrupt, id="interrupt"),
    ],
)
def test_no_failure_leaves_the_run_row_running(
    conn: sqlite3.Connection,
    trigger: str | None,
    key: bytes | None,
    raised: type[BaseException],
) -> None:
    _add_session(make_store(conn), "S-1")
    if trigger is not None:
        _refuse(conn, "refuse", trigger, PAYLOAD_SENTINEL)
    identity = IDENTITY if key is not None else None
    with pytest.raises(raised) as excinfo:
        rollup(conn, since=None, cfg=_cfg(NOW1), identity=identity, pseudonym_key=key)
    [row] = _runs(conn)
    assert row["status"] == "failed"
    assert row["error"] == excinfo.type.__name__
    assert row["finished_at"] == NOW1_MS
    assert row["to_ts"] == NOW1_MS


# --- the failed event and the original exception ------------------------------------------------


def test_the_failed_event_has_the_five_keys_and_the_values_of_the_failed_row(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
    sink = RecordingSink()
    with pytest.raises(sqlite3.DatabaseError):
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    [row] = _runs(conn)
    [(name, payload)] = sink.events
    assert name == EVENT_NAME
    assert set(payload) == EVENT_KEYS
    assert payload == {
        "run_id": row["id"],
        "from_ts": EPOCH,
        "to_ts": NOW1_MS,
        "sessions_built": 0,
        "status": "failed",
    }


def test_the_original_exception_object_is_the_one_that_reaches_the_caller(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    with pytest.raises(ProbeFailure) as excinfo:
        rollup(
            conn,
            since=None,
            cfg=_cfg(NOW1),
            identity=IDENTITY,
            pseudonym_key=RaisingKey(KEY),
            sink=RecordingSink(),
        )
    assert type(excinfo.value) is ProbeFailure
    assert excinfo.value.args == (PAYLOAD_SENTINEL,)
    assert excinfo.value.__cause__ is None


def test_a_successful_run_sends_one_ok_event_and_a_failed_run_sends_no_ok_event(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    sink = RecordingSink()
    rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    assert [payload["status"] for _, payload in sink.events] == ["ok"]
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
    with pytest.raises(sqlite3.DatabaseError):
        rollup(conn, since=None, cfg=_cfg(NOW2), full=True, sink=sink)
    assert [payload["status"] for _, payload in sink.events] == ["ok", "failed"]


# --- committed sessions stay --------------------------------------------------------------------


def test_sessions_committed_before_a_failing_session_stay_and_a_rerun_finishes_the_rest(
    conn: sqlite3.Connection,
) -> None:
    store = make_store(conn)
    for index, session in enumerate(("S-1", "S-2", "S-3")):
        _add_session(store, session, 60_000 * index)
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation WHEN NEW.session_id = 'S-2'", "no")
    with pytest.raises(sqlite3.DatabaseError):
        rollup(conn, since=None, cfg=_cfg(NOW1))
    [failed] = _runs(conn)
    assert failed["sessions_built"] == 1
    assert _built_sessions(conn) == ["S-1"]
    conn.execute("DROP TRIGGER refuse")
    conn.commit()
    summary = rollup(conn, since=None, cfg=_cfg(NOW2))
    assert (summary.from_ts, summary.sessions_built, summary.status) == (EPOCH, 3, "ok")
    assert _built_sessions(conn) == ["S-1", "S-2", "S-3"]
    assert [row["status"] for row in _runs(conn)] == ["failed", "ok"]


def test_sessions_stay_when_the_measure_refresh_after_them_fails(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_measure_window", PAYLOAD_SENTINEL)
    with pytest.raises(sqlite3.DatabaseError):
        rollup(conn, since=None, cfg=_cfg(NOW1))
    [row] = _runs(conn)
    assert (row["status"], row["sessions_built"]) == ("failed", 1)
    assert _built_sessions(conn) == ["S-1"]


# --- the failure bookkeeping fails too ----------------------------------------------------------


def _refuse_the_failed_row(conn: sqlite3.Connection) -> None:
    _refuse(
        conn,
        "refuse_failed",
        "BEFORE UPDATE ON tel_rollup_run WHEN NEW.status = 'failed'",
        BOOKKEEPING_SENTINEL,
    )


def test_a_bookkeeping_failure_keeps_the_original_exception_and_becomes_its_context(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
    _refuse_the_failed_row(conn)
    sink = RecordingSink()
    with pytest.raises(sqlite3.DatabaseError) as excinfo:
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    assert PAYLOAD_SENTINEL in str(excinfo.value)
    assert BOOKKEEPING_SENTINEL not in str(excinfo.value)
    context = excinfo.value.__context__
    assert isinstance(context, sqlite3.DatabaseError)
    assert BOOKKEEPING_SENTINEL in str(context)
    [row] = _runs(conn)
    assert (row["status"], row["error"]) == ("running", None)  # the refused update left it
    assert [payload["status"] for _, payload in sink.events] == ["failed"]


def test_an_interrupt_stays_the_exception_raised_when_the_bookkeeping_fails(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse_the_failed_row(conn)
    with pytest.raises(KeyboardInterrupt) as excinfo:
        rollup(
            conn,
            since=None,
            cfg=_cfg(NOW1),
            identity=IDENTITY,
            pseudonym_key=InterruptingKey(KEY),
        )
    context = excinfo.value.__context__
    assert isinstance(context, sqlite3.DatabaseError)
    assert BOOKKEEPING_SENTINEL in str(context)


def test_a_broken_sink_and_a_failed_bookkeeping_still_raise_the_original(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse(conn, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
    _refuse_the_failed_row(conn)
    with pytest.raises(sqlite3.DatabaseError, match=PAYLOAD_SENTINEL):
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=BrokenSink())


# --- a busy database ----------------------------------------------------------------------------


def _hold_the_lock_after_the_run_row(db: sqlite3.Connection, path: Path) -> sqlite3.Connection:
    """Make a second connection take the write lock at the first BEGIN after the run row.

    The hook is the trace callback of `db`: it sees the INSERT of the `running` row, and at the
    next `BEGIN` (which the trace reports before it runs) the holder takes the lock first.
    """
    holder = sqlite3.connect(path, isolation_level=None)
    seen = {"run_row": False}

    def on_statement(sql: str) -> None:
        if "INSERT INTO tel_rollup_run" in sql:
            seen["run_row"] = True
        elif seen["run_row"] and sql.startswith("BEGIN") and not holder.in_transaction:
            holder.execute("BEGIN IMMEDIATE")

    db.set_trace_callback(on_statement)
    return holder


def test_a_lock_taken_after_the_run_row_is_a_store_busy_that_is_never_wrapped(
    tmp_path: Path,
) -> None:
    path = tmp_path / "t.db"
    db = open_db(str(path))
    holder: sqlite3.Connection | None = None
    try:
        _add_session(make_store(db), "S-1")
        db.execute("PRAGMA busy_timeout = 0")
        holder = _hold_the_lock_after_the_run_row(db, path)
        sink = RecordingSink()
        with pytest.raises(StoreBusy) as excinfo:
            rollup(db, since=None, cfg=_cfg(NOW1), sink=sink)
        assert type(excinfo.value) is StoreBusy
        assert PAYLOAD_SENTINEL not in str(excinfo.value)
        assert [payload["status"] for _, payload in sink.events] == ["failed"]
        db.set_trace_callback(None)
        holder.execute("ROLLBACK")
        [stuck] = _runs(db)
        assert stuck["status"] == "running"  # the lock was held for the bookkeeping too
        summary = rollup(db, since=None, cfg=_cfg(NOW2))
        assert (summary.from_ts, summary.sessions_built, summary.status) == (EPOCH, 1, "ok")
        assert _built_sessions(db) == ["S-1"]
    finally:
        db.set_trace_callback(None)
        if holder is not None:
            holder.close()
        db.close()


# --- the file modes -----------------------------------------------------------------------------


def _modes(folder: Path) -> dict[str, int]:
    return {
        name: stat.S_IMODE((folder / name).stat().st_mode)
        for name in FILE_NAMES
        if (folder / name).exists()
    }


def test_the_database_files_are_0600_after_a_full_run_under_umask_000(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    previous = os.umask(0)
    try:
        db = open_db(str(path))
        try:
            _add_session(make_store(db), "S-1")

            def loosen() -> None:
                for name in _modes(tmp_path):
                    os.chmod(tmp_path / name, 0o666)

            # the function runs inside the last transaction of the run, so only the tightening
            # after that final commit can bring the three files back to 0600
            db.create_function("loosen", 0, loosen)
            db.execute(
                "CREATE TRIGGER loosen_files AFTER UPDATE ON tel_rollup_run"
                " BEGIN SELECT loosen(); END"
            )
            db.commit()
            loosen()
            assert sorted(_modes(tmp_path)) == sorted(FILE_NAMES)
            assert all(mode & 0o077 for mode in _modes(tmp_path).values())  # teeth
            rollup(db, since=None, cfg=_cfg(NOW1), full=True)
            assert _modes(tmp_path) == dict.fromkeys(FILE_NAMES, 0o600)
        finally:
            db.close()
    finally:
        os.umask(previous)


def test_the_files_are_0600_after_a_failed_run_too(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    previous = os.umask(0)
    try:
        db = open_db(str(path))
        try:
            _add_session(make_store(db), "S-1")
            _refuse(db, "refuse", "BEFORE INSERT ON tel_invocation", PAYLOAD_SENTINEL)
            for name in _modes(tmp_path):
                os.chmod(tmp_path / name, 0o666)
            with pytest.raises(sqlite3.DatabaseError):
                rollup(db, since=None, cfg=_cfg(NOW1))
            assert sorted(_modes(tmp_path)) == sorted(FILE_NAMES)
            assert _modes(tmp_path) == dict.fromkeys(FILE_NAMES, 0o600)
        finally:
            db.close()
    finally:
        os.umask(previous)


def test_an_in_memory_database_skips_the_tightening_and_creates_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db = memory_db()
    try:
        _add_session(make_store(db), "S-1")
        summary = rollup(db, since=None, cfg=_cfg(NOW1))
    finally:
        db.close()
    assert (summary.status, summary.sessions_built) == ("ok", 1)
    assert list(tmp_path.iterdir()) == []


# --- a connection that is already in a transaction ----------------------------------------------


def test_a_connection_in_a_transaction_is_a_value_error_before_any_run_row_or_event(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    sink = RecordingSink()
    conn.execute("BEGIN")
    try:
        with pytest.raises(ValueError, match="already in a transaction"):
            rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
        assert conn.in_transaction  # the caller's transaction was left alone
        assert _runs(conn) == []
    finally:
        conn.rollback()
    assert _runs(conn) == []
    assert sink.events == []
    assert _built_sessions(conn) == []
