"""S05 pipeline M2, unit U19a: `rollup`, the run row, the session selection and the event.

Sessions are written through the real store (`inv_support.ingest`) with a settable store clock,
because `tel_batch.received_at` is the store clock and the late-data cases depend on it. Every
expected value is typed next to its case from the rule of the unit: `to_ts` is the configured now
in the millisecond form, `from_ts` is `since` or the last `ok` `to_ts` minus 15 minutes or the
epoch, the run row is `running` while sessions are built and `ok` or `failed` afterwards, and the
event carries exactly five keys. The only fakes are a recording sink, SQL triggers (a probe of the
run row, a refused insert), and a real second connection that holds the write lock. Files live
under `tmp_path`. No guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import closing
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.inv_support import (
    StoreClock,
    at,
    hook_event,
    ingest,
    make_store,
    read_invocations,
)
from tests.telemetry.pipeline.measure_support import insert_invocation
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry.invocations import HOOK_TYPED, DeriveConfig
from yakiire.telemetry.pipeline_types import LogRecord, StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.rollup import (
    LATE_SLACK_MS,
    ROLLUP_EVERY_HOURS,
    InstallIdentity,
    rollup,
)
from yakiire.telemetry.store import TelemetryStore

NOW1: Final[str] = "2026-11-26T12:00:00Z"
NOW1_MS: Final[str] = "2026-11-26T12:00:00.000Z"
NOW2: Final[str] = "2026-11-26T13:00:00Z"
NOW2_MS: Final[str] = "2026-11-26T13:00:00.000Z"
NOW3: Final[str] = "2026-11-26T14:00:00Z"
LATE_NOW: Final[str] = "2026-12-20T00:10:00Z"
LATE_NOW_MS: Final[str] = "2026-12-20T00:10:00.000Z"
LATE_RECEIVED: Final[str] = "2026-12-20T00:05:00.000Z"
EPOCH: Final[str] = "1970-01-01T00:00:00.000Z"
SENTINEL: Final[str] = "2026-01-01T00:00:00.000Z"
EVENT_NAME: Final[str] = "telemetry.rollup.completed"
USER: Final[str] = "ur-1"
RAW: Final[str] = "raw-user-ref-xyz"
KEY: Final[bytes] = bytes(range(32))
IDENTITY: Final[InstallIdentity] = InstallIdentity(user_ref=RAW, team="platform")
OLD_DAY: Final[str] = "2026-10-01"
SKILL: Final[str] = "probe-plug:plug-skill"
BUILT_AT_AND_ID: Final[frozenset[str]] = frozenset({"id", "built_at"})


class RecordingSink:
    """An event sink that keeps what it was given (implements `EventSink`; not a test class)."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        self.events.append((name, dict(payload)))


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = memory_db()
    yield db
    db.close()


def _cfg(now: str) -> DeriveConfig:
    return DeriveConfig(now=now)


def _typed(session: str, offset_ms: int) -> LogRecord:
    return hook_event(
        HOOK_TYPED,
        session=session,
        ts=at(offset_ms),
        prompt=f"P-{session}",
        skill="alpha",
        envelope_id=f"env-{session}",
    )


def _add_session(store: TelemetryStore, session: str, offset_ms: int = 0) -> None:
    ingest(store, [_typed(session, offset_ms)], user=USER)


def _table(conn: sqlite3.Connection, sql: str) -> list[dict[str, object]]:
    cursor = conn.execute(sql)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, tuple(row), strict=True)) for row in cursor.fetchall()]


def _runs(conn: sqlite3.Connection) -> list[dict[str, object]]:
    return _table(conn, "SELECT * FROM tel_rollup_run ORDER BY started_at, id")


def _snapshot(
    conn: sqlite3.Connection, tables: Sequence[str]
) -> dict[str, list[tuple[object, ...]]]:
    """The rows of the tables without their `id` and `built_at` columns, in a stable order."""
    result: dict[str, list[tuple[object, ...]]] = {}
    for table in tables:
        cursor = conn.execute(f"SELECT * FROM {table}")
        names = [column[0] for column in cursor.description]
        keep = [i for i, name in enumerate(names) if name not in BUILT_AT_AND_ID]
        rows = [tuple(tuple(row)[i] for i in keep) for row in cursor.fetchall()]
        result[table] = sorted(rows, key=repr)
    return result


def _tel_tables(conn: sqlite3.Connection) -> list[str]:
    names = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return sorted(
        str(row[0])
        for row in names
        if str(row[0]).startswith("tel_") and str(row[0]) != "tel_rollup_run"
    )


def _built_at(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT session_id, built_at FROM tel_invocation").fetchall()
    return {str(row[0]): str(row[1]) for row in rows}


def _window_built_at(conn: sqlite3.Connection) -> set[str]:
    return {str(row[0]) for row in conn.execute("SELECT built_at FROM tel_measure_window")}


# --- the run row and the event ------------------------------------------------------------------


def test_the_constants_are_the_spec_values() -> None:
    assert ROLLUP_EVERY_HOURS == 3
    assert LATE_SLACK_MS == 15 * 60 * 1000


def test_the_run_row_is_running_while_sessions_are_built_and_ok_afterwards(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    conn.execute("CREATE TABLE probe (status TEXT)")
    conn.execute(
        "CREATE TRIGGER spy AFTER INSERT ON tel_invocation"
        " BEGIN INSERT INTO probe SELECT status FROM tel_rollup_run; END"
    )
    conn.commit()
    rollup(conn, since=None, cfg=_cfg(NOW1))
    assert [row[0] for row in conn.execute("SELECT status FROM probe")] == ["running"]
    assert [row["status"] for row in _runs(conn)] == ["ok"]


def test_the_ok_row_holds_the_times_the_count_and_no_error(conn: sqlite3.Connection) -> None:
    store = make_store(conn)
    _add_session(store, "S-1")
    _add_session(store, "S-2", 60_000)
    summary = rollup(conn, since=None, cfg=_cfg(NOW1))
    [row] = _runs(conn)
    assert row == {
        "id": summary.run_id,
        "started_at": NOW1_MS,
        "finished_at": NOW1_MS,
        "from_ts": EPOCH,
        "to_ts": NOW1_MS,
        "sessions_built": 2,
        "status": "ok",
        "error": None,
    }
    assert is_ulid(summary.run_id)
    assert (summary.from_ts, summary.to_ts, summary.sessions_built, summary.status) == (
        EPOCH,
        NOW1_MS,
        2,
        "ok",
    )


def test_to_ts_is_the_configured_now_not_the_time_of_the_last_event(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1", 30_000)  # the event is at 10:00:30, now is 12:00
    assert rollup(conn, since=None, cfg=_cfg(NOW1)).to_ts == NOW1_MS
    assert rollup(conn, since=None, cfg=_cfg("2026-11-26T12:00:00.250Z")).to_ts == (
        "2026-11-26T12:00:00.250Z"
    )


def test_the_event_carries_exactly_five_keys_and_the_values_of_the_row(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    sink = RecordingSink()
    summary = rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    assert sink.events == [
        (
            EVENT_NAME,
            {
                "run_id": summary.run_id,
                "from_ts": EPOCH,
                "to_ts": NOW1_MS,
                "sessions_built": 1,
                "status": "ok",
            },
        )
    ]


def test_the_summary_counts_the_windows_and_daily_rows_of_the_refresh(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    summary = rollup(conn, since=None, cfg=_cfg(NOW1))
    windows = _table(conn, "SELECT window_end, window_days FROM tel_measure_window")
    assert summary.windows == len(windows) > 0
    assert {(row["window_end"], row["window_days"]) for row in windows} == {
        ("2026-11-26", 28),
        ("2026-11-26", 7),
    }
    assert summary.daily == conn.execute("SELECT count(*) FROM tel_measure_daily").fetchone()[0]


# --- from_ts ------------------------------------------------------------------------------------


def test_from_ts_is_the_end_of_the_last_ok_run_minus_fifteen_minutes(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    assert rollup(conn, since=None, cfg=_cfg(NOW1)).from_ts == EPOCH
    assert rollup(conn, since=None, cfg=_cfg(NOW2)).from_ts == "2026-11-26T11:45:00.000Z"
    assert rollup(conn, since=None, cfg=_cfg(NOW3)).from_ts == "2026-11-26T12:45:00.000Z"


def test_since_replaces_the_derived_from_ts_and_is_normalised(conn: sqlite3.Connection) -> None:
    _add_session(make_store(conn), "S-1")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    summary = rollup(conn, since="2026-11-20T00:00:00Z", cfg=_cfg(NOW2))
    assert summary.from_ts == "2026-11-20T00:00:00.000Z"
    assert _runs(conn)[-1]["from_ts"] == "2026-11-20T00:00:00.000Z"


def test_runs_that_are_not_ok_never_move_from_ts(conn: sqlite3.Connection) -> None:
    for run_id, to_ts, status in (
        ("r1", "2026-11-20T00:00:00.000Z", "ok"),
        ("r2", "2026-11-25T00:00:00.000Z", "failed"),
        ("r3", "2026-11-26T00:00:00.000Z", "running"),
    ):
        conn.execute(
            "INSERT INTO tel_rollup_run (id, started_at, from_ts, to_ts, status)"
            " VALUES (?, ?, ?, ?, ?)",
            (run_id, to_ts, to_ts, to_ts, status),
        )
    conn.commit()
    assert rollup(conn, since=None, cfg=_cfg(NOW1)).from_ts == "2026-11-19T23:45:00.000Z"


def test_a_since_that_does_not_parse_is_a_value_error_and_writes_nothing(
    conn: sqlite3.Connection,
) -> None:
    with pytest.raises(ValueError):
        rollup(conn, since="yesterday", cfg=_cfg(NOW1))
    assert _runs(conn) == []


def test_a_connection_in_a_transaction_is_a_value_error_and_writes_nothing(
    conn: sqlite3.Connection,
) -> None:
    conn.execute("BEGIN")
    try:
        with pytest.raises(ValueError, match="already in a transaction"):
            rollup(conn, since=None, cfg=_cfg(NOW1))
    finally:
        conn.rollback()
    assert _runs(conn) == []


# --- which sessions are built -------------------------------------------------------------------


def test_a_late_batch_of_an_old_session_is_built_and_an_untouched_session_is_not(
    conn: sqlite3.Connection,
) -> None:
    clock = StoreClock()
    store = make_store(conn, clock=clock)
    _add_session(store, "S-old")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    clock.set(LATE_RECEIVED)
    _add_session(store, "S-gamma", 600_000)  # an event time before the first run, received late
    sink = RecordingSink()
    summary = rollup(conn, since=None, cfg=_cfg(LATE_NOW), sink=sink)
    assert summary.from_ts == "2026-11-26T11:45:00.000Z"
    assert summary.sessions_built == 1
    assert sink.events[0][1]["sessions_built"] == 1
    assert {row["session_id"] for row in read_invocations(conn)} == {"S-old", "S-gamma"}
    assert _built_at(conn)["S-gamma"] == LATE_NOW_MS
    assert _built_at(conn)["S-old"] == NOW1_MS


def test_a_full_run_builds_every_session(conn: sqlite3.Connection) -> None:
    clock = StoreClock()
    store = make_store(conn, clock=clock)
    _add_session(store, "S-old")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    clock.set(LATE_RECEIVED)
    _add_session(store, "S-gamma", 600_000)
    assert rollup(conn, since=None, cfg=_cfg(LATE_NOW), full=True).sessions_built == 2


@pytest.mark.parametrize("full", [False, True])
def test_sessions_are_built_by_start_time_then_session_id(
    conn: sqlite3.Connection, full: bool
) -> None:
    store = make_store(conn)
    _add_session(store, "S-zeta", 0)
    _add_session(store, "S-alpha", 60_000)
    _add_session(store, "S-beta", 60_000)
    rollup(conn, since=None, cfg=_cfg(NOW1), full=full)
    rows = conn.execute("SELECT session_id FROM tel_invocation ORDER BY id").fetchall()
    assert [row[0] for row in rows] == ["S-zeta", "S-alpha", "S-beta"]


def test_sealed_rows_are_untouched_by_a_full_run_and_by_since(conn: sqlite3.Connection) -> None:
    _add_session(make_store(conn), "S-1")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    conn.execute("UPDATE tel_invocation SET built_at = ?", (SENTINEL,))
    conn.commit()
    before = _table(conn, "SELECT * FROM tel_invocation ORDER BY inv_key")
    rollup(conn, since=None, cfg=_cfg(LATE_NOW), full=True)  # the row started 14+ days earlier
    rollup(conn, since="1970-01-01T00:00:00Z", cfg=_cfg(LATE_NOW))
    assert _table(conn, "SELECT * FROM tel_invocation ORDER BY inv_key") == before
    assert {row["built_at"] for row in before} == {SENTINEL}


def test_unsealed_rows_are_rebuilt_by_a_full_run(conn: sqlite3.Connection) -> None:
    _add_session(make_store(conn), "S-1")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    conn.execute("UPDATE tel_invocation SET built_at = ?", (SENTINEL,))
    conn.commit()
    rollup(conn, since=None, cfg=_cfg(NOW2), full=True)
    assert set(_built_at(conn).values()) == {NOW2_MS}


# --- the feeds and the touched days -------------------------------------------------------------


def _seed_feeds(conn: sqlite3.Connection) -> None:
    """An old invocation under an alias key, an install event and one released skill version."""
    insert_invocation(
        conn, "inv-old", skill_key=SKILL, user_key="k-old", session_id="S-old", day=OLD_DAY
    )
    conn.execute(
        "INSERT INTO tel_user_alias (id, alias_key, user_key) VALUES ('al-1', 'k-old', 'k-new')"
    )
    conn.execute(
        "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, version, source_sha256,"
        " actor, delivered_at) VALUES ('e1', '2026-12-01T10:00:00.000Z', 'item_installed',"
        " 'claude-code', 'probe-plug', ?, NULL, NULL, 'user', NULL)",
        (SKILL,),
    )
    conn.execute(
        "INSERT INTO mk_releases (release_id, marketplace, source_commit, index_sha256,"
        " published_at, ingested_at, plugin_count, skill_count) VALUES ('rel-1', 'probe-market',"
        " ?, ?, '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z', 1, 1)",
        ("a" * 40, "i" * 64),
    )
    conn.execute(
        "INSERT INTO mk_plugin_versions (plugin_version_id, plugin, version, content_hash, tag,"
        " first_release_id, first_released_at, skill_count, has_scripts, listing_chars)"
        " VALUES ('pv-1', 'probe-plug', 'v1', ?, 'probe-plug-v1', 'rel-1',"
        " '2026-11-01T00:00:00Z', 1, 0, 10)",
        ("p" * 64,),
    )
    conn.execute(
        "INSERT INTO mk_skill_versions (plugin, version, skill, qualified, content_hash,"
        " description_chars, listing_chars, lines, has_scripts)"
        " VALUES ('probe-plug', 'v1', 'plug-skill', ?, ?, 5, 6, 7, 0)",
        (SKILL, "5" * 64),
    )
    conn.commit()


def test_installs_aliases_and_versions_are_fed_in_the_same_run(conn: sqlite3.Connection) -> None:
    _seed_feeds(conn)
    summary = rollup(conn, since=None, cfg=_cfg(NOW1), identity=IDENTITY, pseudonym_key=KEY)
    assert (summary.installs_created, summary.aliases_merged, summary.skill_versions_added) == (
        1,
        1,
        1,
    )
    installs = conn.execute("SELECT user_key, skill_key FROM tel_install_event").fetchall()
    assert [tuple(row) for row in installs] == [(pseudonymize(RAW, KEY), SKILL)]
    assert conn.execute("SELECT user_key FROM tel_invocation").fetchone()[0] == "k-new"
    assert conn.execute("SELECT count(*) FROM tel_skill_version").fetchone()[0] == 1


def test_without_an_identity_the_install_drain_does_nothing(conn: sqlite3.Connection) -> None:
    _seed_feeds(conn)
    summary = rollup(conn, since=None, cfg=_cfg(NOW1))
    assert summary.installs_created == 0
    assert conn.execute("SELECT delivered_at FROM ins_event").fetchone()[0] is None


def test_the_days_of_the_alias_merge_are_recomputed_even_with_no_session_built(
    conn: sqlite3.Connection,
) -> None:
    _seed_feeds(conn)
    summary = rollup(conn, since=None, cfg=_cfg(NOW1))
    assert summary.sessions_built == 0
    days = _table(conn, "SELECT day, agent, users, invocations FROM tel_measure_daily")
    assert {row["day"] for row in days} == {OLD_DAY}
    assert [(row["users"], row["invocations"]) for row in days if row["agent"] == "*"] == [(1, 1)]


# --- reruns and late data -----------------------------------------------------------------------


def test_a_second_full_run_changes_only_built_at_and_the_run_table(
    conn: sqlite3.Connection,
) -> None:
    store = make_store(conn)
    _add_session(store, "S-1")
    _add_session(store, "S-2", 60_000)
    rollup(conn, since=None, cfg=_cfg(NOW1))
    tables = _tel_tables(conn)
    before = _snapshot(conn, tables)
    rollup(conn, since=None, cfg=_cfg(NOW2), full=True)
    assert _snapshot(conn, tables) == before
    assert set(_built_at(conn).values()) == {NOW2_MS}
    assert _window_built_at(conn) == {NOW2_MS}
    assert [row["status"] for row in _runs(conn)] == ["ok", "ok"]


def test_a_second_incremental_run_builds_nothing_and_refreshes_only_the_windows(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    rollup(conn, since=None, cfg=_cfg(NOW1))
    tables = _tel_tables(conn)
    before = _snapshot(conn, tables)
    summary = rollup(conn, since=None, cfg=_cfg(NOW2))
    assert summary.sessions_built == 0
    assert _snapshot(conn, tables) == before
    assert set(_built_at(conn).values()) == {NOW1_MS}
    assert _window_built_at(conn) == {NOW2_MS}


def test_an_incremental_rollup_after_late_data_equals_a_full_rebuild() -> None:
    incremental = memory_db()
    rebuilt = memory_db()
    try:
        clock = StoreClock()
        store = make_store(incremental, clock=clock)
        _add_session(store, "S-1")
        rollup(incremental, since=None, cfg=_cfg(NOW1))
        clock.set(LATE_RECEIVED)
        _add_session(store, "S-late", 600_000)
        rollup(incremental, since=None, cfg=_cfg(LATE_NOW))
        other = make_store(rebuilt)
        _add_session(other, "S-1")
        _add_session(other, "S-late", 600_000)
        rollup(rebuilt, since=None, cfg=_cfg(LATE_NOW), full=True)
        tables = ["tel_invocation", "tel_measure_daily"]
        assert _snapshot(incremental, tables) == _snapshot(rebuilt, tables)
        window_sql = (
            "SELECT window_days, skill_key, agent, team, measures_json, quality"
            " FROM tel_measure_window WHERE window_end = '2026-12-20' ORDER BY 1, 2, 3, 4"
        )
        assert _table(incremental, window_sql) == _table(rebuilt, window_sql)
        assert len(_table(rebuilt, window_sql)) > 0
    finally:
        incremental.close()
        rebuilt.close()


# --- failure ------------------------------------------------------------------------------------


def test_a_failed_step_marks_the_run_failed_with_the_class_name_and_reraises(
    conn: sqlite3.Connection,
) -> None:
    store = make_store(conn)
    _add_session(store, "S-1")
    _add_session(store, "S-2", 60_000)
    conn.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_invocation WHEN NEW.session_id = 'S-2'"
        " BEGIN SELECT RAISE(ABORT, 'secret-record-value'); END"
    )
    conn.commit()
    sink = RecordingSink()
    with pytest.raises(sqlite3.DatabaseError) as excinfo:
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=sink)
    [row] = _runs(conn)
    assert row["status"] == "failed"
    assert row["error"] == excinfo.type.__name__
    assert row["sessions_built"] == 1
    assert row["finished_at"] == NOW1_MS
    assert "secret-record-value" not in repr((row, sink.events))
    [(name, payload)] = sink.events
    assert (name, payload["status"], payload["sessions_built"]) == (EVENT_NAME, "failed", 1)
    assert set(payload) == {"run_id", "from_ts", "to_ts", "sessions_built", "status"}
    assert {r["session_id"] for r in read_invocations(conn)} == {"S-1"}  # S-1 stays built


def test_a_failed_run_does_not_move_the_next_from_ts_and_a_rerun_finishes(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    conn.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_invocation"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.DatabaseError):
        rollup(conn, since=None, cfg=_cfg(NOW1))
    conn.execute("DROP TRIGGER refuse")
    conn.commit()
    summary = rollup(conn, since=None, cfg=_cfg(NOW2))
    assert (summary.from_ts, summary.sessions_built, summary.status) == (EPOCH, 1, "ok")
    assert [row["status"] for row in _runs(conn)] == ["failed", "ok"]


# --- the database file --------------------------------------------------------------------------


def test_a_busy_database_is_a_store_busy_and_leaves_no_run_row(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    db = open_db(str(path))
    try:
        _add_session(make_store(db), "S-1")
        db.execute("PRAGMA busy_timeout = 0")
        with closing(sqlite3.connect(path, isolation_level=None)) as holder:
            holder.execute("BEGIN IMMEDIATE")
            with pytest.raises(StoreBusy):
                rollup(db, since=None, cfg=_cfg(NOW1))
            holder.execute("ROLLBACK")
        assert _runs(db) == []
        assert rollup(db, since=None, cfg=_cfg(NOW1)).sessions_built == 1
    finally:
        db.close()


def _existing(folder: Path) -> list[str]:
    return [name for name in ("t.db", "t.db-wal", "t.db-shm") if (folder / name).exists()]


def test_the_database_files_stay_0600_and_hold_no_raw_user_reference(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    db = open_db(str(path))
    try:
        _add_session(make_store(db), "S-1")
        _seed_feeds(db)
        for name in _existing(tmp_path):
            os.chmod(tmp_path / name, 0o644)
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077  # teeth
        rollup(db, since=None, cfg=_cfg(NOW1), identity=IDENTITY, pseudonym_key=KEY)
        names = _existing(tmp_path)
        assert "t.db" in names
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
        assert scan_tree(tmp_path, [RAW.encode()]) == []
        assert scan_tree(tmp_path, [pseudonymize(RAW, KEY).encode()]) != []
    finally:
        db.close()


# --- the failed event, a broken sink and an interrupt -------------------------------------------


class BrokenSink:
    """An event sink whose emit always fails (implements `EventSink`; not a test class)."""

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        raise RuntimeError("the sink is broken")


class InterruptingKey(bytes):
    """A pseudonym key whose length probe raises an interrupt, as a signal could at any point."""

    def __len__(self) -> int:
        raise KeyboardInterrupt


def _refuse_every_invocation(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_invocation"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    conn.commit()


def test_a_broken_sink_on_the_failed_path_does_not_replace_the_original_error(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    _refuse_every_invocation(conn)
    with pytest.raises(sqlite3.DatabaseError) as excinfo:
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=BrokenSink())
    [row] = _runs(conn)
    assert (row["status"], row["error"]) == ("failed", excinfo.type.__name__)


def test_an_interrupt_marks_the_run_failed_and_the_event_says_the_same(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    sink = RecordingSink()
    with pytest.raises(KeyboardInterrupt):
        rollup(
            conn,
            since=None,
            cfg=_cfg(NOW1),
            identity=IDENTITY,
            pseudonym_key=InterruptingKey(KEY),
            sink=sink,
        )
    [row] = _runs(conn)
    assert (row["status"], row["error"], row["finished_at"]) == (
        "failed",
        "KeyboardInterrupt",
        NOW1_MS,
    )
    [(name, payload)] = sink.events
    assert (name, payload["status"], payload["run_id"]) == (EVENT_NAME, row["status"], row["id"])


def test_a_broken_sink_on_the_ok_path_raises_after_the_row_is_ok(
    conn: sqlite3.Connection,
) -> None:
    _add_session(make_store(conn), "S-1")
    with pytest.raises(RuntimeError):
        rollup(conn, since=None, cfg=_cfg(NOW1), sink=BrokenSink())
    [row] = _runs(conn)
    assert (row["status"], row["error"], row["sessions_built"]) == ("ok", None, 1)
    assert {r["session_id"] for r in read_invocations(conn)} == {"S-1"}
