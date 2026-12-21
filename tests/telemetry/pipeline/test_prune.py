"""Tests of the retention of the S05 pipeline: `inv_write.prune` (M2-U21a, decision D13).

Plain SQL builds every row, so a test of the retention never needs another writer, and nothing in
the code under test is mocked or imported from a guard module. `NOW` is fixed; `_ago(days, extra)`
is NOW minus whole days and a number of milliseconds, so `_ago(14)` sits exactly on the boundary
of a 14-day rule and `_ago(14, 1)` is one millisecond older.

Finding S05-17 (the client spool keeps the raw user reference and the skill history outside the
14/90/400 schedule) is a documented limit: `prune` takes no spool path and never touches a file.
"""

from __future__ import annotations

import hashlib
import inspect
import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.telemetry.pipeline.store_support import (
    add_batch,
    insert_api_request_sql,
    insert_event_sql,
    memory_db,
)
from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.core.db import open_db
from yakiire.telemetry.inv_write import NOT_PRUNED, PRUNED_TABLES, PruneSummary, prune
from yakiire.telemetry.pipeline_types import StoreBusy

NOW = "2026-12-21T12:00:00.000Z"
EPOCH = "1970-01-01T00:00:00.000Z"
MS_PER_DAY = 86_400_000
TOOL_NAMES = ["tool_result", "tool_decision", "tool.called"]
TEL_TABLES_SQL = (
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'tel\\_%' ESCAPE '\\'"
)


def _ago(days: int, extra_ms: int = 0) -> str:
    return format_utc_ms(parse_utc(NOW) - days * MS_PER_DAY - extra_ms)


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = memory_db()
    try:
        yield db
    finally:
        db.close()


def _batch(db: sqlite3.Connection, batch_id: str = "b1", received: str = NOW) -> None:
    add_batch(db, batch_id, received_at=received)
    db.commit()


def _event(db: sqlite3.Connection, key: str, name: str, ts: str, batch: str = "b1") -> None:
    insert_event_sql(db, dedupe_key=key, ts=ts, event_name=name, batch_id=batch)
    db.commit()


def _api(db: sqlite3.Connection, key: str, ts: str, batch: str = "b1", session: str = "S1") -> None:
    insert_api_request_sql(db, request_key=key, ts=ts, batch_id=batch, session_id=session)
    db.commit()


def _invocation(db: sqlite3.Connection, key: str, day: str, session: str = "S1") -> None:
    db.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, agent, skill_key, kind, t0, t1, day,"
        " quality, built_at) VALUES (?, ?, ?, 'claude-code', 'p:s', 'agent', ?, ?, ?, 'full', ?)",
        (f"id-{key}", key, session, f"{day}T00:00:00.000Z", f"{day}T00:00:01.000Z", day, NOW),
    )
    db.commit()


def _run(
    db: sqlite3.Connection,
    run_id: str,
    started_at: str,
    *,
    from_ts: str = EPOCH,
    status: str = "ok",
) -> None:
    db.execute(
        "INSERT INTO tel_rollup_run (id, started_at, from_ts, to_ts, status)"
        " VALUES (?, ?, ?, ?, ?)",
        (run_id, started_at, from_ts, started_at, status),
    )
    db.commit()


def _keys(db: sqlite3.Connection, table: str, column: str) -> set[str]:
    return {str(row[0]) for row in db.execute(f"SELECT {column} FROM {table}")}


def _counts(summary: PruneSummary) -> tuple[int, int, int, int, int]:
    return (
        summary.events_tool,
        summary.events_other,
        summary.api_requests,
        summary.batches,
        summary.invocations,
    )


def _hashes(db: sqlite3.Connection) -> dict[str, str]:
    names = sorted(str(row[0]) for row in db.execute(TEL_TABLES_SQL))
    return {
        name: hashlib.sha256(
            repr(sorted(repr(tuple(row)) for row in db.execute(f"SELECT * FROM {name}"))).encode()
        ).hexdigest()
        for name in names
    }


def _world(db: sqlite3.Connection) -> None:
    """Rows for every rule: 2 tool events, 1 other event, 2 API rows, 2 batches, 1 invocation."""
    _batch(db, "b-new", NOW)
    _batch(db, "b-old", _ago(120))
    _batch(db, "b-free", _ago(100))
    _batch(db, "b-built", _ago(5))
    _event(db, "tool-1", "tool_result", _ago(20), "b-new")
    _event(db, "tool-2", "tool_decision", _ago(15), "b-new")
    _event(db, "other-keep", "skill_activated", _ago(1), "b-new")
    _event(db, "other-old", "skill_activated", _ago(100), "b-old")
    _api(db, "api-old", _ago(100), "b-old", "S9")
    _api(db, "api-built", _ago(4), "b-built", "S-built")
    _api(db, "api-young", _ago(1), "b-new", "S-keep")
    _invocation(db, "inv-old", _ago(401)[:10], "S-old")
    _invocation(db, "inv-new", _ago(399)[:10], "S-new")
    _run(db, "run-1", _ago(1))


def _file_db(directory: Path) -> sqlite3.Connection:
    previous = os.umask(0)
    try:
        db = open_db(directory / "t.db")
        db.execute("PRAGMA journal_mode=WAL").fetchone()
    finally:
        os.umask(previous)
    return db


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_tool_events_older_than_14_days_go_and_the_boundary_stays(
    conn: sqlite3.Connection, name: str
) -> None:
    _batch(conn)
    _event(conn, "edge", name, _ago(14))
    _event(conn, "older", name, _ago(14, 1))
    _event(conn, "newer", name, _ago(13))
    summary = prune(conn, now=NOW)
    assert summary.events_tool == 1
    assert _keys(conn, "tel_event", "dedupe_key") == {"edge", "newer"}


def test_tool_events_keep_14_days_and_other_events_keep_90(conn: sqlite3.Connection) -> None:
    _batch(conn)
    _event(conn, "tool-30d", "tool_result", _ago(30))
    _event(conn, "act-30d", "skill_activated", _ago(30))
    _event(conn, "err-edge", "api_error", _ago(90))
    _event(conn, "err-older", "api_error", _ago(90, 1))
    _event(conn, "act-91d", "skill_activated", _ago(91))
    summary = prune(conn, now=NOW)
    assert (summary.events_tool, summary.events_other) == (1, 2)
    assert _keys(conn, "tel_event", "dedupe_key") == {"act-30d", "err-edge"}


def test_api_requests_older_than_90_days_go_and_the_boundary_stays(
    conn: sqlite3.Connection,
) -> None:
    _batch(conn)
    _invocation(conn, "inv", _ago(1)[:10])
    _api(conn, "edge", _ago(90))
    _api(conn, "older", _ago(90, 1))
    _api(conn, "newer", _ago(89))
    summary = prune(conn, now=NOW)
    assert summary.api_requests == 1
    assert _keys(conn, "tel_api_request", "request_key") == {"edge", "newer"}


def test_three_day_rule_removes_rows_of_a_built_session_without_invocation(
    conn: sqlite3.Connection,
) -> None:
    _batch(conn, "b1", _ago(5))
    _run(conn, "r1", _ago(1))
    _api(conn, "edge", _ago(3))
    _api(conn, "older", _ago(3, 1))
    summary = prune(conn, now=NOW)
    assert summary.api_requests == 1
    assert _keys(conn, "tel_api_request", "request_key") == {"edge"}


def test_three_day_rule_spares_a_session_that_has_an_invocation(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", _ago(5))
    _run(conn, "r1", _ago(1))
    _invocation(conn, "inv", _ago(5)[:10], "S-with")
    _api(conn, "with", _ago(4), session="S-with")
    _api(conn, "without", _ago(4), session="S-without")
    prune(conn, now=NOW)
    assert _keys(conn, "tel_api_request", "request_key") == {"with"}


def test_three_day_rule_is_off_before_any_ok_run(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", _ago(5))
    _api(conn, "row", _ago(4))
    assert prune(conn, now=NOW).api_requests == 0
    assert _keys(conn, "tel_api_request", "request_key") == {"row"}


@pytest.mark.parametrize("status", ["running", "failed"])
def test_three_day_rule_ignores_runs_that_did_not_finish_ok(
    conn: sqlite3.Connection, status: str
) -> None:
    _batch(conn, "b1", _ago(5))
    _run(conn, "r1", _ago(1), status=status)
    _api(conn, "row", _ago(4))
    assert prune(conn, now=NOW).api_requests == 0


def test_three_day_rule_needs_the_batch_to_be_received_by_the_run_start(
    conn: sqlite3.Connection,
) -> None:
    _run(conn, "r1", _ago(2))
    _batch(conn, "at-start", _ago(2))
    _batch(conn, "after-start", _ago(2, -1))
    _api(conn, "built", _ago(4), "at-start")
    _api(conn, "unbuilt", _ago(4), "after-start")
    prune(conn, now=NOW)
    assert _keys(conn, "tel_api_request", "request_key") == {"unbuilt"}


def test_three_day_rule_needs_a_run_whose_window_covers_the_batch(conn: sqlite3.Connection) -> None:
    _batch(conn, "narrow", _ago(5))
    _batch(conn, "wide", _ago(4))
    _run(conn, "r-narrow", _ago(1), from_ts=_ago(2))
    _api(conn, "narrow-row", _ago(4), "narrow")
    _api(conn, "wide-row", _ago(4), "wide")
    assert prune(conn, now=NOW).api_requests == 0
    _run(conn, "r-wide", _ago(2), from_ts=EPOCH)
    assert prune(conn, now=NOW).api_requests == 2


def test_an_old_batch_with_no_children_goes_and_the_boundary_stays(
    conn: sqlite3.Connection,
) -> None:
    _batch(conn, "edge", _ago(90))
    _batch(conn, "older", _ago(90, 1))
    _batch(conn, "newer", _ago(89))
    summary = prune(conn, now=NOW)
    assert summary.batches == 1
    assert _keys(conn, "tel_batch", "id") == {"edge", "newer"}


def test_a_batch_stays_while_a_surviving_event_references_it(conn: sqlite3.Connection) -> None:
    _batch(conn, "b-ref", _ago(120))
    _event(conn, "young", "skill_activated", _ago(1), "b-ref")
    assert prune(conn, now=NOW).batches == 0
    assert _keys(conn, "tel_batch", "id") == {"b-ref"}


def test_a_batch_stays_while_a_surviving_api_request_references_it(
    conn: sqlite3.Connection,
) -> None:
    _batch(conn, "b-ref", _ago(120))
    _api(conn, "young", _ago(1), "b-ref")
    assert prune(conn, now=NOW).batches == 0
    assert _keys(conn, "tel_batch", "id") == {"b-ref"}


def test_a_batch_goes_with_its_children_in_one_run(conn: sqlite3.Connection) -> None:
    _batch(conn, "b-old", _ago(120))
    _event(conn, "e", "skill_activated", _ago(100), "b-old")
    _api(conn, "a", _ago(100), "b-old")
    summary = prune(conn, now=NOW)
    assert _counts(summary) == (0, 1, 1, 1, 0)
    assert _keys(conn, "tel_batch", "id") == set()


def test_a_batch_with_one_surviving_child_stays_and_the_other_child_goes(
    conn: sqlite3.Connection,
) -> None:
    _batch(conn, "b-mix", _ago(120))
    _event(conn, "old", "skill_activated", _ago(100), "b-mix")
    _event(conn, "young", "skill_activated", _ago(1), "b-mix")
    summary = prune(conn, now=NOW)
    assert (summary.events_other, summary.batches) == (1, 0)
    assert _keys(conn, "tel_event", "dedupe_key") == {"young"}


def test_invocations_are_cut_by_day_not_by_start_time(conn: sqlite3.Connection) -> None:
    edge_day = _ago(400)[:10]
    _invocation(conn, "edge", edge_day)  # t0 is 00:00 of the day, earlier than the cutoff instant
    _invocation(conn, "older", _ago(401)[:10])
    _invocation(conn, "newer", _ago(399)[:10])
    summary = prune(conn, now=NOW)
    assert summary.invocations == 1
    assert _keys(conn, "tel_invocation", "inv_key") == {"edge", "newer"}


def test_now_without_milliseconds_cuts_at_the_same_boundary(conn: sqlite3.Connection) -> None:
    _batch(conn)
    _event(conn, "edge", "tool_result", _ago(14))
    _event(conn, "older", "tool_result", _ago(14, 1))
    prune(conn, now="2026-12-21T12:00:00Z")
    assert _keys(conn, "tel_event", "dedupe_key") == {"edge"}


def test_the_world_hits_every_rule_and_a_second_run_finds_nothing(conn: sqlite3.Connection) -> None:
    _world(conn)
    first = prune(conn, now=NOW)
    assert _counts(first) == (2, 1, 2, 2, 1)
    assert _keys(conn, "tel_event", "dedupe_key") == {"other-keep"}
    assert _keys(conn, "tel_api_request", "request_key") == {"api-young"}
    assert _keys(conn, "tel_batch", "id") == {"b-new", "b-built"}
    assert _keys(conn, "tel_invocation", "inv_key") == {"inv-new"}
    assert _counts(prune(conn, now=NOW)) == (0, 0, 0, 0, 0)


def test_the_summary_is_hashable_so_it_is_frozen(conn: sqlite3.Connection) -> None:
    summary = prune(conn, now=NOW)
    assert summary == PruneSummary(0, 0, 0, 0, 0, checkpointed=False, dry_run=False)
    assert len({summary}) == 1


def test_dry_run_writes_nothing_and_reports_what_the_real_run_deletes(
    conn: sqlite3.Connection,
) -> None:
    _world(conn)
    before = _hashes(conn)
    dry = prune(conn, now=NOW, dry_run=True)
    assert _hashes(conn) == before
    assert not conn.in_transaction
    assert (dry.dry_run, dry.checkpointed) == (True, False)
    assert all(count > 0 for count in _counts(dry))
    real = prune(conn, now=NOW)
    assert _counts(real) == _counts(dry)
    assert real.dry_run is False
    assert _hashes(conn) != before


def test_dry_run_starts_no_transaction_inside_a_transaction_of_the_caller(
    conn: sqlite3.Connection,
) -> None:
    _world(conn)
    conn.execute("BEGIN")
    try:
        assert prune(conn, now=NOW, dry_run=True).events_tool == 2
        assert conn.in_transaction
    finally:
        conn.rollback()


def test_every_tel_table_is_classified_exactly_once(conn: sqlite3.Connection) -> None:
    tables = {str(row[0]) for row in conn.execute(TEL_TABLES_SQL)}
    assert len(tables) >= 11
    for table in tables:
        assert (table in PRUNED_TABLES) + (table in NOT_PRUNED) == 1, table
    assert PRUNED_TABLES | set(NOT_PRUNED) == tables
    assert all(isinstance(reason, str) and reason for reason in NOT_PRUNED.values())


_ANCIENT = "2020-01-01T00:00:00.000Z"
_NOT_PRUNED_ROWS = (
    "INSERT INTO tel_session (id, session_id, agent, started_at, last_event_at)"
    f" VALUES ('x', 'S-x', 'claude-code', '{_ANCIENT}', '{_ANCIENT}')",
    "INSERT INTO tel_user_alias (id, alias_key, user_key) VALUES ('x', 'a', 'u')",
    "INSERT INTO tel_install_event (id, event_key, ts, user_key, agent, skill_key, action)"
    f" VALUES ('x', 'k', '{_ANCIENT}', 'u', 'claude-code', 'p:s', 'install')",
    "INSERT INTO tel_skill_version (id, skill_key, version, released_at)"
    f" VALUES ('x', 'p:s', '1', '{_ANCIENT}')",
    "INSERT INTO tel_measure_daily (id, day, skill_key, invocations, users, cost_n, error_inv,"
    " latency_n) VALUES ('x', '2020-01-01', 'p:s', 1, 1, 0, 0, 0)",
    "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, measures_json,"
    f" quality, built_at) VALUES ('x', '2020-01-01', 30, 'p:s', '{{}}', 'full', '{_ANCIENT}')",
    "INSERT INTO tel_rollup_run (id, started_at, from_ts, to_ts, status)"
    f" VALUES ('x', '{_ANCIENT}', '{_ANCIENT}', '{_ANCIENT}', 'failed')",
)


def test_the_pruned_tables_are_exactly_the_ones_that_lose_rows(conn: sqlite3.Connection) -> None:
    _world(conn)
    for statement in _NOT_PRUNED_ROWS:
        conn.execute(statement)
    conn.commit()
    sizes = {name: _table_size(conn, name) for name in _hashes(conn)}
    prune(conn, now=NOW)
    shrunk = {name for name, size in sizes.items() if _table_size(conn, name) < size}
    assert shrunk == PRUNED_TABLES
    assert {name for name in NOT_PRUNED if _table_size(conn, name) != sizes[name]} == set()
    assert set(NOT_PRUNED) == {name for name in sizes if name not in PRUNED_TABLES}


def _table_size(db: sqlite3.Connection, table: str) -> int:
    return int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("now", ["", "garbage", "yesterday"])
def test_a_bad_now_is_a_value_error_and_changes_nothing(
    conn: sqlite3.Connection, now: str, dry_run: bool
) -> None:
    _world(conn)
    before = _hashes(conn)
    with pytest.raises(ValueError):
        prune(conn, now=now, dry_run=dry_run)
    assert _hashes(conn) == before
    assert not conn.in_transaction


def test_a_connection_in_a_transaction_is_a_value_error_before_any_delete(
    conn: sqlite3.Connection,
) -> None:
    _world(conn)
    before = _hashes(conn)
    conn.execute("BEGIN")
    try:
        with pytest.raises(ValueError, match="already in a transaction"):
            prune(conn, now=NOW)
    finally:
        conn.rollback()
    assert _hashes(conn) == before


def test_a_failure_in_a_later_delete_rolls_back_the_earlier_ones(conn: sqlite3.Connection) -> None:
    _batch(conn)
    _batch(conn, "b-old", _ago(120))
    _event(conn, "tool", "tool_result", _ago(20))
    conn.execute(
        "CREATE TRIGGER stop_batch BEFORE DELETE ON tel_batch BEGIN SELECT RAISE(ABORT, 'no'); END"
    )
    conn.commit()
    before = _hashes(conn)
    with pytest.raises(sqlite3.DatabaseError):
        prune(conn, now=NOW)
    assert not conn.in_transaction
    assert _hashes(conn) == before


def test_prune_takes_no_spool_path_and_leaves_a_spool_file_alone(tmp_path: Path) -> None:
    assert list(inspect.signature(prune).parameters) == ["conn", "now", "dry_run"]
    spool = tmp_path / "spool"
    spool.mkdir()
    day_file = spool / "2026-01-01.ndjson"
    day_file.write_bytes(b'{"user_ref": "raw"}\n')
    os.utime(day_file, ns=(0, 0))
    db = _file_db(tmp_path)
    try:
        _world(db)
        prune(db, now=NOW)
    finally:
        db.close()
    assert day_file.read_bytes() == b'{"user_ref": "raw"}\n'
    assert day_file.stat().st_mtime_ns == 0
    assert [path.name for path in spool.iterdir()] == ["2026-01-01.ndjson"]


def test_a_file_database_is_checkpointed_and_stays_mode_0600(tmp_path: Path) -> None:
    db = _file_db(tmp_path)
    try:
        _world(db)
        assert stat.S_IMODE((tmp_path / "t.db").stat().st_mode) & 0o077  # test has teeth
        summary = prune(db, now=NOW)
        assert summary.checkpointed is True
        assert (tmp_path / "t.db-wal").stat().st_size == 0
        for name in ("t.db", "t.db-wal", "t.db-shm"):
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
    finally:
        db.close()


def test_a_busy_checkpoint_reports_false_and_is_not_an_error(tmp_path: Path) -> None:
    db = _file_db(tmp_path)
    reader = sqlite3.connect(tmp_path / "t.db")
    try:
        _world(db)
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM tel_event").fetchone()
        db.execute("PRAGMA busy_timeout = 0")
        busy = prune(db, now=NOW)
        assert busy.checkpointed is False
        assert busy.events_tool == 2
        reader.rollback()
        assert prune(db, now=NOW).checkpointed is True
    finally:
        reader.close()
        db.close()


def test_an_in_memory_database_reports_no_checkpoint(conn: sqlite3.Connection) -> None:
    _world(conn)
    assert prune(conn, now=NOW).checkpointed is False


def test_a_locked_database_is_store_busy_and_nothing_is_deleted(tmp_path: Path) -> None:
    db = _file_db(tmp_path)
    blocker = sqlite3.connect(tmp_path / "t.db")
    try:
        _world(db)
        before = _hashes(db)
        blocker.execute("BEGIN IMMEDIATE")
        db.execute("PRAGMA busy_timeout = 0")
        with pytest.raises(StoreBusy):
            prune(db, now=NOW)
        blocker.rollback()
        assert _hashes(db) == before
    finally:
        blocker.close()
        db.close()
