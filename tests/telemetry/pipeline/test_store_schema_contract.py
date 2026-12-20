"""S05 pipeline M1, unit U2b: the frozen shape of the 11 tel_* tables.

The column lists, unique keys, indexes, foreign keys and CHECK values below are typed by hand from
the DDL text of S05 section 4.4 (build-spec/sections/S05-telemetry.md). They are NOT read back from
the database under test: that would be a tautology. Each test compares the hand-typed contract with
what `core.db.open_db(":memory:")` builds, so a drift in `core/store_schema.sql` (a changed column
type, a dropped index, a loosened CHECK) turns exactly one case red. The schema file itself is a
forbidden path for this wave; if it differs from the spec, these tests report it and nobody edits
around them. Only `core.db` is needed, no guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping

import pytest

from yakiire.core.db import open_db

# name, declared type, notnull, default as SQLite reports it, pk
Col = tuple[str, str, int, str | None, int]

TS = "2026-12-20T10:00:00.000Z"
PARENT_BATCH_ID = "parent"


def _id() -> Col:
    return ("id", "TEXT", 0, None, 1)


def _text(name: str, *, required: bool = False, default: str | None = None) -> Col:
    return (name, "TEXT", int(required), default, 0)


def _int(name: str, *, required: bool = False, default: str | None = None) -> Col:
    return (name, "INTEGER", int(required), default, 0)


TABLES: tuple[str, ...] = (
    "tel_batch",
    "tel_session",
    "tel_user_alias",
    "tel_event",
    "tel_api_request",
    "tel_invocation",
    "tel_install_event",
    "tel_skill_version",
    "tel_measure_daily",
    "tel_measure_window",
    "tel_rollup_run",
)

COLUMNS: Mapping[str, tuple[Col, ...]] = {
    "tel_batch": (
        _id(),
        _text("received_at", required=True),
        _text("channel", required=True),
        _text("content_type"),
        _int("bytes", required=True, default="0"),
        _int("records_total", required=True, default="0"),
        _int("records_accepted", required=True, default="0"),
        _int("records_duplicate", required=True, default="0"),
        _int("records_rejected", required=True, default="0"),
        _int("attrs_dropped", required=True, default="0"),
        _text("unknown_events_json", required=True, default="'{}'"),
        _text("reject_reasons_json", required=True, default="'{}'"),
    ),
    "tel_session": (
        _id(),
        _text("session_id", required=True),
        _text("user_key"),
        _int("user_key_rank"),
        _text("team_key"),
        _text("agent", required=True),
        _text("agent_version"),
        _text("model_first"),
        _text("started_at", required=True),
        _text("last_event_at", required=True),
        _text("ended_at"),
        _text("end_reason"),
        _int("is_eval", required=True, default="0"),
        _int("has_hook", required=True, default="0"),
        _int("has_otel", required=True, default="0"),
    ),
    "tel_user_alias": (
        _id(),
        _text("alias_key", required=True),
        _text("user_key", required=True),
    ),
    "tel_event": (
        _id(),
        _text("dedupe_key", required=True),
        _text("ts", required=True),
        _text("received_at", required=True),
        _text("batch_id", required=True),
        _text("source", required=True),
        _text("agent", required=True),
        _text("event_name", required=True),
        _text("session_id", required=True),
        _text("prompt_id"),
        _text("agent_id"),
        _text("parent_agent_id"),
        _text("tool_use_id"),
        _text("request_id"),
        _text("skill_key"),
        _int("seq"),
        _text("attrs_json", required=True, default="'{}'"),
    ),
    "tel_api_request": (
        _id(),
        _text("request_key", required=True),
        _text("ts", required=True),
        _text("batch_id", required=True),
        _text("session_id", required=True),
        _text("prompt_id"),
        _text("agent_id"),
        _text("parent_agent_id"),
        _text("query_source"),
        _text("model"),
        _int("cost_usd_micros"),
        _int("input_tokens", required=True, default="0"),
        _int("output_tokens", required=True, default="0"),
        _int("cache_read_tokens", required=True, default="0"),
        _int("cache_creation_tokens", required=True, default="0"),
        _int("duration_ms"),
        _text("speed"),
        _text("effort"),
        _text("tag_skill"),
        _text("tag_plugin"),
        _int("seq"),
    ),
    "tel_invocation": (
        _id(),
        _text("inv_key", required=True),
        _text("session_id", required=True),
        _text("prompt_id"),
        _text("lane", required=True, default="'main'"),
        _text("user_key"),
        _text("team_key"),
        _text("agent", required=True),
        _text("skill_key", required=True),
        _text("plugin_name"),
        _text("skill_source"),
        _int("name_redacted", required=True, default="0"),
        _text("kind", required=True),
        _text("tool_use_id"),
        _text("skill_version"),
        _text("skill_sha256"),
        _text("t0", required=True),
        _text("t1", required=True),
        _text("day", required=True),
        _int("batch_size", required=True, default="1"),
        _int("batch_rank", required=True, default="0"),
        _text("decision_request_key"),
        _int("cost_decision_micros"),
        _int("cost_window_micros"),
        _int("cost_inv_micros"),
        _int("cost_tag_micros"),
        _int("ctx_abs_tokens"),
        _int("ctx_added_tokens"),
        _int("window_requests"),
        _text("owner_model"),
        _int("latency_ms"),
        _int("load_ms"),
        _int("load_failed", required=True, default="0"),
        _int("tool_calls"),
        _int("error_count"),
        _text("tools_json"),
        _int("is_eval", required=True, default="0"),
        _text("quality", required=True),
        _text("built_at", required=True),
    ),
    "tel_install_event": (
        _id(),
        _text("event_key", required=True),
        _text("ts", required=True),
        _text("user_key", required=True),
        _text("team_key"),
        _text("agent", required=True),
        _text("skill_key", required=True),
        _text("action", required=True),
        _text("version"),
        _text("sha256"),
    ),
    "tel_skill_version": (
        _id(),
        _text("skill_key", required=True),
        _text("version", required=True),
        _text("sha256"),
        _text("released_at", required=True),
    ),
    "tel_measure_daily": (
        _id(),
        _text("day", required=True),
        _text("skill_key", required=True),
        _text("agent", required=True, default="'*'"),
        _int("invocations", required=True),
        _int("users", required=True),
        _int("cost_sum_micros"),
        _int("cost_n", required=True),
        _int("error_inv", required=True),
        _int("latency_sum_ms"),
        _int("latency_n", required=True),
    ),
    "tel_measure_window": (
        _id(),
        _text("window_end", required=True),
        _int("window_days", required=True),
        _text("skill_key", required=True),
        _text("agent", required=True, default="'*'"),
        _text("team", required=True, default="'*'"),
        _text("measures_json", required=True),
        _text("quality", required=True),
        _text("built_at", required=True),
    ),
    "tel_rollup_run": (
        _id(),
        _text("started_at", required=True),
        _text("finished_at"),
        _text("from_ts", required=True),
        _text("to_ts", required=True),
        _int("sessions_built", required=True, default="0"),
        _text("status", required=True),
        _text("error"),
    ),
}

# Column sets of the UNIQUE constraints (the PRIMARY KEY on id is not listed).
UNIQUE_KEYS: Mapping[str, frozenset[tuple[str, ...]]] = {
    "tel_batch": frozenset(),
    "tel_session": frozenset({("session_id",)}),
    "tel_user_alias": frozenset({("alias_key",)}),
    "tel_event": frozenset({("dedupe_key",)}),
    "tel_api_request": frozenset({("request_key",)}),
    "tel_invocation": frozenset({("inv_key",)}),
    "tel_install_event": frozenset({("event_key",)}),
    "tel_skill_version": frozenset({("skill_key", "version")}),
    "tel_measure_daily": frozenset({("day", "skill_key", "agent")}),
    "tel_measure_window": frozenset({("window_end", "window_days", "skill_key", "agent", "team")}),
    "tel_rollup_run": frozenset(),
}

# index name, table, indexed columns in order, partial. The nine indexes of section 4.4; extra
# foreign-key indexes in store_schema.sql are allowed and deliberately not pinned here.
SPEC_INDEXES: tuple[tuple[str, str, tuple[str, ...], bool], ...] = (
    ("ix_tel_batch_received", "tel_batch", ("received_at",), False),
    ("ix_tel_session_started", "tel_session", ("started_at",), False),
    ("ix_tel_event_session", "tel_event", ("session_id", "ts"), False),
    ("ix_tel_event_name", "tel_event", ("event_name", "ts"), False),
    ("ix_tel_event_tool", "tel_event", ("tool_use_id",), True),
    ("ix_tel_api_session", "tel_api_request", ("session_id", "ts"), False),
    ("ix_tel_inv_skill_day", "tel_invocation", ("skill_key", "day"), False),
    ("ix_tel_inv_session", "tel_invocation", ("session_id",), False),
    ("ix_tel_install_skill", "tel_install_event", ("skill_key", "ts"), False),
)

CHANNELS: tuple[str, ...] = ("otlp-logs", "otlp-metrics", "spool", "adapter", "replay")
BATCH_CHILD_TABLES: tuple[str, ...] = ("tel_event", "tel_api_request")

# Smallest row each table accepts; every test copies and changes one field, never mutates these.
PARENT_BATCH: Mapping[str, object] = {
    "id": PARENT_BATCH_ID,
    "received_at": TS,
    "channel": "spool",
}
BASE_ROWS: Mapping[str, Mapping[str, object]] = {
    "tel_batch": {"id": "b1", "received_at": TS, "channel": "spool"},
    "tel_session": {
        "id": "se1",
        "session_id": "s-1",
        "agent": "claude-code",
        "started_at": TS,
        "last_event_at": TS,
    },
    "tel_event": {
        "id": "e1",
        "dedupe_key": "h:env-1",
        "ts": TS,
        "received_at": TS,
        "batch_id": PARENT_BATCH_ID,
        "source": "hook",
        "agent": "claude-code",
        "event_name": "prompt_submit",
        "session_id": "s-1",
    },
    "tel_api_request": {
        "id": "a1",
        "request_key": "rk-1",
        "ts": TS,
        "batch_id": PARENT_BATCH_ID,
        "session_id": "s-1",
    },
    "tel_invocation": {
        "id": "v1",
        "inv_key": "ik-1",
        "session_id": "s-1",
        "agent": "claude-code",
        "skill_key": "skill-a",
        "kind": "agent",
        "t0": TS,
        "t1": TS,
        "day": "2026-12-20",
        "quality": "full",
        "built_at": TS,
    },
    "tel_install_event": {
        "id": "i1",
        "event_key": "iek-1",
        "ts": TS,
        "user_key": "u_000000000000000000000000",
        "agent": "claude-code",
        "skill_key": "skill-a",
        "action": "install",
    },
    "tel_rollup_run": {
        "id": "r1",
        "started_at": TS,
        "from_ts": TS,
        "to_ts": TS,
        "status": "running",
    },
}


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = open_db(":memory:")
    try:
        yield connection
    finally:
        connection.close()


def _table_info(conn: sqlite3.Connection, table: str) -> list[Col]:
    rows = conn.execute(
        'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid',
        (table,),
    ).fetchall()
    return [
        (str(r[0]), str(r[1]), int(r[2]), None if r[3] is None else str(r[3]), int(r[4]))
        for r in rows
    ]


def _index_columns(conn: sqlite3.Connection, index: str) -> tuple[str, ...]:
    rows = conn.execute("SELECT name FROM pragma_index_info(?) ORDER BY seqno", (index,)).fetchall()
    return tuple(str(r[0]) for r in rows)


def _foreign_keys(conn: sqlite3.Connection, table: str) -> list[tuple[str, str, str]]:
    rows = conn.execute(
        'SELECT "from", "table", "to" FROM pragma_foreign_key_list(?) ORDER BY id, seq',
        (table,),
    ).fetchall()
    return [(str(r[0]), str(r[1]), str(r[2])) for r in rows]


def _insert(conn: sqlite3.Connection, table: str, row: Mapping[str, object]) -> None:
    names = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", tuple(row.values()))


def _count_where_id(conn: sqlite3.Connection, table: str, row_id: object) -> int:
    row = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE id = ?", (row_id,)).fetchone()
    return int(row[0])


def _write_with_value(
    conn: sqlite3.Connection, table: str, column: str, value: object, *, is_allowed: bool
) -> None:
    """Insert the table's smallest row with one column set to `value`; check the CHECK verdict."""
    _insert(conn, "tel_batch", PARENT_BATCH)
    row = {**BASE_ROWS[table], column: value}
    if is_allowed:
        _insert(conn, table, row)
        stored = conn.execute(f"SELECT {column} FROM {table} WHERE id = ?", (row["id"],))
        assert [r[0] for r in stored.fetchall()] == [value]
        return
    with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
        _insert(conn, table, row)
    assert _count_where_id(conn, table, row["id"]) == 0


def test_the_store_holds_exactly_the_11_tel_tables(conn: sqlite3.Connection) -> None:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 4) = 'tel_'"
    ).fetchall()
    assert sorted(str(r[0]) for r in rows) == sorted(TABLES)
    assert set(COLUMNS) == set(TABLES)
    assert set(UNIQUE_KEYS) == set(TABLES)


@pytest.mark.parametrize("table", TABLES)
def test_each_of_the_11_tel_tables_matches_the_frozen_column_list(
    conn: sqlite3.Connection, table: str
) -> None:
    assert _table_info(conn, table) == list(COLUMNS[table])


@pytest.mark.parametrize("table", TABLES)
def test_each_tel_table_has_exactly_the_frozen_unique_keys(
    conn: sqlite3.Connection, table: str
) -> None:
    index_names = conn.execute(
        "SELECT name FROM pragma_index_list(?) WHERE origin = 'u'", (table,)
    ).fetchall()
    found = frozenset(_index_columns(conn, str(r[0])) for r in index_names)
    assert found == UNIQUE_KEYS[table]


@pytest.mark.parametrize(("index", "table", "columns", "is_partial"), SPEC_INDEXES)
def test_the_nine_spec_indexes_exist(
    conn: sqlite3.Connection,
    index: str,
    table: str,
    columns: tuple[str, ...],
    is_partial: bool,
) -> None:
    on_table = conn.execute(
        'SELECT "unique", partial FROM pragma_index_list(?) WHERE name = ?', (table, index)
    ).fetchall()
    assert len(on_table) == 1, f"{index} is missing from {table}"
    assert (int(on_table[0][0]), bool(on_table[0][1])) == (0, is_partial)
    assert _index_columns(conn, index) == columns


def test_there_are_nine_spec_indexes_and_each_name_is_listed_once() -> None:
    names = [spec[0] for spec in SPEC_INDEXES]
    assert len(names) == 9
    assert len(set(names)) == 9
    assert all(name.startswith("ix_tel_") for name in names)


@pytest.mark.parametrize("channel", CHANNELS)
def test_batch_channel_check_lists_the_five_channels(
    conn: sqlite3.Connection, channel: str
) -> None:
    _write_with_value(conn, "tel_batch", "channel", channel, is_allowed=True)


@pytest.mark.parametrize("channel", ("otlp", "OTLP-LOGS", "otlp-traces", "http", "", "otlp-logs "))
def test_batch_channel_check_refuses_a_name_outside_the_five(
    conn: sqlite3.Connection, channel: str
) -> None:
    _write_with_value(conn, "tel_batch", "channel", channel, is_allowed=False)


@pytest.mark.parametrize(("value", "is_allowed"), ((0, True), (1, True), (2, False), (-1, False)))
def test_session_is_eval_check_is_zero_or_one(
    conn: sqlite3.Connection, value: int, is_allowed: bool
) -> None:
    _write_with_value(conn, "tel_session", "is_eval", value, is_allowed=is_allowed)


@pytest.mark.parametrize(
    ("table", "column", "value", "is_allowed"),
    (
        ("tel_event", "source", "hook", True),
        ("tel_event", "source", "otel", True),
        ("tel_event", "source", "adapter", True),
        ("tel_event", "source", "spool", False),
        ("tel_event", "source", "replay", False),
        ("tel_event", "source", "HOOK", False),
        ("tel_install_event", "action", "install", True),
        ("tel_install_event", "action", "update", True),
        ("tel_install_event", "action", "remove", True),
        ("tel_install_event", "action", "upgrade", False),
        ("tel_install_event", "action", "uninstall", False),
        ("tel_install_event", "action", "", False),
    ),
)
def test_event_source_and_install_action_checks(
    conn: sqlite3.Connection, table: str, column: str, value: str, is_allowed: bool
) -> None:
    _write_with_value(conn, table, column, value, is_allowed=is_allowed)


@pytest.mark.parametrize(
    ("table", "column", "value", "is_allowed"),
    (
        ("tel_invocation", "kind", "agent", True),
        ("tel_invocation", "kind", "user", True),
        ("tel_invocation", "kind", "nested", True),
        ("tel_invocation", "kind", "inferred", True),
        ("tel_invocation", "kind", "main", False),
        ("tel_invocation", "quality", "full", True),
        ("tel_invocation", "quality", "degraded", True),
        ("tel_invocation", "quality", "hook_only", True),
        ("tel_invocation", "quality", "otel_only", True),
        ("tel_invocation", "quality", "partial", False),
        ("tel_rollup_run", "status", "running", True),
        ("tel_rollup_run", "status", "ok", True),
        ("tel_rollup_run", "status", "failed", True),
        ("tel_rollup_run", "status", "done", False),
    ),
)
def test_invocation_kind_quality_and_rollup_status_checks(
    conn: sqlite3.Connection, table: str, column: str, value: str, is_allowed: bool
) -> None:
    _write_with_value(conn, table, column, value, is_allowed=is_allowed)


@pytest.mark.parametrize("table", BATCH_CHILD_TABLES)
def test_event_and_api_request_batch_id_foreign_keys(conn: sqlite3.Connection, table: str) -> None:
    assert _foreign_keys(conn, table) == [("batch_id", "tel_batch", "id")]
    orphan = {**BASE_ROWS[table], "batch_id": "no-such-batch"}
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
        _insert(conn, table, orphan)
    assert _count_where_id(conn, table, orphan["id"]) == 0
    _insert(conn, "tel_batch", PARENT_BATCH)
    _insert(conn, table, {**orphan, "batch_id": PARENT_BATCH_ID})
    assert _count_where_id(conn, table, orphan["id"]) == 1


@pytest.mark.parametrize("table", tuple(t for t in TABLES if t not in BATCH_CHILD_TABLES))
def test_the_other_nine_tel_tables_declare_no_foreign_keys(
    conn: sqlite3.Connection, table: str
) -> None:
    assert _foreign_keys(conn, table) == []
