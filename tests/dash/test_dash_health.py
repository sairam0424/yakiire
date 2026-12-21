"""S05 pipeline M3, unit U4: the health read model `dash.health` and its API payload.

Rows are written by plain SQL into the tables the health reads; every expected value is worked out
by hand from those rows.
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from tests.dash import support
from tests.telemetry.pipeline.measure_support import BUILT_AT, T5_AGENT, insert_invocation
from yakiire.dash.api import API_SCHEMA, health_payload, healthz_payload
from yakiire.dash.health import Health, read_health
from yakiire.telemetry.store import open_store, open_store_readonly

NOW = "2026-11-26T12:00:00.000Z"
HEALTH_KEYS = {
    "ingest_lag_seconds",
    "batches",
    "records_accepted",
    "records_duplicate",
    "records_rejected",
    "attrs_dropped_total",
    "unattributed",
    "coverage",
    "last_rollup",
    "newest_window_end",
}


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    writer = open_store(tmp_path / "health.db")
    try:
        yield writer
    finally:
        writer.close()


def _batch(
    db: sqlite3.Connection,
    batch_id: str,
    received_at: str,
    *,
    accepted: int = 0,
    duplicate: int = 0,
    rejected: int = 0,
    dropped: int = 0,
) -> None:
    db.execute(
        "INSERT INTO tel_batch (id, received_at, channel, records_accepted, records_duplicate,"
        " records_rejected, attrs_dropped) VALUES (?, ?, 'spool', ?, ?, ?, ?)",
        (batch_id, received_at, accepted, duplicate, rejected, dropped),
    )
    db.commit()


def _session(
    db: sqlite3.Connection,
    session_id: str,
    agent: str,
    version: str | None,
    *,
    is_eval: int = 0,
) -> None:
    started = "2026-11-20T10:00:00.000Z"
    db.execute(
        "INSERT INTO tel_session (id, session_id, user_key, agent, agent_version, started_at,"
        " last_event_at, is_eval) VALUES (?, ?, 'U1', ?, ?, ?, ?, ?)",
        (f"id-{session_id}", session_id, agent, version, started, started, is_eval),
    )
    db.commit()


def _rollup(
    db: sqlite3.Connection,
    run_id: str,
    started_at: str,
    status: str,
    *,
    finished_at: str | None,
    built: int,
    error: str | None = None,
) -> None:
    db.execute(
        "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts, sessions_built,"
        " status, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, started_at, finished_at, started_at, started_at, built, status, error),
    )
    db.commit()


def _window(db: sqlite3.Connection, window_end: str, days: int) -> None:
    db.execute(
        "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, agent, team,"
        " measures_json, quality, built_at) VALUES (?, ?, ?, 'alpha', '*', '*', '{}', 'full', ?)",
        (f"w-{window_end}-{days}", window_end, days, BUILT_AT),
    )
    db.commit()


def _redacted(db: sqlite3.Connection, key: str, name: str, *, redacted: int, is_eval: int) -> None:
    insert_invocation(
        db,
        key,
        skill_key=name,
        user_key="U1",
        session_id="S1",
        day="2026-11-20",
        name_redacted=redacted,
        is_eval=is_eval,
    )


def test_an_empty_database_gives_zeros_and_none(conn: sqlite3.Connection) -> None:
    payload = read_health(conn, now=NOW).as_payload()
    assert payload == {
        "ingest_lag_seconds": None,
        "batches": 0,
        "records_accepted": 0,
        "records_duplicate": 0,
        "records_rejected": 0,
        "attrs_dropped_total": 0,
        "unattributed": {"custom_skill": 0, "third-party": 0},
        "coverage": [],
        "last_rollup": None,
        "newest_window_end": None,
    }


def test_the_ingest_lag_is_measured_from_the_newest_batch(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", "2026-11-26T11:00:00.000Z")
    _batch(conn, "b3", "2026-11-26T11:59:00.000Z")
    _batch(conn, "b2", "2026-11-26T11:30:00.000Z")
    assert read_health(conn, now=NOW).ingest_lag_seconds == 60.0


def test_the_ingest_lag_keeps_the_milliseconds(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", "2026-11-26T11:59:59.500Z")
    assert read_health(conn, now=NOW).ingest_lag_seconds == 0.5


def test_the_ingest_lag_is_floored_at_zero(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", "2026-11-26T13:00:00.000Z")
    assert read_health(conn, now=NOW).ingest_lag_seconds == 0.0


@pytest.mark.parametrize("now", ["", "yesterday", "2026-11-26", "2026-02-30T00:00:00Z"])
def test_a_bad_now_is_a_value_error(conn: sqlite3.Connection, now: str) -> None:
    with pytest.raises(ValueError):
        read_health(conn, now=now)
    _batch(conn, "b1", "2026-11-26T11:00:00.000Z")
    with pytest.raises(ValueError):
        health_payload(conn, now=now)


def test_the_record_totals_are_sums_over_every_batch(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", "2026-11-26T10:00:00.000Z", accepted=5, duplicate=1, rejected=2, dropped=3)
    _batch(conn, "b2", "2026-11-26T11:00:00.000Z", accepted=7, duplicate=0, rejected=1, dropped=4)
    health = read_health(conn, now=NOW)
    assert health.batches == 2
    assert health.records_accepted == 12
    assert health.records_duplicate == 1
    assert health.records_rejected == 3
    assert health.attrs_dropped_total == 7


def test_unattributed_counts_redacted_names_without_eval_rows(conn: sqlite3.Connection) -> None:
    _redacted(conn, "r1", "custom_skill", redacted=1, is_eval=0)
    _redacted(conn, "r2", "custom_skill", redacted=1, is_eval=0)
    _redacted(conn, "r3", "third-party", redacted=1, is_eval=0)
    _redacted(conn, "r4", "custom_skill", redacted=1, is_eval=1)
    _redacted(conn, "r5", "third-party", redacted=1, is_eval=1)
    _redacted(conn, "r6", "custom_skill", redacted=0, is_eval=0)
    _redacted(conn, "r7", "alpha", redacted=0, is_eval=0)
    assert read_health(conn, now=NOW).as_payload()["unattributed"] == {
        "custom_skill": 2,
        "third-party": 1,
    }


def test_coverage_counts_sessions_by_agent_and_version_in_order(conn: sqlite3.Connection) -> None:
    _session(conn, "s1", "codex", None)
    _session(conn, "s2", "claude-code", "2.0")
    _session(conn, "s3", "claude-code", "1.0")
    _session(conn, "s4", "claude-code", "1.0")
    _session(conn, "s5", "claude-code", None)
    _session(conn, "s6", "codex", None)
    _session(conn, "s7", "codex", None)
    _session(conn, "s8", "claude-code", "1.0", is_eval=1)
    assert read_health(conn, now=NOW).as_payload()["coverage"] == [
        {"agent": "claude-code", "agent_version": None, "sessions": 1},
        {"agent": "claude-code", "agent_version": "1.0", "sessions": 2},
        {"agent": "claude-code", "agent_version": "2.0", "sessions": 1},
        {"agent": "codex", "agent_version": None, "sessions": 3},
    ]


def test_the_last_rollup_is_the_newest_by_start_and_hides_its_error(
    conn: sqlite3.Connection,
) -> None:
    _rollup(
        conn,
        "r2",
        "2026-11-26T11:55:00.000Z",
        "failed",
        finished_at="2026-11-26T11:55:05.000Z",
        built=0,
        error="/home/secret/path: boom",
    )
    _rollup(
        conn,
        "r1",
        "2026-11-26T10:00:00.000Z",
        "ok",
        finished_at="2026-11-26T10:01:00.000Z",
        built=4,
    )
    _rollup(
        conn,
        "r0",
        "2026-11-25T10:00:00.000Z",
        "ok",
        finished_at="2026-11-25T10:01:00.000Z",
        built=9,
    )
    payload = health_payload(conn, now=NOW)
    assert payload["last_rollup"] == {
        "status": "failed",
        "started_at": "2026-11-26T11:55:00.000Z",
        "finished_at": "2026-11-26T11:55:05.000Z",
        "sessions_built": 0,
    }
    text = json.dumps(payload)
    assert "secret" not in text
    assert "boom" not in text
    assert "error" not in text


def test_a_running_rollup_has_no_finish_time(conn: sqlite3.Connection) -> None:
    _rollup(conn, "r1", "2026-11-26T11:55:00.000Z", "running", finished_at=None, built=0)
    last = cast("dict[str, object]", read_health(conn, now=NOW).as_payload()["last_rollup"])
    assert (last["status"], last["finished_at"]) == ("running", None)


def test_the_newest_window_end_is_the_newest_28_day_one(conn: sqlite3.Connection) -> None:
    _window(conn, "2026-11-20", 28)
    _window(conn, "2026-11-26", 28)
    _window(conn, "2026-11-27", 7)
    assert read_health(conn, now=NOW).newest_window_end == "2026-11-26"


def test_the_t5_database_through_a_read_only_connection(tmp_path: Path) -> None:
    path, writer = support.make_db(tmp_path)
    writer.close()
    reader = open_store_readonly(path)
    try:
        payload = health_payload(reader, now=NOW)
    finally:
        reader.close()
    assert payload["schema"] == API_SCHEMA
    assert payload["newest_window_end"] == "2026-11-26"
    assert payload["batches"] == 0
    assert payload["ingest_lag_seconds"] is None
    assert payload["unattributed"] == {"custom_skill": 0, "third-party": 0}
    assert payload["coverage"] == [{"agent": T5_AGENT, "agent_version": None, "sessions": 6}]


def test_the_payload_adds_only_the_schema_and_is_json_safe(conn: sqlite3.Connection) -> None:
    _batch(conn, "b1", "2026-11-26T11:00:00.000Z", accepted=1)
    payload = health_payload(conn, now=NOW)
    assert set(payload) == HEALTH_KEYS | {"schema"}
    assert payload["schema"] == 1
    json.dumps(payload, allow_nan=False)


def test_health_is_frozen_and_its_payload_is_a_copy(conn: sqlite3.Connection) -> None:
    health = read_health(conn, now=NOW)
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast("Any", health).batches = 5
    with pytest.raises(TypeError):
        cast("dict[str, int]", health.unattributed)["custom_skill"] = 9
    payload = health.as_payload()
    cast("dict[str, int]", payload["unattributed"])["custom_skill"] = 9
    assert health.unattributed["custom_skill"] == 0
    assert isinstance(health, Health)


def test_healthz_is_ok() -> None:
    assert healthz_payload() == {"ok": True}
