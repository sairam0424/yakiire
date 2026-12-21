"""S05 pipeline M1, unit U12: `TelemetryStore.ingest` over real decoded bodies.

The bodies come from the real decoder (`otlp.decode_logs`, `wrap_envelopes`) so a store and a
decoder that drift apart fail together. Rows are read back with plain SQL. No conftest and no guard
module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.otlp_fixtures import (
    PSEUDONYM_KEY,
    T2_RECORD_USER_ID,
    T2_SCOPE,
    USER_REF,
    body_of,
    log_record,
    t2_body,
)
from tests.telemetry.pipeline.store_support import make_record
from yakiire.core.clock import FixedClock
from yakiire.telemetry import otlp
from yakiire.telemetry.otlp_wrap import wrap_envelopes
from yakiire.telemetry.pipeline_types import (
    CHANNELS,
    DecodeResult,
    LogRecord,
    with_extra_rejected,
)
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store import TelemetryStore, open_store

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
JSON_TYPE = "application/json"
NOW_MS = 1795687203000
RECEIVE_MS = 1795687203456
TABLES = ("tel_event", "tel_api_request", "tel_session", "tel_user_alias")
RESOURCE_CC = [("service.name", "claude-code"), ("service.version", "2.1.332")]
RESOURCE_DESKTOP = [("service.name", "claude-code-desktop"), ("service.version", "2.2.0")]
RESOURCE_OTHER = [("service.name", "some-other-agent")]


def encode(body: Mapping[str, object]) -> bytes:
    return json.dumps(body).encode("utf-8")


def decode(body: Mapping[str, object]) -> DecodeResult:
    return otlp.decode_logs(encode(body), JSON_TYPE, None, receive_ms=RECEIVE_MS)


def decode_hook(envelopes: Sequence[Mapping[str, object]]) -> DecodeResult:
    return otlp.decode_logs(wrap_envelopes(envelopes), JSON_TYPE, None, receive_ms=RECEIVE_MS)


def result_of(*records: LogRecord) -> DecodeResult:
    return DecodeResult(
        records=list(records),
        rejected={},
        ignored=0,
        attrs_dropped=0,
        unknown_events={},
        bytes_in=1,
    )


def otel_body(
    resource: Sequence[tuple[str, object]],
    session: str,
    sequence: int,
    second: int,
    extra: Sequence[tuple[str, object]] = (),
) -> dict[str, object]:
    """One `skill_activated` record of `session` at 10:00:<second> with the given extras."""
    attrs: list[tuple[str, object]] = [
        ("session.id", session),
        ("event.sequence", sequence),
        ("skill.name", "alpha"),
        ("invocation_trigger", "user-slash"),
        *extra,
    ]
    record = log_record("skill_activated", attrs, ts_iso=f"2026-11-26T10:00:{second:02d}.000Z")
    return dict(body_of(resource, T2_SCOPE, [record]))


def envelope(event: str, stamp: str, agent: str, suffix: str, **extra: object) -> dict[str, object]:
    """A hook envelope of session S3 (user ur-3, team-a) with a ULID shaped envelope id."""
    return {
        "schema": 1,
        "envelope_id": f"01HZX3K8Q1V5N7M2R4T6W8Y0A{suffix}",
        "emitted_at": stamp,
        "agent": agent,
        "event": event,
        "session_id": "S3",
        "user_ref": "ur-3",
        "team": "team-a",
        "is_eval": False,
        **extra,
    }


def key_of(raw: str) -> str:
    return pseudonymize(raw, PSEUDONYM_KEY)


def new_store(conn: sqlite3.Connection) -> TelemetryStore:
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(NOW_MS))


def count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"])


def content(conn: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    """Every row of a table without its generated ids, sorted, so two stores compare equal."""
    rows = [
        {key: value for key, value in dict(row).items() if key not in {"id", "batch_id"}}
        for row in conn.execute(f"SELECT * FROM {table}")
    ]
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True, default=str))


def aliases(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT alias_key, user_key FROM tel_user_alias").fetchall()
    return {row["alias_key"]: row["user_key"] for row in rows}


def session_rows(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return content(conn, "tel_session")


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    opened = open_store(":memory:")
    try:
        yield opened
    finally:
        opened.close()


def test_t2_body_gives_the_expected_rows(conn: sqlite3.Connection) -> None:
    summary = new_store(conn).ingest(decode(t2_body()), channel="otlp-logs")
    assert (summary.records_total, summary.accepted, summary.duplicate) == (3, 3, 0)
    assert (summary.rejected, summary.attrs_dropped, summary.sessions) == (0, 6, ("S1",))

    events = conn.execute("SELECT * FROM tel_event ORDER BY seq").fetchall()
    assert [(e["event_name"], e["seq"], e["source"], e["session_id"]) for e in events] == [
        ("skill_activated", 0, "otel", "S1"),
        ("user_prompt", 2, "otel", "S1"),
    ]
    assert json.loads(events[0]["attrs_json"]) == {
        "invocation_trigger": "user-slash",
        "skill.name": "alpha",
        "skill.source": "projectSettings",
    }
    assert json.loads(events[1]["attrs_json"]) == {
        "command_name": "alpha",
        "command_source": "custom",
        "prompt_length": 20,
    }
    assert {e["batch_id"] for e in events} == {summary.batch_id}

    api = conn.execute("SELECT * FROM tel_api_request").fetchall()
    assert len(api) == 1
    assert (api[0]["request_key"], api[0]["model"], api[0]["cost_usd_micros"]) == (
        "req-1",
        "claude-haiku-5-5",
        221,
    )
    assert (api[0]["input_tokens"], api[0]["output_tokens"], api[0]["seq"]) == (4, 66, 1)
    assert (api[0]["query_source"], api[0]["tag_skill"]) == ("sdk", "alpha")

    sessions = conn.execute("SELECT * FROM tel_session").fetchall()
    assert len(sessions) == 1
    assert (sessions[0]["agent"], sessions[0]["agent_version"]) == ("claude-code", "2.1.332")
    assert (sessions[0]["has_otel"], sessions[0]["has_hook"]) == (1, 0)
    assert (sessions[0]["user_key"], sessions[0]["user_key_rank"]) == (key_of(USER_REF), 1)
    assert (sessions[0]["started_at"], sessions[0]["last_event_at"]) == (
        "2026-11-26T10:00:00.000Z",
        "2026-11-26T10:00:02.000Z",
    )

    batch = conn.execute("SELECT * FROM tel_batch").fetchall()
    assert len(batch) == 1
    assert batch[0]["id"] == summary.batch_id
    assert (batch[0]["channel"], batch[0]["records_total"]) == ("otlp-logs", 3)
    assert (batch[0]["records_accepted"], batch[0]["records_duplicate"]) == (3, 0)
    assert (batch[0]["records_rejected"], batch[0]["attrs_dropped"]) == (0, 6)


def test_t2_body_aliases_the_rank_3_pseudonym_to_the_rank_1_key(conn: sqlite3.Connection) -> None:
    new_store(conn).ingest(decode(t2_body()), channel="otlp-logs")
    assert aliases(conn) == {key_of(T2_RECORD_USER_ID): key_of(USER_REF)}


def test_model_first_comes_from_the_first_api_request_of_the_session(
    conn: sqlite3.Connection,
) -> None:
    new_store(conn).ingest(decode(t2_body()), channel="otlp-logs")
    assert conn.execute("SELECT model_first FROM tel_session").fetchone()[0] == "claude-haiku-5-5"


def test_replaying_the_body_gives_accepted_0_duplicate_3_and_unchanged_row_counts(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    result = decode(t2_body())
    store.ingest(result, channel="otlp-logs")
    before = {table: content(conn, table) for table in TABLES}
    second = store.ingest(result, channel="otlp-logs")
    assert (second.accepted, second.duplicate, second.records_total) == (0, 3, 3)
    assert {table: content(conn, table) for table in TABLES} == before
    assert count(conn, "tel_batch") == 2
    row = conn.execute("SELECT * FROM tel_batch WHERE id = ?", (second.batch_id,)).fetchone()
    assert (row["records_accepted"], row["records_duplicate"]) == (0, 3)


@SETTINGS
@given(replays=st.integers(min_value=1, max_value=5))
def test_n_replays_equal_one(replays: int) -> None:
    once, many = open_store(":memory:"), open_store(":memory:")
    try:
        result = decode(t2_body())
        new_store(once).ingest(result, channel="otlp-logs")
        store = new_store(many)
        summaries = [store.ingest(result, channel="otlp-logs") for _ in range(replays)]
        assert [s.accepted for s in summaries] == [3] + [0] * (replays - 1)
        assert [s.duplicate for s in summaries] == [0] + [3] * (replays - 1)
        for table in TABLES:
            assert content(many, table) == content(once, table)
        assert count(many, "tel_batch") == replays
    finally:
        once.close()
        many.close()


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_agent_map_desktop_other_and_hook_only_sessions_independent_of_arrival_order(
    order: tuple[int, int],
) -> None:
    desktop = decode(otel_body(RESOURCE_DESKTOP, "S2", 0, 0))
    other = decode(otel_body(RESOURCE_OTHER, "S2", 1, 5))
    assert [r.agent for r in [*desktop.records, *other.records]] == ["claude-code", "unknown"]
    started = decode_hook([envelope("session.started", "2026-11-26T10:00:01.000Z", "codex", "1")])
    ended = decode_hook(
        [envelope("session.ended", "2026-11-26T10:00:09.000Z", "claude-code", "2", reason="clear")]
    )
    ordered_s2 = [[desktop, other][i] for i in order]
    ordered_s3 = [[started, ended][i] for i in order]
    reference = open_store(":memory:")
    shuffled = open_store(":memory:")
    try:
        for result in [desktop, other, started, ended]:
            new_store(reference).ingest(result, channel="otlp-logs")
        for result in ordered_s2 + ordered_s3:
            new_store(shuffled).ingest(result, channel="otlp-logs")
        assert session_rows(shuffled) == session_rows(reference)
        by_session = {row["session_id"]: row for row in session_rows(shuffled)}
        s2, s3 = by_session["S2"], by_session["S3"]
        assert (s2["agent"], s2["agent_version"]) == ("claude-code", "2.2.0")
        assert (s2["started_at"], s2["last_event_at"]) == (
            "2026-11-26T10:00:00.000Z",
            "2026-11-26T10:00:05.000Z",
        )
        assert (s3["agent"], s3["has_hook"], s3["has_otel"]) == ("claude-code", 1, 0)
        assert (s3["ended_at"], s3["end_reason"]) == ("2026-11-26T10:00:09.000Z", "clear")
        assert (s3["user_key"], s3["user_key_rank"]) == (key_of("ur-3"), 1)
        assert s3["team_key"] == "team-a"
    finally:
        reference.close()
        shuffled.close()


def test_session_ended_hook_record_sets_ended_at_and_end_reason(conn: sqlite3.Connection) -> None:
    ended = decode_hook(
        [envelope("session.ended", "2026-11-26T10:00:09.000Z", "claude-code", "2", reason="clear")]
    )
    new_store(conn).ingest(ended, channel="spool")
    row = conn.execute("SELECT ended_at, end_reason, has_hook FROM tel_session").fetchone()
    assert (row["ended_at"], row["end_reason"], row["has_hook"]) == (
        "2026-11-26T10:00:09.000Z",
        "clear",
        1,
    )


def test_t2_alias_body_with_only_user_id_adds_the_alias_and_keeps_rank_1(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    store.ingest(decode(t2_body()), channel="otlp-logs")
    only_user_id = otel_body(RESOURCE_CC, "S1", 7, 7, [("user.id", "u-9")])
    store.ingest(decode(only_user_id), channel="otlp-logs")
    session = conn.execute("SELECT user_key, user_key_rank FROM tel_session").fetchone()
    assert (session["user_key"], session["user_key_rank"]) == (key_of(USER_REF), 1)
    assert aliases(conn) == {
        key_of(T2_RECORD_USER_ID): key_of(USER_REF),
        key_of("u-9"): key_of(USER_REF),
    }


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_rank_3_body_then_rank_1_body_aliases_the_old_key_in_both_orders(
    conn: sqlite3.Connection, order: tuple[int, int]
) -> None:
    rank_3 = decode(otel_body(RESOURCE_CC, "S5", 0, 0, [("user.id", "u-9")]))
    rank_1 = decode(otel_body([*RESOURCE_CC, ("enduser.id", USER_REF)], "S5", 1, 1))
    store = new_store(conn)
    for index in order:
        store.ingest([rank_3, rank_1][index], channel="otlp-logs")
    session = conn.execute("SELECT user_key, user_key_rank FROM tel_session").fetchone()
    assert (session["user_key"], session["user_key_rank"]) == (key_of(USER_REF), 1)
    assert aliases(conn) == {key_of("u-9"): key_of(USER_REF)}


def test_rejected_records_are_counted_and_the_rest_stored(conn: sqlite3.Connection) -> None:
    result = with_extra_rejected(decode(t2_body()), {"bad_a": 2, "bad_b": 1})
    summary = new_store(conn).ingest(result, channel="otlp-logs")
    assert (summary.records_total, summary.accepted, summary.rejected) == (6, 3, 3)
    assert count(conn, "tel_event") + count(conn, "tel_api_request") == 3
    row = conn.execute("SELECT * FROM tel_batch").fetchone()
    assert (row["records_total"], row["records_rejected"]) == (6, 3)
    assert json.loads(row["reject_reasons_json"]) == {"bad_a": 2, "bad_b": 1}
    assert json.loads(row["unknown_events_json"]) == {}


def test_unknown_events_json_is_capped_at_64_names_and_records_total_includes_them(
    conn: sqlite3.Connection,
) -> None:
    names = [f"event_{index:03d}" for index in range(100)]
    result = DecodeResult(
        records=[],
        rejected={},
        ignored=100,
        attrs_dropped=0,
        unknown_events={name: 1 for name in names},
        bytes_in=10,
    )
    summary = new_store(conn).ingest(result, channel="otlp-logs")
    assert (summary.records_total, summary.accepted, summary.sessions) == (100, 0, ())
    row = conn.execute("SELECT records_total, unknown_events_json FROM tel_batch").fetchone()
    stored = json.loads(row["unknown_events_json"])
    assert row["records_total"] == 100
    assert sorted(stored) == names[:64]
    assert count(conn, "tel_event") == 0
    assert count(conn, "tel_session") == 0


def test_batch_row_records_bytes_and_content_type(conn: sqlite3.Connection) -> None:
    raw = encode(t2_body())
    result = otlp.decode_logs(raw, "application/json; charset=utf-8", None, receive_ms=RECEIVE_MS)
    new_store(conn).ingest(result, channel="adapter")
    row = conn.execute("SELECT channel, bytes, content_type FROM tel_batch").fetchone()
    assert (row["channel"], row["bytes"], row["content_type"]) == ("adapter", len(raw), JSON_TYPE)


def test_a_result_without_a_content_type_stores_null(conn: sqlite3.Connection) -> None:
    new_store(conn).ingest(result_of(), channel="replay")
    row = conn.execute("SELECT bytes, content_type, records_total FROM tel_batch").fetchone()
    assert (row["bytes"], row["content_type"], row["records_total"]) == (1, None, 0)


def test_failure_midway_rolls_back_every_row_including_the_batch(conn: sqlite3.Connection) -> None:
    store = new_store(conn)
    good = decode(t2_body()).records
    broken = make_record(session_id="S-bad", agent=cast(str, None))
    with pytest.raises(sqlite3.IntegrityError):
        store.ingest(result_of(*good, broken), channel="otlp-logs")
    assert not conn.in_transaction
    for table in ("tel_batch", *TABLES):
        assert count(conn, table) == 0
    summary = store.ingest(decode(t2_body()), channel="otlp-logs")
    assert summary.accepted == 3
    assert count(conn, "tel_batch") == 1


@pytest.mark.parametrize("channel", ["bogus", "", "OTLP-LOGS", "otlp-traces"])
def test_channel_outside_the_check_list_is_value_error_and_writes_nothing(
    conn: sqlite3.Connection, channel: str
) -> None:
    with pytest.raises(ValueError, match="channel must be one of"):
        new_store(conn).ingest(decode(t2_body()), channel=channel)
    assert not conn.in_transaction
    for table in ("tel_batch", *TABLES):
        assert count(conn, table) == 0


@pytest.mark.parametrize("channel", CHANNELS)
def test_every_listed_channel_is_stored_as_given(conn: sqlite3.Connection, channel: str) -> None:
    new_store(conn).ingest(result_of(), channel=channel)
    assert conn.execute("SELECT channel FROM tel_batch").fetchone()[0] == channel


def test_api_error_goes_to_tel_event_not_to_the_api_request_table(
    conn: sqlite3.Connection,
) -> None:
    record = make_record(
        source="otel",
        event_name="api_error",
        session_id="S7",
        attrs=MappingProxyType({"model": "claude-haiku-5-5", "query_source": "sdk"}),
    )
    summary = new_store(conn).ingest(result_of(record), channel="otlp-logs")
    assert summary.accepted == 1
    assert count(conn, "tel_api_request") == 0
    assert conn.execute("SELECT event_name FROM tel_event").fetchone()[0] == "api_error"


def test_a_short_pseudonym_key_is_refused_before_any_write(conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="key must hold at least"):
        TelemetryStore(conn, pseudonym_key=b"short", clock=FixedClock(NOW_MS))
    assert count(conn, "tel_batch") == 0


def test_raw_user_ids_are_never_stored(tmp_path: Path) -> None:
    db_file = tmp_path / "home" / "yakiire.db"
    opened = open_store(db_file)
    raw_ids = [USER_REF, "u-9", "ur-3", T2_RECORD_USER_ID]
    try:
        store = new_store(opened)
        store.ingest(decode(t2_body()), channel="otlp-logs")
        store.ingest(
            decode(otel_body(RESOURCE_CC, "S1", 7, 7, [("user.id", "u-9")])), channel="otlp-logs"
        )
        store.ingest(
            decode_hook([envelope("session.started", "2026-11-26T10:00:01.000Z", "codex", "1")]),
            channel="spool",
        )
        for raw in raw_ids:  # the scan below is not vacuous: each id was seen and pseudonymized
            pseudonym = key_of(raw)
            as_alias = opened.execute(
                "SELECT count(*) FROM tel_user_alias WHERE alias_key = ? OR user_key = ?",
                (pseudonym, pseudonym),
            ).fetchone()[0]
            as_session = opened.execute(
                "SELECT count(*) FROM tel_session WHERE user_key = ?", (pseudonym,)
            ).fetchone()[0]
            assert as_alias + as_session >= 1
        tables = [r[0] for r in opened.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            for row in opened.execute(f"SELECT * FROM {table}"):
                for cell in row:
                    if isinstance(cell, str):
                        assert not any(raw in cell for raw in raw_ids)
        files = [db_file, Path(f"{db_file}-wal"), Path(f"{db_file}-shm")]
        for blob in (path.read_bytes() for path in files if path.exists()):
            assert not any(raw.encode("utf-8") in blob for raw in raw_ids)
    finally:
        opened.close()
    assert not any(raw.encode("utf-8") in db_file.read_bytes() for raw in raw_ids)
