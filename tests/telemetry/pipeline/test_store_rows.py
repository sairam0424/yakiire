"""S05 pipeline M1, unit U11: the key rules, the row mapping and the writer privacy guard.

Every expected value is typed by hand from the frozen contract (rule 3 for the keys, the unit text
for the columns), never computed by the code under test. The one hash below is built from the five
inputs of the contract with hashlib, not with the writer. Real in-memory databases, no mocks. No
guard module is imported.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from typing import Any

import pytest

from tests.telemetry.pipeline.store_support import (
    BATCH,
    TS,
    add_batch,
    make_record,
    memory_db,
)
from yakiire.telemetry import privacy, store_rows
from yakiire.telemetry.pipeline_types import LogRecord, PrivacyViolation

EVENT_SQL = "SELECT * FROM tel_event"
API_SQL = "SELECT * FROM tel_api_request"
SEPARATOR = "\x1f"


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    with closing(memory_db()) as connection:
        add_batch(connection)
        yield connection


def _rows(conn: sqlite3.Connection, sql: str) -> list[dict[str, Any]]:
    cursor = conn.execute(sql)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, tuple(row), strict=True)) for row in cursor.fetchall()]


def _hook(**overrides: Any) -> LogRecord:
    return make_record(source="hook", **overrides)


def _otel(**overrides: Any) -> LogRecord:
    fields: dict[str, Any] = {"source": "otel", "event_name": "user_prompt", **overrides}
    return make_record(**fields)


def _generic(session: str, event: str, ts: str, seq: str, prompt: str) -> str:
    joined = SEPARATOR.join((session, event, ts, seq, prompt))
    return "s:" + hashlib.sha256(joined.encode("utf-8")).hexdigest()


# --- dedupe_key ---------------------------------------------------------------------------------


def test_dedupe_key_shapes_for_hook_tool_and_generic_rows() -> None:
    hook_tool = _hook(event_name="tool.called", tool_use_id="tu-1", attrs={"envelope_id": "e-1"})
    assert store_rows.dedupe_key(hook_tool) == "t:tool.called:tu-1"
    hook_plain = _hook(attrs={"envelope_id": "e-9"})
    assert store_rows.dedupe_key(hook_plain) == "h:e-9"
    result = _otel(event_name="tool_result", tool_use_id="toolu_01")
    assert store_rows.dedupe_key(result) == "t:tool_result:toolu_01"
    decision = _otel(event_name="tool_decision", tool_use_id="toolu_02")
    assert store_rows.dedupe_key(decision) == "t:tool_decision:toolu_02"
    prompt = _otel(seq=3, prompt_id="p1")
    assert store_rows.dedupe_key(prompt) == _generic("S1", "user_prompt", TS, "3", "p1")


def test_a_row_without_a_tool_use_id_takes_the_generic_key() -> None:
    result = _otel(event_name="tool_result", tool_use_id=None, seq=2)
    assert store_rows.dedupe_key(result) == _generic("S1", "tool_result", TS, "2", "")
    # only tool_result and tool_decision are identified by the tool use id on the OTel side
    api = _otel(event_name="api_request", tool_use_id="toolu_03", seq=2)
    assert store_rows.dedupe_key(api) == _generic("S1", "api_request", TS, "2", "")
    # a hook row without an envelope id has nothing better than the content key
    hook = _hook(attrs={})
    assert store_rows.dedupe_key(hook) == _generic("S1", "session.started", TS, "", "")


def test_the_generic_key_changes_with_each_of_its_five_inputs() -> None:
    base = _otel(seq=1, prompt_id="p1")
    variants = [
        base,
        _otel(seq=1, prompt_id="p1", session_id="S2"),
        _otel(seq=1, prompt_id="p1", event_name="tool_decision"),
        _otel(seq=1, prompt_id="p1", ts="2026-11-26T10:00:00.001Z"),
        _otel(seq=2, prompt_id="p1"),
        _otel(seq=1, prompt_id="p2"),
    ]
    keys = {store_rows.dedupe_key(rec) for rec in variants}
    assert len(keys) == 6
    for key in keys:
        assert key.startswith("s:")
        assert len(key) == 2 + 64


def test_seq_0_and_seq_none_give_different_keys() -> None:
    zero = store_rows.dedupe_key(_otel(seq=0))
    absent = store_rows.dedupe_key(_otel(seq=None))
    assert zero != absent
    assert zero == _generic("S1", "user_prompt", TS, "0", "")
    assert absent == _generic("S1", "user_prompt", TS, "", "")


def test_prompt_id_none_and_empty_differ_only_by_design() -> None:
    none_key = store_rows.dedupe_key(_otel(prompt_id=None))
    assert none_key == store_rows.dedupe_key(_otel(prompt_id=""))
    assert none_key != store_rows.dedupe_key(_otel(prompt_id="p1"))


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ({"session_id": "a", "event_name": "bc"}, {"session_id": "ab", "event_name": "c"}),
        ({"ts": "x", "prompt_id": "yz"}, {"ts": "xy", "prompt_id": "z"}),
    ],
)
def test_the_separator_keeps_neighbouring_fields_apart(
    left: dict[str, str], right: dict[str, str]
) -> None:
    assert store_rows.dedupe_key(_otel(**left)) != store_rows.dedupe_key(_otel(**right))


# --- request_key --------------------------------------------------------------------------------


def test_request_key_prefers_request_id_then_client_request_id_then_generic() -> None:
    both = _otel(
        event_name="api_request", request_id="req-1", attrs={"client_request_id": "creq-1"}
    )
    assert store_rows.request_key(both) == "req-1"
    client = _otel(event_name="api_request", attrs={"client_request_id": "creq-1"})
    assert store_rows.request_key(client) == "creq-1"
    bad_client = _otel(event_name="api_request", seq=4, attrs={"client_request_id": "has space"})
    assert store_rows.request_key(bad_client) == _generic("S1", "api_request", TS, "4", "")
    nothing = _otel(event_name="api_request", seq=4)
    assert store_rows.request_key(nothing) == store_rows.dedupe_key(nothing)


def test_a_client_request_id_longer_than_128_characters_is_not_a_key() -> None:
    too_long = _otel(event_name="api_request", attrs={"client_request_id": "c" * 129})
    assert store_rows.request_key(too_long).startswith("s:")
    longest = _otel(event_name="api_request", attrs={"client_request_id": "c" * 128})
    assert store_rows.request_key(longest) == "c" * 128


# --- event rows ---------------------------------------------------------------------------------


def test_attrs_json_is_sorted_compact_and_drops_promoted_keys(conn: sqlite3.Connection) -> None:
    prompt = _otel(
        seq=1,
        prompt_id="p1",
        attrs={"prompt_length": 12, "command_source": "user", "command_name": "loop"},
    )
    outcome = store_rows.insert_event(conn, new_id="e1", batch_id=BATCH, received_at=TS, rec=prompt)
    assert outcome == "inserted"
    result = _otel(
        event_name="tool_result",
        seq=2,
        tool_use_id="toolu_01",
        request_id="req-1",
        agent_id="ag-1",
        parent_agent_id="ag-0",
        attrs={
            "tool_use_id": "toolu_01",
            "request_id": "req-1",
            "agent_id": "ag-1",
            "parent_agent_id": "ag-0",
            "tool_name": "Read",
            "success": True,
        },
    )
    store_rows.insert_event(conn, new_id="e2", batch_id=BATCH, received_at=TS, rec=result)
    stored = {row["id"]: row for row in _rows(conn, EVENT_SQL)}
    assert stored["e1"]["attrs_json"] == (
        '{"command_name":"loop","command_source":"user","prompt_length":12}'
    )
    assert stored["e2"]["attrs_json"] == '{"success":true,"tool_name":"Read"}'
    assert stored["e2"]["tool_use_id"] == "toolu_01"
    assert stored["e2"]["request_id"] == "req-1"
    assert stored["e2"]["agent_id"] == "ag-1"
    assert stored["e2"]["parent_agent_id"] == "ag-0"


def test_attrs_json_is_ascii_and_keeps_skill_name_and_envelope_id(
    conn: sqlite3.Connection,
) -> None:
    skill = _otel(
        event_name="skill_activated",
        skill_key="alpha",
        attrs={"skill.name": "alpha", "skill.source": "caf\u00e9"},
    )
    store_rows.insert_event(conn, new_id="e1", batch_id=BATCH, received_at=TS, rec=skill)
    hook = _hook(session_id="S2", attrs={"envelope_id": "e-1", "skill": "alpha"})
    store_rows.insert_event(conn, new_id="e2", batch_id=BATCH, received_at=TS, rec=hook)
    stored = {row["id"]: row for row in _rows(conn, EVENT_SQL)}
    assert stored["e1"]["attrs_json"] == '{"skill.name":"alpha","skill.source":"caf\\u00e9"}'
    assert stored["e1"]["skill_key"] == "alpha"
    assert stored["e2"]["attrs_json"] == '{"envelope_id":"e-1","skill":"alpha"}'


def test_the_event_row_maps_every_column(conn: sqlite3.Connection) -> None:
    rec = make_record(
        source="otel",
        event_name="tool_decision",
        ts="2026-11-26T10:00:05.250Z",
        seq=7,
        session_id="S9",
        prompt_id="p9",
        agent="codex",
        agent_id="ag-1",
        parent_agent_id="ag-0",
        tool_use_id="toolu_77",
        request_id="req-77",
        skill_key=None,
        attrs={"decision": "accept"},
    )
    outcome = store_rows.insert_event(
        conn, new_id="id-1", batch_id=BATCH, received_at="2026-11-26T10:00:06.000Z", rec=rec
    )
    assert outcome == "inserted"
    (row,) = _rows(conn, EVENT_SQL)
    assert row == {
        "id": "id-1",
        "dedupe_key": "t:tool_decision:toolu_77",
        "ts": "2026-11-26T10:00:05.250Z",
        "received_at": "2026-11-26T10:00:06.000Z",
        "batch_id": BATCH,
        "source": "otel",
        "agent": "codex",
        "event_name": "tool_decision",
        "session_id": "S9",
        "prompt_id": "p9",
        "agent_id": "ag-1",
        "parent_agent_id": "ag-0",
        "tool_use_id": "toolu_77",
        "request_id": "req-77",
        "skill_key": None,
        "seq": 7,
        "attrs_json": '{"decision":"accept"}',
    }


def test_otel_replay_of_a_row_is_a_duplicate(conn: sqlite3.Connection) -> None:
    rec = _otel(seq=1, prompt_id="p1", attrs={"prompt_length": 5})
    first = store_rows.insert_event(conn, new_id="e1", batch_id=BATCH, received_at=TS, rec=rec)
    second = store_rows.insert_event(conn, new_id="e2", batch_id=BATCH, received_at=TS, rec=rec)
    assert (first, second) == ("inserted", "duplicate")
    assert [row["id"] for row in _rows(conn, EVENT_SQL)] == ["e1"]
    hook = _hook(attrs={"envelope_id": "e-1"})
    again = [
        store_rows.insert_event(conn, new_id=f"h{n}", batch_id=BATCH, received_at=TS, rec=hook)
        for n in range(3)
    ]
    assert again == ["inserted", "duplicate", "duplicate"]
    assert len(_rows(conn, EVENT_SQL)) == 2


# --- api request rows ---------------------------------------------------------------------------


def _api_record(**overrides: Any) -> LogRecord:
    attrs = {
        "model": "claude-x",
        "cost_usd_micros": 221,
        "input_tokens": 4,
        "output_tokens": 5,
        "cache_read_tokens": 6,
        "cache_creation_tokens": 7,
        "duration_ms": 80,
        "query_source": "main",
        "speed": "fast",
        "effort": "high",
        "skill.name": "alpha",
        "plugin.name": "plug",
    }
    fields: dict[str, Any] = {
        "event_name": "api_request",
        "seq": 1,
        "prompt_id": "p1",
        "request_id": "req-1",
        "agent_id": "ag-1",
        "parent_agent_id": "ag-0",
        "attrs": attrs,
    }
    return _otel(**{**fields, **overrides})


def test_api_row_t2_values(conn: sqlite3.Connection) -> None:
    outcome = store_rows.insert_api_request(conn, new_id="a1", batch_id=BATCH, rec=_api_record())
    assert outcome == "inserted"
    (row,) = _rows(conn, API_SQL)
    assert row == {
        "id": "a1",
        "request_key": "req-1",
        "ts": TS,
        "batch_id": BATCH,
        "session_id": "S1",
        "prompt_id": "p1",
        "agent_id": "ag-1",
        "parent_agent_id": "ag-0",
        "query_source": "main",
        "model": "claude-x",
        "cost_usd_micros": 221,
        "input_tokens": 4,
        "output_tokens": 5,
        "cache_read_tokens": 6,
        "cache_creation_tokens": 7,
        "duration_ms": 80,
        "speed": "fast",
        "effort": "high",
        "tag_skill": "alpha",
        "tag_plugin": "plug",
        "seq": 1,
    }


def test_api_row_without_cost_has_null_micros(conn: sqlite3.Connection) -> None:
    rec = _api_record(attrs={"model": "claude-x"})
    store_rows.insert_api_request(conn, new_id="a1", batch_id=BATCH, rec=rec)
    (row,) = _rows(conn, API_SQL)
    assert row["cost_usd_micros"] is None
    assert (row["input_tokens"], row["output_tokens"]) == (0, 0)
    assert (row["cache_read_tokens"], row["cache_creation_tokens"]) == (0, 0)
    assert (row["duration_ms"], row["tag_skill"], row["tag_plugin"]) == (None, None, None)
    # a cost sent as dollars only is stored as micros
    dollars = _api_record(request_id="req-2", attrs={"cost_usd": 0.000221})
    store_rows.insert_api_request(conn, new_id="a2", batch_id=BATCH, rec=dollars)
    costs = {row["request_key"]: row["cost_usd_micros"] for row in _rows(conn, API_SQL)}
    assert costs == {"req-1": None, "req-2": 221}


def test_api_replay_is_a_duplicate_by_request_id_and_by_client_request_id(
    conn: sqlite3.Connection,
) -> None:
    first = store_rows.insert_api_request(conn, new_id="a1", batch_id=BATCH, rec=_api_record())
    again = store_rows.insert_api_request(conn, new_id="a2", batch_id=BATCH, rec=_api_record())
    assert (first, again) == ("inserted", "duplicate")
    client = _api_record(request_id=None, attrs={"client_request_id": "creq-1"})
    outcomes = [
        store_rows.insert_api_request(conn, new_id=f"c{n}", batch_id=BATCH, rec=client)
        for n in range(2)
    ]
    assert outcomes == ["inserted", "duplicate"]
    keys = sorted(row["request_key"] for row in _rows(conn, API_SQL))
    assert keys == ["creq-1", "req-1"]


# --- the writer privacy guard -------------------------------------------------------------------


def test_assert_clean_accepts_the_allowlisted_attributes() -> None:
    store_rows.assert_clean(_hook(attrs={"envelope_id": "e-1", "skill": "alpha", "args_len": 3}))
    store_rows.assert_clean(_api_record())
    store_rows.assert_clean(_otel(attrs={"prompt_length": 3, "command_name": "loop"}))
    store_rows.assert_clean(_otel(event_name="unknown_event", attrs={}))


@pytest.mark.parametrize("key", sorted(privacy.DENYLIST))
def test_assert_clean_refuses_every_denylisted_key(key: str) -> None:
    needle = "NEEDLE-TEXT-77"
    for rec in (_hook(attrs={key: needle}), _otel(attrs={key: needle})):
        with pytest.raises(PrivacyViolation) as caught:
            store_rows.assert_clean(rec)
        assert needle not in str(caught.value)


@pytest.mark.parametrize(
    "rec",
    [
        _hook(attrs={"envelope_id": "e-1", "mystery": "x"}),
        _hook(attrs={"user_ref": "ur-1"}),
        _hook(attrs={"team": "t-1"}),
        _otel(attrs={"prompt_length": 1, "mystery": 1}),
        _otel(attrs={"model": "m"}),
        _otel(event_name="unknown_event", attrs={"model": "m"}),
    ],
)
def test_assert_clean_refuses_a_foreign_key(rec: LogRecord) -> None:
    with pytest.raises(PrivacyViolation):
        store_rows.assert_clean(rec)


def test_a_foreign_key_error_hides_the_value_and_an_odd_key_name() -> None:
    odd = "not a name: \u2028 <script>"
    with pytest.raises(PrivacyViolation) as caught:
        store_rows.assert_clean(_otel(attrs={odd: "NEEDLE-TEXT-88"}))
    text = str(caught.value)
    assert "NEEDLE-TEXT-88" not in text
    assert odd not in text
    assert "prompt_length" not in text


def test_the_writers_refuse_a_dirty_record_before_writing(conn: sqlite3.Connection) -> None:
    dirty = _otel(attrs={"prompt_length": 1, "cwd": "/home/someone"})
    with pytest.raises(PrivacyViolation):
        store_rows.insert_event(conn, new_id="e1", batch_id=BATCH, received_at=TS, rec=dirty)
    api = _api_record(attrs={"model": "m", "mystery": 1})
    with pytest.raises(PrivacyViolation):
        store_rows.insert_api_request(conn, new_id="a1", batch_id=BATCH, rec=api)
    assert _rows(conn, EVENT_SQL) == []
    assert _rows(conn, API_SQL) == []


# --- the batch foreign key ----------------------------------------------------------------------


def test_foreign_key_requires_the_batch_row(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        store_rows.insert_event(
            conn, new_id="e1", batch_id="no-such-batch", received_at=TS, rec=_otel()
        )
    hook = _hook(event_name="tool.called", tool_use_id="tu-1", attrs={"envelope_id": "e-1"})
    with pytest.raises(sqlite3.IntegrityError):
        store_rows.insert_event(
            conn, new_id="e2", batch_id="no-such-batch", received_at=TS, rec=hook
        )
    with pytest.raises(sqlite3.IntegrityError):
        store_rows.insert_api_request(
            conn, new_id="a1", batch_id="no-such-batch", rec=_api_record()
        )
    assert _rows(conn, EVENT_SQL) == []
    assert _rows(conn, API_SQL) == []
