"""S05 pipeline M1, unit U7: record-level OTLP decode (`decode_record`) into a `Decoded`.

Expected values are written out here from the S05 text (T2, 2.3, 4.3, 5.3 steps 3 to 5) and the
unit contract, never taken from the module under test. Fixtures are plain functions of
`otlp_fixtures`; no conftest and no guard module is imported (this module is outside the four
judge-guard families).
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.otlp_fixtures import (
    SENTINEL,
    T2_RECORD_USER_ID,
    attr,
    log_record,
    t2_body,
)
from yakiire.telemetry import otel_allow, otlp_record, otlp_value, pipeline_types, privacy
from yakiire.telemetry.otlp_record import Decoded, decode_record
from yakiire.telemetry.pipeline_types import HOOK_SCOPE, LogRecord, Scalar

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
SCOPE = "com.anthropic.claude_code.events"
RECEIVE_MS = 1795687203456  # 2026-11-26T10:00:03.456Z
T0 = "2026-11-26T10:00:00.000Z"
NANO_T0 = 1795687200000000000  # the same instant as T0
TS_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")
RESOURCE: dict[str, object] = {
    "service.name": "claude-code",
    "service.version": "2.1.332",
    "enduser.id": "ur-1",
}
SHA = "ab" * 32


def decode(
    record: object,
    resource: Mapping[str, object] | None = None,
    scope: str | None = SCOPE,
    receive_ms: int = RECEIVE_MS,
) -> Decoded:
    return decode_record(record, RESOURCE if resource is None else resource, scope, receive_ms)


def kept(result: Decoded) -> LogRecord:
    assert result.record is not None
    assert result.rejected_reason is None
    assert result.ignored_name is None
    return result.record


def rec(
    name: str | None,
    attrs: list[tuple[str, object]] | None = None,
    *,
    session: str | None = "S1",
    ts_iso: str | None = T0,
    nano: int | str | None = None,
    body: object = None,
) -> dict[str, Any]:
    """An OTel record: `session.id` first (unless `session` is None), then `attrs`."""
    items: list[tuple[str, object]] = [] if session is None else [("session.id", session)]
    return log_record(name, items + (attrs or []), ts_iso=ts_iso, nano=nano, body=body)


def hook_rec(
    event: str = "skill.loaded",
    extra: list[tuple[str, object]] | None = None,
    *,
    ts_iso: str | None = T0,
    envelope_id: str | None = "E-1",
    agent: str | None = "claude-code",
    user_ref: str | None = "ur-1",
) -> dict[str, Any]:
    """A hook record the way the flush wraps an envelope: four renames, `event.name`, a body."""
    attrs: list[tuple[str, object]] = [("session.id", "S1"), ("prompt.id", "P1"), ("schema", 1)]
    optional = (("enduser.id", user_ref), ("agent", agent), ("yakiire.envelope_id", envelope_id))
    attrs.extend((key, value) for key, value in optional if value is not None)
    attrs.extend(extra or [])
    return log_record(event, attrs, ts_iso=ts_iso, body=event)


def t2_parts() -> tuple[dict[str, object], str, list[dict[str, Any]]]:
    body: Any = t2_body()
    block = body["resourceLogs"][0]
    resource = otlp_value.decode_attributes(block["resource"]["attributes"])
    scope_logs = block["scopeLogs"][0]
    return resource, scope_logs["scope"]["name"], scope_logs["logRecords"]


def numeric_ints(value: Any) -> Any:
    """The same body with every int64 as a JSON number instead of a decimal string."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            is_int64 = key in ("intValue", "timeUnixNano", "observedTimeUnixNano")
            out[key] = int(item) if is_int64 and isinstance(item, str) else numeric_ints(item)
        return out
    if isinstance(value, list):
        return [numeric_ints(item) for item in value]
    return value


# --- Decoded ---------------------------------------------------------------------------------


def a_record() -> LogRecord:
    return kept(decode(rec("user_prompt")))


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"record": "set", "rejected_reason": "bad_record"},
        {"record": "set", "ignored_name": "x"},
        {"rejected_reason": "bad_record", "ignored_name": "x"},
        {"record": "set", "rejected_reason": "bad_record", "ignored_name": "x"},
    ],
)
def test_decoded_requires_exactly_one_outcome(fields: dict[str, str]) -> None:
    assert Decoded is pipeline_types.Decoded
    values: dict[str, Any] = {
        key: a_record() if value == "set" else value for key, value in fields.items()
    }
    with pytest.raises(ValueError, match="exactly one"):
        Decoded(**values)


@pytest.mark.parametrize(
    "values",
    [{"rejected_reason": "bad_record"}, {"ignored_name": "x"}, {"record": "set", "dropped": 3}],
)
def test_decoded_accepts_each_single_outcome(values: dict[str, Any]) -> None:
    built: dict[str, Any] = {k: a_record() if v == "set" else v for k, v in values.items()}
    assert Decoded(**built).dropped == values.get("dropped", 0)


# --- the T2 body -----------------------------------------------------------------------------


def expected_otel(
    *,
    event_name: str,
    ts: str,
    seq: int,
    request_id: str | None,
    skill_key: str | None,
    attrs: dict[str, Scalar],
) -> LogRecord:
    """A T2 record: resource claude-code 2.1.332, session S1, prompt P1, ids ur-1 and user.id."""
    return LogRecord(
        source="otel",
        event_name=event_name,
        ts=ts,
        seq=seq,
        session_id="S1",
        prompt_id="P1",
        agent="claude-code",
        agent_version="2.1.332",
        agent_id=None,
        parent_agent_id=None,
        tool_use_id=None,
        request_id=request_id,
        skill_key=skill_key,
        team_key=None,
        is_eval=False,
        attrs=attrs,
        user_candidates=((1, "ur-1"), (3, T2_RECORD_USER_ID)),
    )


def test_t2_r_a_r_b_r_c_decode_to_the_expected_log_records() -> None:
    resource, scope, records = t2_parts()
    r_a, r_b, r_c = (decode(r, resource, scope) for r in records)
    assert kept(r_a) == expected_otel(
        event_name="skill_activated",
        ts="2026-11-26T10:00:00.000Z",
        seq=0,
        request_id=None,
        skill_key="alpha",
        attrs={
            "skill.name": "alpha",
            "invocation_trigger": "user-slash",
            "skill.source": "projectSettings",
        },
    )
    assert r_a.dropped == 1  # terminal.type
    assert kept(r_b) == expected_otel(
        event_name="api_request",
        ts="2026-11-26T10:00:01.000Z",
        seq=1,
        request_id="req-1",
        skill_key=None,
        attrs={
            "model": "claude-haiku-5-5",
            "cost_usd": 0.00022101,
            "cost_usd_micros": 221,
            "input_tokens": 4,
            "output_tokens": 66,
            "cache_read_tokens": 18431,
            "cache_creation_tokens": 18667,
            "request_id": "req-1",
            "query_source": "sdk",
            "skill.name": "alpha",
        },
    )
    assert r_b.dropped == 2  # terminal.type, anthropic.provider
    assert kept(r_c) == expected_otel(
        event_name="user_prompt",
        ts="2026-11-26T10:00:02.000Z",
        seq=2,
        request_id=None,
        skill_key=None,
        attrs={"command_name": "alpha", "command_source": "custom", "prompt_length": 20},
    )
    assert r_c.dropped == 3  # prompt, prompt_text, terminal.type


def test_t2_r_a_has_the_same_instant_in_both_time_fields() -> None:
    _, _, records = t2_parts()
    only_nano = {
        **records[0],
        "attributes": [a for a in records[0]["attributes"] if a["key"] != "event.timestamp"],
    }
    assert kept(decode(only_nano)).ts == "2026-11-26T10:00:00.000Z"


def test_numbers_instead_of_strings_for_int64_give_the_same_record() -> None:
    resource, scope, records = t2_parts()
    padded = [
        {**r, "flags": 1, "severityText": "INFO", "futureField": {"x": [1, 2]}} for r in records
    ]
    for original, changed in zip(records, numeric_ints(padded), strict=True):
        assert decode(original, resource, scope) == decode(changed, resource, scope)


def test_numeric_conversion_really_changes_the_wire_form() -> None:
    _, _, records = t2_parts()
    changed = numeric_ints(records)
    assert records[0]["timeUnixNano"] == "1795687200000000000"
    assert changed[0]["timeUnixNano"] == NANO_T0
    assert {"key": "event.sequence", "value": {"intValue": 1}} in changed[1]["attributes"]
    assert attr("event.sequence", 1) in records[1]["attributes"]


# --- event name ------------------------------------------------------------------------------


def test_event_name_precedence_eventname_then_attribute_then_body() -> None:
    record = rec(None, [("event.name", "api_request")], body="claude_code.user_prompt")
    assert kept(decode({**record, "eventName": "skill_activated"})).event_name == "skill_activated"
    assert kept(decode(record)).event_name == "api_request"
    no_attr = rec(None, [], body="claude_code.user_prompt")
    assert kept(decode(no_attr)).event_name == "user_prompt"
    empty_event_name = {**record, "eventName": ""}
    assert kept(decode(empty_event_name)).event_name == "api_request"


def test_body_prefix_claude_code_is_removed() -> None:
    assert kept(decode(rec(None, body="claude_code.api_request"))).event_name == "api_request"
    assert kept(decode(rec(None, body="api_request"))).event_name == "api_request"
    twice = decode(rec(None, body="claude_code.claude_code.api_request"))
    assert twice.ignored_name == "claude_code.api_request"


@pytest.mark.parametrize(
    "extra",
    [
        {},
        {"eventName": ""},
        {"eventName": 7},
        {"body": {"stringValue": ""}},
        {"body": {"stringValue": "claude_code."}},
        {"body": {"intValue": "5"}},
        {"body": "not an AnyValue"},
    ],
)
def test_no_name_is_rejected_no_event_name(extra: dict[str, Any]) -> None:
    result = decode({**rec(None), **extra})
    assert result.rejected_reason == "no_event_name"
    assert result.record is None
    assert result.ignored_name is None
    assert result.dropped == 0


def test_non_string_event_name_attribute_falls_through_to_the_body() -> None:
    record = rec(None, [("event.name", 5)], body="claude_code.user_prompt")
    assert kept(decode(record)).event_name == "user_prompt"


@pytest.mark.parametrize(
    "name", ["weird_event", "skill.loaded", "Skill_Activated", "claude_code.x"]
)
def test_unknown_otel_event_is_ignored_with_its_name(name: str) -> None:
    result = decode(rec(name))
    assert result.ignored_name == name
    assert result.record is None
    assert result.rejected_reason is None
    assert result.dropped == 0


def test_ignored_name_is_scrubbed() -> None:
    assert decode(rec("bad\nname\x1b")).ignored_name == "badname"


# --- time ------------------------------------------------------------------------------------


def test_time_precedence_event_timestamp_then_unix_nano_then_observed_then_receive() -> None:
    observed = {"observedTimeUnixNano": str(NANO_T0 + 2_000_000_000)}
    full = {**rec("user_prompt", nano=NANO_T0 + 1_000_000_000), **observed}
    assert kept(decode(full)).ts == "2026-11-26T10:00:00.000Z"  # event.timestamp wins
    no_text = {
        **full,
        "attributes": [a for a in full["attributes"] if a["key"] != "event.timestamp"],
    }
    assert kept(decode(no_text)).ts == "2026-11-26T10:00:01.000Z"  # then timeUnixNano
    no_nano = {k: v for k, v in no_text.items() if k != "timeUnixNano"}
    assert kept(decode(no_nano)).ts == "2026-11-26T10:00:02.000Z"  # then observedTimeUnixNano
    bare = {k: v for k, v in no_nano.items() if k != "observedTimeUnixNano"}
    assert kept(decode(bare)).ts == "2026-11-26T10:00:03.456Z"  # then the receive time


@pytest.mark.parametrize(
    ("nanos", "expected"),
    [
        (1795687200999999999, "2026-11-26T10:00:00.999Z"),
        (1795687200000999999, "2026-11-26T10:00:00.000Z"),
        (1795687200001000000, "2026-11-26T10:00:00.001Z"),
        (1795687200500000000, "2026-11-26T10:00:00.500Z"),
    ],
)
def test_nanoseconds_floor_to_milliseconds(nanos: int, expected: str) -> None:
    for wire in (str(nanos), nanos):
        record = {**rec("user_prompt", ts_iso=None), "timeUnixNano": wire}
        assert kept(decode(record)).ts == expected
        observed = {**rec("user_prompt", ts_iso=None), "observedTimeUnixNano": wire}
        assert kept(decode(observed)).ts == expected


@pytest.mark.parametrize(
    "text",
    [
        "not-a-time",
        "",
        "2026-11-26 10:00:00Z",
        "2026-11-26T10:00:00+00:00",
        "2026-02-30T10:00:00Z",
        "2026-11-26T10:00:60Z",
        "1969-12-31T23:59:59.000Z",
    ],
)
def test_unparsable_event_timestamp_falls_through(text: str) -> None:
    record = rec("user_prompt", ts_iso=text, nano=NANO_T0 + 1_000_000_000)
    assert kept(decode(record)).ts == "2026-11-26T10:00:01.000Z"
    assert kept(decode(rec("user_prompt", ts_iso=text))).ts == "2026-11-26T10:00:03.456Z"


def test_non_string_event_timestamp_falls_through() -> None:
    record = rec("user_prompt", [("event.timestamp", 12345)], ts_iso=None, nano=NANO_T0)
    assert kept(decode(record)).ts == "2026-11-26T10:00:00.000Z"


@pytest.mark.parametrize("nanos", ["0", "-5", "abc", "1.5", True, None, []])
def test_unset_or_invalid_nanosecond_fields_fall_through(nanos: object) -> None:
    record = {**rec("user_prompt", ts_iso=None), "timeUnixNano": nanos}
    assert kept(decode(record)).ts == "2026-11-26T10:00:03.456Z"


def test_event_timestamp_fraction_is_truncated_not_rounded() -> None:
    result = decode(rec("user_prompt", ts_iso="2026-11-26T10:00:00.123987Z"))
    assert kept(result).ts == "2026-11-26T10:00:00.123Z"
    assert kept(decode(rec("user_prompt", ts_iso="2026-11-26T10:00:00Z"))).ts == T0


# --- ids -------------------------------------------------------------------------------------


@pytest.mark.parametrize("session", [None, "", "has space", "x" * 129, "semi;colon", 5, True])
def test_bad_session_ids_are_rejected(session: object) -> None:
    items: list[tuple[str, object]] = [] if session is None else [("session.id", session)]
    result = decode(rec("user_prompt", items, session=None))
    assert result.rejected_reason == "bad_session_id"
    assert result.record is None
    assert result.dropped == 0


@pytest.mark.parametrize("prompt", ["has space", "x" * 129, "semi;colon", "", 7])
def test_bad_session_id_is_rejected_and_bad_prompt_id_is_none_and_counted(prompt: object) -> None:
    assert decode(rec("user_prompt", session="has space")).rejected_reason == "bad_session_id"
    baseline = decode(rec("user_prompt", [("prompt.id", "P1")]))
    assert kept(baseline).prompt_id == "P1"
    assert baseline.dropped == 0
    bad = decode(rec("user_prompt", [("prompt.id", prompt)]))
    assert kept(bad).prompt_id is None
    assert bad.dropped == 1
    assert kept(decode(rec("user_prompt"))).prompt_id is None
    assert decode(rec("user_prompt")).dropped == 0  # absent is not invalid


def test_an_invalid_allowlisted_id_is_counted_once_and_becomes_none() -> None:
    good = decode(rec("api_request", [("request_id", "req-1"), ("input_tokens", 4)]))
    assert kept(good).request_id == "req-1"
    assert good.dropped == 0
    bad = decode(rec("api_request", [("request_id", "bad id"), ("input_tokens", 4)]))
    assert kept(bad).request_id is None
    assert "request_id" not in kept(bad).attrs
    assert bad.dropped == 1


def test_ids_outside_the_allowlist_still_fill_their_column_and_count_one_drop() -> None:
    result = decode(rec("api_request", [("tool_use_id", "toolu_1"), ("agent_id", "ag-1")]))
    record = kept(result)
    assert (record.tool_use_id, record.agent_id) == ("toolu_1", "ag-1")
    assert record.attrs == {"agent_id": "ag-1"}
    assert result.dropped == 1  # tool_use_id is not an api_request attribute


def test_agent_and_parent_ids_and_sequence_are_read_from_attributes() -> None:
    items: list[tuple[str, object]] = [
        ("agent_id", "sub-1"),
        ("parent_agent_id", "main-0"),
        ("event.sequence", "41"),
    ]
    record = kept(decode(rec("skill_activated", items + [("skill.name", "alpha")])))
    assert (record.agent_id, record.parent_agent_id, record.seq) == ("sub-1", "main-0", 41)


@pytest.mark.parametrize("sequence", ["abc", "1.5", True, None, 2.5])
def test_invalid_sequence_is_none(sequence: object) -> None:
    items: list[tuple[str, object]] = [("event.sequence", sequence)]
    assert kept(decode(rec("user_prompt", items))).seq is None


# --- skill key and cost ----------------------------------------------------------------------


def test_skill_key_comes_from_skill_activated_only() -> None:
    api = decode(rec("api_request", [("skill.name", "alpha")]))
    assert kept(api).skill_key is None
    assert kept(api).attrs["skill.name"] == "alpha"
    assert (
        kept(decode(rec("skill_activated", [("skill.name", "plug:beta")]))).skill_key == "plug:beta"
    )
    assert kept(decode(rec("skill_activated"))).skill_key is None


def test_an_invalid_skill_name_becomes_the_hashed_name() -> None:
    expected = "invalid:" + hashlib.sha256(b"not a name!").hexdigest()[:12]
    result = decode(rec("skill_activated", [("skill.name", "not a name!")]))
    assert kept(result).skill_key == expected
    assert kept(result).attrs["skill.name"] == expected


@pytest.mark.parametrize(
    ("items", "micros"),
    [
        ([("cost_usd", 0.00022101)], 221),
        ([("cost_usd", 0.00022101), ("cost_usd_micros", 7)], 7),
        ([("cost_usd", 1.5)], 1500000),
        ([("cost_usd_micros", 12)], 12),
        ([("cost_usd", "0.25")], None),
        ([], None),
    ],
)
def test_api_request_cost_micros_is_sent_or_derived(
    items: list[tuple[str, object]], micros: int | None
) -> None:
    attrs = kept(decode(rec("api_request", items))).attrs
    assert attrs.get("cost_usd_micros") == micros
    assert ("cost_usd_micros" in attrs) == (micros is not None)


def test_cost_is_not_derived_for_other_events() -> None:
    attrs = kept(decode(rec("api_error", [("cost_usd", 0.5), ("model", "m1")]))).attrs
    assert attrs == {"model": "m1"}


# --- hook scope ------------------------------------------------------------------------------


def test_hook_scope_maps_the_envelope_back_and_keeps_envelope_id() -> None:
    extra: list[tuple[str, object]] = [
        ("event", "skill.loaded"),
        ("emitted_at", T0),
        ("agent_id", "ag-1"),
        ("tool_use_id", "tu-1"),
        ("skill", "alpha"),
        ("skill_version", "1.2.0"),
        ("skill_sha256", SHA),
        ("has_args", False),
        ("args_len", 0),
        ("success", True),
        ("duration_ms", 12),
        ("team", "acme"),
        ("is_eval", True),
    ]
    result = decode(hook_rec("skill.loaded", extra), {}, HOOK_SCOPE)
    assert kept(result) == LogRecord(
        source="hook",
        event_name="skill.loaded",
        ts=T0,
        seq=None,
        session_id="S1",
        prompt_id="P1",
        agent="claude-code",
        agent_version=None,
        agent_id="ag-1",
        parent_agent_id=None,
        tool_use_id="tu-1",
        request_id=None,
        skill_key="alpha",
        team_key="acme",
        is_eval=True,
        attrs={
            "schema": 1,
            "envelope_id": "E-1",
            "agent_id": "ag-1",
            "tool_use_id": "tu-1",
            "skill": "alpha",
            "skill_version": "1.2.0",
            "skill_sha256": SHA,
            "has_args": False,
            "args_len": 0,
            "success": True,
            "duration_ms": 12,
        },
        user_candidates=((1, "ur-1"),),
    )
    assert result.dropped == 0


def test_hook_attrs_never_hold_the_user_ref_or_the_team() -> None:
    extra: list[tuple[str, object]] = [("team", "acme"), ("is_eval", True)]
    attrs = kept(decode(hook_rec("session.started", extra), {}, HOOK_SCOPE)).attrs
    assert not set(attrs) & {"user_ref", "enduser.id", "team", "is_eval", "session_id", "prompt_id"}
    assert "ur-1" not in repr(attrs)


@pytest.mark.parametrize(
    ("resource", "envelope_agent", "expected"),
    [
        ({"service.name": "other-tool"}, "claude-code", "claude-code"),
        ({"service.name": "claude-code"}, "codex", "codex"),
        ({"service.name": "claude-code"}, None, "unknown"),
        ({"service.name": "claude-code"}, "has space", "unknown"),
        ({}, "claude-code", "claude-code"),
    ],
)
def test_hook_agent_comes_from_the_envelope_not_the_resource(
    resource: dict[str, object], envelope_agent: str | None, expected: str
) -> None:
    record = hook_rec("session.started", agent=envelope_agent)
    assert kept(decode(record, resource, HOOK_SCOPE)).agent == expected


def test_hook_scope_ignores_the_resource_tags() -> None:
    resource = {"service.version": "9.9", "yakiire.team": "res-team", "yakiire.eval": "1"}
    record = kept(decode(hook_rec("session.started"), resource, HOOK_SCOPE))
    assert (record.agent_version, record.team_key, record.is_eval) == (None, None, False)


@pytest.mark.parametrize("envelope_id", [None, "has space", "x" * 129, ""])
def test_hook_record_without_envelope_id_is_rejected(envelope_id: str | None) -> None:
    extra: list[tuple[str, object]] = (
        [] if envelope_id is None else [("yakiire.envelope_id", envelope_id)]
    )
    record = hook_rec("skill.loaded", extra, envelope_id=None)
    result = decode(record, {}, HOOK_SCOPE)
    assert result.rejected_reason == "no_envelope_id"
    assert result.record is None
    assert result.dropped == 0


def test_a_stray_envelope_id_attribute_is_not_the_wire_form() -> None:
    record = hook_rec("skill.loaded", [("envelope_id", "E-9")], envelope_id=None)
    assert decode(record, {}, HOOK_SCOPE).rejected_reason == "no_envelope_id"


@pytest.mark.parametrize(
    "name",
    ["skill.exploded", "skill_activated", "api_request", "SESSION.STARTED"],
)
def test_unknown_hook_event_is_ignored(name: str) -> None:
    result = decode(hook_rec(name), {}, HOOK_SCOPE)
    assert result.ignored_name == name
    assert result.record is None
    assert result.dropped == 0


@pytest.mark.parametrize("event", sorted(otel_allow.HOOK_EVENTS))
def test_every_hook_event_is_known_to_the_hook_scope(event: str) -> None:
    assert kept(decode(hook_rec(event), {}, HOOK_SCOPE)).source == "hook"
    assert decode(hook_rec(event), RESOURCE, SCOPE).ignored_name == event


def test_hook_time_prefers_event_timestamp_then_emitted_at_then_nanos() -> None:
    later = "2026-11-26T10:00:09.000Z"
    emitted: list[tuple[str, object]] = [("emitted_at", later)]
    both = hook_rec("session.started", emitted)
    assert kept(decode(both, {}, HOOK_SCOPE)).ts == T0
    only_emitted = hook_rec("session.started", emitted, ts_iso=None)
    assert kept(decode(only_emitted, {}, HOOK_SCOPE)).ts == later
    nano = {**hook_rec("session.started", ts_iso=None), "timeUnixNano": str(NANO_T0)}
    assert kept(decode(nano, {}, HOOK_SCOPE)).ts == T0
    bad_emitted = hook_rec("session.started", [("emitted_at", "nope")], ts_iso=None)
    assert kept(decode(bad_emitted, {}, HOOK_SCOPE)).ts == "2026-11-26T10:00:03.456Z"


# --- resource tags and users -----------------------------------------------------------------


def test_resource_tags_set_agent_version_team_and_eval() -> None:
    resource: dict[str, object] = {
        "service.name": "claude-code-desktop",
        "service.version": "3.0.1",
        "yakiire.team": "acme-core",
        "yakiire.eval": "1",
    }
    record = kept(decode(rec("user_prompt"), resource))
    assert (record.agent, record.agent_version) == ("claude-code", "3.0.1")
    assert (record.team_key, record.is_eval) == ("acme-core", True)
    other = kept(decode(rec("user_prompt"), {"service.name": "other-tool"}))
    assert (other.agent, other.agent_version, other.team_key, other.is_eval) == (
        "unknown",
        None,
        None,
        False,
    )
    workshop = kept(decode(rec("user_prompt"), {"yakiire.run_kind": "workshop-compile"}))
    assert workshop.is_eval is True


@pytest.mark.parametrize(
    "resource",
    [
        {"service.version": "has space", "yakiire.team": "x" * 65},
        {"service.version": 5, "yakiire.team": ""},
        {"service.version": "x" * 129, "yakiire.eval": "TRUE"},
    ],
)
def test_invalid_resource_tags_are_none(resource: dict[str, object]) -> None:
    record = kept(decode(rec("user_prompt"), resource))
    assert (record.agent_version, record.team_key, record.is_eval) == (None, None, False)


@pytest.mark.parametrize("scope", [None, "", "some.other.scope", "yakiire.hook.extra"])
def test_every_scope_but_the_hook_scope_is_otel(scope: str | None) -> None:
    assert kept(decode(rec("user_prompt"), scope=scope)).source == "otel"


def test_user_candidates_are_memory_only_and_hidden_from_repr() -> None:
    record = rec("user_prompt", [("user.id", "u-9"), ("user.email", "a@b.example")])
    result = decode(record)
    log_record_ = kept(result)
    assert log_record_.user_candidates == ((1, "ur-1"), (3, "u-9"))
    for text in (repr(result), repr(log_record_), str(result)):
        assert "ur-1" not in text
        assert "u-9" not in text
        assert "a@b.example" not in text
    assert "user_candidates" not in repr(log_record_)
    field = {f.name: f for f in dataclasses.fields(LogRecord)}["user_candidates"]
    assert field.repr is False
    assert not any("ur-1" in repr(v) or "u-9" in repr(v) for v in log_record_.attrs.values())


def test_the_record_attribute_beats_the_resource_attribute_inside_a_rank() -> None:
    record = rec("user_prompt", [("enduser.id", "rec-id"), ("user.account_uuid", "acct-1")])
    candidates = kept(decode(record, {"enduser.id": "res-id", "user.id": "res-u"})).user_candidates
    assert candidates == ((1, "rec-id"), (2, "acct-1"), (3, "res-u"))


def test_hook_user_candidate_is_the_envelope_user_ref_only() -> None:
    stray = hook_rec("session.started", [("user.id", "u-9")])
    result = decode(stray, {"enduser.id": "res-id"}, HOOK_SCOPE)
    assert kept(result).user_candidates == ((1, "ur-1"),)
    assert result.dropped == 1  # the stray user.id is not an envelope field
    no_user = hook_rec("session.started", user_ref=None)
    assert kept(decode(no_user, {}, HOOK_SCOPE)).user_candidates == ()


# --- privacy ---------------------------------------------------------------------------------


def test_sentinel_text_in_prompt_never_reaches_attrs() -> None:
    _, _, records = t2_parts()
    resource, scope, _ = t2_parts()
    result = decode(records[2], resource, scope)
    assert SENTINEL not in repr(result)
    assert SENTINEL not in repr(kept(result).attrs)
    assert kept(result).attrs == {
        "command_name": "alpha",
        "command_source": "custom",
        "prompt_length": 20,
    }


@pytest.mark.parametrize("event", sorted(otel_allow.ALLOWLISTS))
def test_denylisted_attributes_are_dropped_and_counted_for_every_event(event: str) -> None:
    items: list[tuple[str, object]] = [(key, SENTINEL) for key in sorted(privacy.DENYLIST)]
    result = decode(rec(event, items))
    assert kept(result).attrs == {}
    assert result.dropped == len(privacy.DENYLIST)
    assert SENTINEL not in repr(result)


def test_a_denylisted_key_in_a_hook_envelope_is_dropped_and_counted() -> None:
    items: list[tuple[str, object]] = [(key, SENTINEL) for key in sorted(privacy.DENYLIST)]
    result = decode(hook_rec("tool.called", items), {}, HOOK_SCOPE)
    assert SENTINEL not in repr(result)
    assert result.dropped == len(privacy.DENYLIST)
    assert not set(kept(result).attrs) & privacy.DENYLIST


# --- bad records -----------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [None, "text", 5, 1.5, True, [], [1, 2], ()])
def test_non_dict_record_is_rejected_bad_record(bad: object) -> None:
    result = decode(bad)
    assert result.rejected_reason == "bad_record"
    assert result.record is None
    assert result.dropped == 0


@pytest.mark.parametrize(
    "attributes",
    ["text", 5, {"key": "a"}, [1], ["x"], [None]],
)
def test_a_malformed_attribute_list_rejects_the_record_without_raising(attributes: object) -> None:
    result = decode({"attributes": attributes, "eventName": "user_prompt"})
    assert result.rejected_reason == "bad_record"


@pytest.mark.parametrize("record", [{}, {"attributes": None}, {"attributes": []}])
def test_a_record_without_attributes_has_no_session_or_name(record: dict[str, Any]) -> None:
    assert decode(record).rejected_reason == "no_event_name"
    named = {**record, "eventName": "user_prompt"}
    assert decode(named).rejected_reason == "bad_session_id"


def test_the_input_is_not_changed() -> None:
    resource, scope, records = t2_parts()
    before = (copy.deepcopy(resource), copy.deepcopy(records))
    for record in records:
        decode(record, resource, scope)
    assert (resource, records) == before


# --- properties ------------------------------------------------------------------------------

JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=16),
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=12), inner, max_size=4)
    ),
    max_leaves=25,
)
KEYS = st.sampled_from(
    [
        "session.id",
        "prompt.id",
        "event.name",
        "event.timestamp",
        "event.sequence",
        "skill.name",
        "request_id",
        "tool_use_id",
        "agent_id",
        "parent_agent_id",
        "enduser.id",
        "user.id",
        "agent",
        "yakiire.envelope_id",
        "skill",
        "model",
        "cost_usd",
        "input_tokens",
        "prompt",
        "success",
        "team",
        "is_eval",
        "emitted_at",
        "terminal.type",
        "skill_sha256",
        "duration_ms",
    ]
)
ANY_VALUE: st.SearchStrategy[dict[str, Any]] = st.one_of(
    st.text(max_size=12).map(lambda s: {"stringValue": s}),
    st.integers(min_value=-(2**70), max_value=2**70).map(lambda i: {"intValue": str(i)}),
    st.floats(allow_nan=False, allow_infinity=False).map(lambda f: {"doubleValue": f}),
    st.booleans().map(lambda b: {"boolValue": b}),
    st.just({}),
)
NAMES = st.sampled_from([*otel_allow.ALLOWLISTS, *otel_allow.HOOK_EVENTS, "junk", ""])
SCOPES = st.sampled_from([None, HOOK_SCOPE, SCOPE, "other"])


@SETTINGS
@given(
    JSON,
    st.dictionaries(st.text(max_size=12), JSON, max_size=5),
    st.one_of(st.none(), st.text(max_size=12)),
    st.integers(min_value=-5, max_value=2**45),
)
def test_decode_record_never_raises_and_has_one_outcome(
    record: object, resource: dict[str, object], scope: str | None, receive_ms: int
) -> None:
    result = decode_record(record, resource, scope, receive_ms)
    assert isinstance(result, Decoded)
    if result.record is None:
        assert result.dropped == 0


@SETTINGS
@given(
    st.lists(st.tuples(KEYS, ANY_VALUE), max_size=14),
    NAMES,
    SCOPES,
    st.one_of(st.none(), st.integers(min_value=-(2**63), max_value=2**63)),
)
def test_a_decoded_record_only_holds_allowlisted_clean_values(
    pairs: list[tuple[str, dict[str, Any]]], name: str, scope: str | None, nanos: int | None
) -> None:
    items = [{"key": key, "value": value} for key, value in pairs]
    record: dict[str, Any] = {"attributes": items, "eventName": name}
    if nanos is not None:
        record["timeUnixNano"] = str(nanos)
    result = decode(record, scope=scope)
    if result.record is None:
        assert result.dropped == 0
        return
    log_ = result.record
    allowed = otel_allow.HOOK_KEPT if scope == HOOK_SCOPE else otel_allow.ALLOWLISTS[name]
    assert set(log_.attrs) <= allowed
    assert not set(log_.attrs) & privacy.DENYLIST
    assert TS_RE.fullmatch(log_.ts)
    assert privacy.clean_token(log_.session_id, 128) == log_.session_id
    assert log_.source == ("hook" if scope == HOOK_SCOPE else "otel")
    assert result.dropped >= 0
    for _, raw in log_.user_candidates:
        assert raw not in repr(log_)


# --- imports ---------------------------------------------------------------------------------


def test_the_record_layer_imports_no_network_or_process_module() -> None:
    tree = ast.parse(Path(otlp_record.__file__).read_text(encoding="utf-8"))
    modules: set[str] = set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
            if node.module == "yakiire.telemetry":
                names.update(alias.name for alias in node.names)
    assert modules <= {
        "__future__",
        "collections.abc",
        "dataclasses",
        "typing",
        "yakiire.core.clock",
        "yakiire.telemetry",
        "yakiire.telemetry.pipeline_types",
    }
    assert names == {"otel_allow", "otel_resource", "otlp_value", "privacy"}
