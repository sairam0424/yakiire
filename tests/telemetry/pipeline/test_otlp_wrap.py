"""S05 pipeline M1, unit U9: `wrap_envelopes`, the hook envelope to OTLP/JSON logs wrapper.

The wire form is checked against the S05 4.2 text and the unit contract written out here, and every
round trip goes through the real `otlp.decode_logs`, so a wrapper and a decoder that drift apart
fail together. Envelopes of the shipped emitter come from `hook.build_envelope`. No conftest and no
guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import string
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.otlp_fixtures import SENTINEL
from yakiire.core.clock import format_utc_ms
from yakiire.telemetry import hook, otlp, privacy
from yakiire.telemetry.otlp_wrap import wrap_envelopes
from yakiire.telemetry.pipeline_types import HOOK_SCOPE, DecodeResult, PayloadRejected

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
JSON_TYPE = "application/json"
RECEIVE_MS = 1795687203456  # 2026-11-26T10:00:03.456Z, a time no envelope below uses
BASE_MS = 1795687203600  # 2026-11-26T10:00:03.600Z
BASE_STAMP = "2026-11-26T10:00:03.600Z"
BASE_NANOS = "1795687203600000000"
SKILL_SHA = hashlib.sha256(b"alpha").hexdigest()

#: The HookEnvelope fields the decoder turns into columns of the record (S05 4.3), written out.
CONSUMED_FIELDS = frozenset(
    {"emitted_at", "event", "session_id", "prompt_id", "agent", "user_ref", "team", "is_eval"}
)
CANONICAL_EVENTS = (
    "session.started",
    "session.ended",
    "skill.agent_chosen",
    "skill.loaded",
    "skill.load_failed",
    "skill.user_typed",
    "skill.shell_injected",
    "subagent.started",
    "subagent.stopped",
    "tool.called",
)

#: One valid envelope with every kind of value, in envelope order.
BASE: dict[str, object] = {
    "schema": 1,
    "envelope_id": "01HZX3K8Q1V5N7M2R4T6W8Y0AB",
    "emitted_at": BASE_STAMP,
    "agent": "claude-code",
    "event": "skill.loaded",
    "session_id": "S1",
    "prompt_id": "P1",
    "tool_use_id": "toolu_01",
    "skill": "alpha",
    "skill_version": "1.2.3",
    "skill_sha256": SKILL_SHA,
    "has_args": True,
    "args_len": 12,
    "success": True,
    "duration_ms": 0,
    "user_ref": "ur-1",
    "team": "team-a",
    "is_eval": False,
}


def decode(envelopes: Sequence[Mapping[str, object]]) -> DecodeResult:
    return otlp.decode_logs(wrap_envelopes(envelopes), JSON_TYPE, None, receive_ms=RECEIVE_MS)


def log_records(body: bytes) -> list[dict[str, Any]]:
    parsed = json.loads(body)
    records: list[dict[str, Any]] = parsed["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    return records


def wire_attributes(record: Mapping[str, Any]) -> dict[str, Any]:
    """The wire attributes of one logRecord as key -> AnyValue object."""
    return {item["key"]: item["value"] for item in record["attributes"]}


def kept_fields(envelope: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in envelope.items() if key not in CONSUMED_FIELDS}


def assert_round_trip(result: DecodeResult, envelopes: Sequence[Mapping[str, object]]) -> None:
    """Every envelope became one clean LogRecord, in order, with nothing rejected or dropped."""
    assert result.rejected == {}
    assert result.ignored == 0
    assert result.attrs_dropped == 0
    assert len(result.records) == len(envelopes)
    for record, envelope in zip(result.records, envelopes, strict=True):
        assert record.source == "hook"
        assert record.event_name == envelope["event"]
        assert record.ts == envelope["emitted_at"]
        assert record.seq is None
        assert record.session_id == envelope["session_id"]
        assert record.prompt_id == envelope.get("prompt_id")
        assert record.agent == envelope["agent"]
        assert record.agent_id == envelope.get("agent_id")
        assert record.tool_use_id == envelope.get("tool_use_id")
        assert record.skill_key == envelope.get("skill")
        assert record.team_key == envelope.get("team")
        assert record.is_eval == envelope["is_eval"]
        assert record.user_candidates == ((1, envelope["user_ref"]),)
        assert dict(record.attrs) == kept_fields(envelope)


# --- the wire form -------------------------------------------------------------------------------


def test_wrapper_shape_one_scope_named_yakiire_hook_and_no_resource() -> None:
    other = {**BASE, "envelope_id": "01HZX3K8Q1V5N7M2R4T6W8Y0AC", "event": "session.started"}
    body = wrap_envelopes([BASE, other])
    parsed = json.loads(body)
    assert list(parsed) == ["resourceLogs"]
    resource_logs = parsed["resourceLogs"]
    assert len(resource_logs) == 1
    assert list(resource_logs[0]) == ["scopeLogs"]  # no "resource" key at all
    scopes = resource_logs[0]["scopeLogs"]
    assert len(scopes) == 1
    assert scopes[0]["scope"] == {"name": "yakiire.hook"}
    assert HOOK_SCOPE == "yakiire.hook"
    assert len(scopes[0]["logRecords"]) == 2
    assert body == json.dumps(parsed, separators=(",", ":")).encode("utf-8")  # compact, UTF-8


def test_int_values_are_decimal_strings_on_the_wire_and_bools_stay_bools() -> None:
    envelope = {**BASE, "ratio": 0.5, "big": 2**62}
    body = wrap_envelopes([envelope])
    values = wire_attributes(log_records(body)[0])
    assert values["has_args"] == {"boolValue": True}
    assert values["success"] == {"boolValue": True}
    assert values["is_eval"] == {"boolValue": False}
    assert values["args_len"] == {"intValue": "12"}
    assert values["duration_ms"] == {"intValue": "0"}
    assert values["schema"] == {"intValue": "1"}
    assert values["big"] == {"intValue": "4611686018427387904"}
    assert values["ratio"] == {"doubleValue": 0.5}
    assert values["session.id"] == {"stringValue": "S1"}
    assert b'{"key":"args_len","value":{"intValue":"12"}}' in body


def test_the_four_renames_and_event_timestamp() -> None:
    record = log_records(wrap_envelopes([BASE]))[0]
    values = wire_attributes(record)
    assert values["enduser.id"] == {"stringValue": "ur-1"}
    assert values["session.id"] == {"stringValue": "S1"}
    assert values["prompt.id"] == {"stringValue": "P1"}
    assert values["yakiire.envelope_id"] == {"stringValue": "01HZX3K8Q1V5N7M2R4T6W8Y0AB"}
    for old in ("user_ref", "session_id", "prompt_id", "envelope_id"):
        assert old not in values
    assert values["event.name"] == {"stringValue": "skill.loaded"}
    assert values["event.timestamp"] == {"stringValue": BASE_STAMP}
    assert record["body"] == {"stringValue": "skill.loaded"}
    assert record["timeUnixNano"] == BASE_NANOS
    # event.name and event.timestamp first, then the envelope in its own order, renames in place
    assert [item["key"] for item in record["attributes"]] == [
        "event.name",
        "event.timestamp",
        "schema",
        "yakiire.envelope_id",
        "agent",
        "session.id",
        "prompt.id",
        "tool_use_id",
        "skill",
        "skill_version",
        "skill_sha256",
        "has_args",
        "args_len",
        "success",
        "duration_ms",
        "enduser.id",
        "team",
        "is_eval",
    ]


def test_unknown_envelope_keys_pass_through_and_the_decoder_drops_and_counts_them() -> None:
    envelope = {**BASE, "bogus_key": "x", "second_unknown": 7, "prompt": SENTINEL}
    body = wrap_envelopes([envelope])
    values = wire_attributes(log_records(body)[0])
    assert values["bogus_key"] == {"stringValue": "x"}
    assert values["second_unknown"] == {"intValue": "7"}
    assert values["prompt"] == {"stringValue": SENTINEL}  # the wrapper never filters
    result = otlp.decode_logs(body, JSON_TYPE, None, receive_ms=RECEIVE_MS)
    assert result.attrs_dropped == 3  # two unknown keys and the denylisted one
    assert len(result.records) == 1
    assert dict(result.records[0].attrs) == kept_fields(BASE)
    assert SENTINEL not in repr(result)


# --- the round trip ------------------------------------------------------------------------------


def _token(max_size: int = 24) -> st.SearchStrategy[str]:
    """A name every allowlist of the decoder accepts: one letter or digit, then `._-` and more."""
    head = st.sampled_from(string.ascii_letters + string.digits)
    rest = st.text(alphabet=string.ascii_letters + string.digits + "._-", max_size=max_size - 1)
    return st.tuples(head, rest).map("".join)


def _stamp(moment: datetime) -> str:
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"


_REQUIRED: dict[str, st.SearchStrategy[Any]] = {
    "schema": st.just(1),
    "envelope_id": st.text(alphabet="0123456789ABCDEFGHJKMNPQRSTVWXYZ", min_size=26, max_size=26),
    "emitted_at": st.datetimes(
        min_value=datetime(2001, 1, 1), max_value=datetime(2099, 12, 31)
    ).map(_stamp),
    "agent": _token(),
    "event": st.sampled_from(CANONICAL_EVENTS),
    "session_id": _token(40),
    "has_args": st.booleans(),
    "args_len": st.integers(min_value=0, max_value=4096),
    "user_ref": _token(40),
    "is_eval": st.booleans(),
}
_OPTIONAL: dict[str, st.SearchStrategy[Any]] = {
    "prompt_id": _token(40),
    "agent_id": _token(40),
    "tool_use_id": _token(40),
    "skill": _token(),
    "skill_version": _token(),
    "skill_sha256": st.binary(min_size=32, max_size=32).map(bytes.hex),
    "expansion_type": st.just("slash_command"),
    "command_source": _token(),
    "invoked_by": st.sampled_from(("user", "claude", "other")),
    "success": st.booleans(),
    "duration_ms": st.integers(min_value=0, max_value=10**9),
    "tool_name": _token(),
    "mcp_server": _token(),
    "source": _token(),
    "model": _token(),
    "reason": _token(),
    "agent_type": _token(),
    "team": _token(),
}


def _in_envelope_order(fields: dict[str, Any]) -> dict[str, object]:
    return {key: fields[key] for key in privacy.ENVELOPE_FIELDS if key in fields}


ENVELOPES = st.fixed_dictionaries(_REQUIRED, optional=_OPTIONAL).map(_in_envelope_order)


def test_the_strategy_covers_every_envelope_field() -> None:
    assert set(_REQUIRED) | set(_OPTIONAL) == set(privacy.ENVELOPE_FIELDS)
    assert set(_REQUIRED).isdisjoint(_OPTIONAL)


@SETTINGS
@given(envelope=ENVELOPES)
def test_round_trip_property_for_valid_envelopes(envelope: dict[str, object]) -> None:
    assert_round_trip(decode([envelope]), [envelope])


@SETTINGS
@given(envelopes=st.lists(ENVELOPES, min_size=0, max_size=6))
def test_round_trip_property_for_a_batch_keeps_count_and_order(
    envelopes: list[dict[str, object]],
) -> None:
    assert_round_trip(decode(envelopes), envelopes)


def _context(index: int) -> hook.EmitterContext:
    now_ms = BASE_MS + index
    return hook.EmitterContext(
        agent="claude-code",
        user_ref="ur-1",
        now_ms=now_ms,
        envelope_id=hook.new_envelope_id(now_ms),
        team="team-a",
        installed={"alpha": {"version": "1.2.3", "sha256": SKILL_SHA}},
        is_eval=False,
    )


def _skill_payload(name: str, response: dict[str, object] | None = None) -> dict[str, object]:
    payload: dict[str, object] = {
        "hook_event_name": name,
        "tool_name": "Skill",
        "session_id": "S1",
        "prompt_id": "P1",
        "tool_use_id": "toolu_01",
        "tool_input": {"skill": "alpha", "args": "go"},
    }
    if response is not None:
        payload["tool_response"] = response
        payload["duration_ms"] = 42
    return payload


SHIPPED_PAYLOADS: dict[str, dict[str, object]] = {
    "session.started": {
        "hook_event_name": "SessionStart",
        "session_id": "S1",
        "source": "startup",
        "model": "claude-opus",
    },
    "session.ended": {"hook_event_name": "SessionEnd", "session_id": "S1", "reason": "clear"},
    "skill.agent_chosen": _skill_payload("PreToolUse"),
    "skill.loaded": _skill_payload("PostToolUse", {"success": True}),
    "skill.load_failed": _skill_payload("PostToolUseFailure", {"success": False}),
    "skill.user_typed": {
        "hook_event_name": "UserPromptExpansion",
        "expansion_type": "slash_command",
        "command_name": "alpha",
        "command_source": "custom",
        "command_args": "x y",
        "session_id": "S1",
    },
    "skill.shell_injected": {
        "hook_event_name": "PreSkillShellCommand",
        "command_name": "alpha",
        "command_source": "plugin",
        "invoked_by": "claude",
        "session_id": "S1",
    },
    "subagent.started": {
        "hook_event_name": "SubagentStart",
        "session_id": "S1",
        "agent_id": "ag-1",
        "agent_type": "explore",
    },
    "subagent.stopped": {
        "hook_event_name": "SubagentStop",
        "session_id": "S1",
        "agent_id": "ag-1",
        "agent_type": "explore",
    },
    "tool.called": {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "mcp_server": {"name": "my-server"},
        "session_id": "S1",
        "tool_use_id": "toolu_02",
    },
}


def _shipped_envelope(event: str, index: int) -> dict[str, object]:
    envelope = hook.build_envelope(SHIPPED_PAYLOADS[event], _context(index))
    assert envelope is not None
    assert envelope["event"] == event
    return envelope


def test_the_shipped_payload_table_names_all_ten_canonical_events() -> None:
    assert tuple(SHIPPED_PAYLOADS) == CANONICAL_EVENTS


@pytest.mark.parametrize("event", CANONICAL_EVENTS)
def test_every_event_of_the_shipped_emitter_round_trips(event: str) -> None:
    envelope = _shipped_envelope(event, 0)
    assert_round_trip(decode([envelope]), [envelope])


def test_all_ten_shipped_events_in_one_body_keep_their_order() -> None:
    envelopes = [_shipped_envelope(event, index) for index, event in enumerate(CANONICAL_EVENTS)]
    result = decode(envelopes)
    assert_round_trip(result, envelopes)
    assert tuple(record.event_name for record in result.records) == CANONICAL_EVENTS


def test_batch_of_500_keeps_order() -> None:
    envelopes = [
        {
            **BASE,
            "envelope_id": f"E{index:04d}",
            "emitted_at": format_utc_ms(BASE_MS + index),
            "session_id": f"S{index % 7}",
            "event": CANONICAL_EVENTS[index % len(CANONICAL_EVENTS)],
        }
        for index in range(500)
    ]
    result = decode(envelopes)
    assert result.records_total == 500
    assert_round_trip(result, envelopes)
    assert [record.attrs["envelope_id"] for record in result.records] == [
        f"E{index:04d}" for index in range(500)
    ]
    assert [record.ts for record in result.records] == [
        format_utc_ms(BASE_MS + index) for index in range(500)
    ]


def test_wrapped_body_decodes_through_gzip_too() -> None:
    envelopes = [_shipped_envelope(event, index) for index, event in enumerate(CANONICAL_EVENTS)]
    body = wrap_envelopes(envelopes)
    packed = gzip.compress(body)
    plain = otlp.decode_logs(body, JSON_TYPE, None, receive_ms=RECEIVE_MS)
    zipped = otlp.decode_logs(
        packed, "application/json; charset=utf-8", "gzip", receive_ms=RECEIVE_MS
    )
    assert zipped.bytes_in == len(packed)
    assert dataclasses.replace(plain, bytes_in=0) == dataclasses.replace(zipped, bytes_in=0)
    assert_round_trip(zipped, envelopes)


def test_time_comes_from_time_unix_nano_when_event_timestamp_is_missing() -> None:
    parsed = json.loads(wrap_envelopes([BASE]))
    record = parsed["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    record["attributes"] = [
        item for item in record["attributes"] if item["key"] != "event.timestamp"
    ]
    variant = json.dumps(parsed).encode("utf-8")
    result = otlp.decode_logs(variant, JSON_TYPE, None, receive_ms=RECEIVE_MS)
    assert [rec.ts for rec in result.records] == [BASE_STAMP]


# --- what the wrapper refuses and what it passes on ----------------------------------------------


def _without(envelope: Mapping[str, object], key: str) -> dict[str, object]:
    return {name: value for name, value in envelope.items() if name != key}


BAD_ENVELOPES: dict[str, dict[str, object]] = {
    "emitted_at missing": _without(BASE, "emitted_at"),
    "emitted_at none": {**BASE, "emitted_at": None},
    "emitted_at a number": {**BASE, "emitted_at": BASE_MS},
    "emitted_at empty": {**BASE, "emitted_at": ""},
    "emitted_at without Z": {**BASE, "emitted_at": "2026-11-26T10:00:03.600"},
    "emitted_at with an offset": {**BASE, "emitted_at": "2026-11-26T10:00:03.600+00:00"},
    "emitted_at impossible date": {**BASE, "emitted_at": "2026-02-31T00:00:00.000Z"},
    "emitted_at not a time": {**BASE, "emitted_at": SENTINEL},
    "emitted_at before 1970": {**BASE, "emitted_at": "1969-12-31T23:59:59.000Z"},
    "event missing": _without(BASE, "event"),
    "event empty": {**BASE, "event": ""},
    "event a number": {**BASE, "event": 3},
    "session_id missing": _without(BASE, "session_id"),
    "session_id empty": {**BASE, "session_id": ""},
    "session_id a number": {**BASE, "session_id": 7},
}


@pytest.mark.parametrize("envelope", list(BAD_ENVELOPES.values()), ids=list(BAD_ENVELOPES))
def test_bad_emitted_at_raises_payload_rejected(envelope: dict[str, object]) -> None:
    with pytest.raises(PayloadRejected) as caught:
        wrap_envelopes([BASE, envelope])  # one bad envelope refuses the whole body
    assert SENTINEL not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")])
def test_a_number_that_is_not_finite_raises_payload_rejected(number: float) -> None:
    with pytest.raises(PayloadRejected):
        wrap_envelopes([{**BASE, "ratio": number}])


def test_a_none_value_skips_the_attribute() -> None:
    envelope = {**BASE, "tool_name": None, "bogus_key": None}
    values = wire_attributes(log_records(wrap_envelopes([envelope]))[0])
    assert "tool_name" not in values
    assert "bogus_key" not in values
    result = decode([envelope])
    assert result.attrs_dropped == 0


def test_nested_values_are_carried_so_the_decoder_counts_them() -> None:
    deep: object = 1
    for _ in range(60):
        deep = [deep]
    envelope = {
        **BASE,
        "extra_list": [1, "a", None, {"k": True}],
        "extra_map": {"a": {"b": 1}},
        "extra_deep": deep,
    }
    result = decode([envelope])
    assert result.attrs_dropped == 3  # the allowlist holds none of them, none is a scalar
    assert len(result.records) == 1
    assert dict(result.records[0].attrs) == kept_fields(BASE)


def test_a_stray_wire_name_key_never_takes_the_place_of_an_id() -> None:
    envelope = {
        "event.name": "tool.called",
        "session.id": "evil-session",
        "enduser.id": "evil-user",
        "yakiire.envelope_id": "evil-envelope",
        "event.timestamp": "2001-01-01T00:00:00.000Z",
        **BASE,
    }
    result = decode([envelope])
    assert len(result.records) == 1
    record = result.records[0]
    assert record.session_id == "S1"
    assert record.event_name == "skill.loaded"
    assert record.ts == BASE_STAMP
    assert record.user_candidates == ((1, "ur-1"),)
    assert record.attrs["envelope_id"] == BASE["envelope_id"]


def test_the_body_is_ascii_json_and_a_lone_surrogate_does_not_fail() -> None:
    envelope = {**BASE, "note": "caf\u00e9 \ud800 end"}
    body = wrap_envelopes([envelope])
    assert body.isascii()
    assert wrap_envelopes([envelope]) == body  # deterministic
    result = otlp.decode_logs(body, JSON_TYPE, None, receive_ms=RECEIVE_MS)
    assert result.attrs_dropped == 1  # the unknown key
    assert len(result.records) == 1


def test_no_envelopes_is_an_empty_but_valid_body() -> None:
    body = wrap_envelopes([])
    assert log_records(body) == []
    result = otlp.decode_logs(body, JSON_TYPE, None, receive_ms=RECEIVE_MS)
    assert result.records_total == 0
