"""S05 pipeline M1, unit U8: `decode_logs`, the body-level OTLP/JSON decode.

Expected values are written out here from the S05 text (T2, 2.3, 4.5 and the failure-injection
list) and the unit contract, never taken from the module under test. Fixtures are plain functions of
`otlp_fixtures`; no conftest and no guard module is imported (this module is outside the four
judge-guard families). Faults are real: a gzip bomb, a lowered cap on the real `otlp_value`
attribute, truncated and corrupt bodies.
"""

from __future__ import annotations

import ast
import dataclasses
import gzip
import hashlib
import json
import tracemalloc
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.otlp_fixtures import SENTINEL, body_of, log_record, t2_body
from yakiire.core.clock import SystemClock, parse_utc
from yakiire.telemetry import otlp, otlp_value
from yakiire.telemetry.pipeline_types import HOOK_SCOPE, DecodeResult, OtlpDecodeError

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
SCOPE = "com.anthropic.claude_code.events"
JSON_TYPE = "application/json"
RECEIVE_MS = 1795687203456  # 2026-11-26T10:00:03.456Z
RECEIVE_TS = "2026-11-26T10:00:03.456Z"
T0 = "2026-11-26T10:00:00.000Z"
RESOURCE: list[tuple[str, object]] = [
    ("service.name", "claude-code"),
    ("service.version", "2.1.332"),
    ("enduser.id", "ur-1"),
]
OTLP_SOURCE = Path(__file__).resolve().parents[3] / "src" / "yakiire" / "telemetry" / "otlp.py"


def dump(value: object) -> bytes:
    return json.dumps(value).encode("utf-8")


def decode(
    body: bytes, content_type: str | None = JSON_TYPE, encoding: str | None = None
) -> DecodeResult:
    return otlp.decode_logs(body, content_type, encoding, receive_ms=RECEIVE_MS)


def failure(
    body: bytes, content_type: str | None = JSON_TYPE, encoding: str | None = None
) -> OtlpDecodeError:
    with pytest.raises(OtlpDecodeError) as caught:
        decode(body, content_type, encoding)
    return caught.value


def same_but_wire(left: DecodeResult, right: DecodeResult) -> None:
    """Two results are equal in everything except the wire size."""
    assert dataclasses.replace(left, bytes_in=0) == dataclasses.replace(right, bytes_in=0)


def otel_rec(
    name: str | None,
    extra: list[tuple[str, object]] | None = None,
    session: str = "S1",
    ts_iso: str | None = T0,
) -> dict[str, Any]:
    """An OTel record: `session.id` first, then `extra`."""
    return log_record(name, [("session.id", session), *(extra or [])], ts_iso=ts_iso)


def otel_body(records: list[dict[str, Any]]) -> dict[str, Any]:
    return body_of(RESOURCE, SCOPE, records)


def hook_record(
    event: str = "skill.loaded", agent: str = "claude-code", envelope_id: str = "E-1"
) -> dict[str, Any]:
    """A hook record the way the flush wraps an envelope: four renames, `event.name`, a body."""
    attrs: list[tuple[str, object]] = [
        ("session.id", "S1"),
        ("prompt.id", "P1"),
        ("schema", 1),
        ("enduser.id", "ur-1"),
        ("agent", agent),
        ("yakiire.envelope_id", envelope_id),
    ]
    return log_record(event, attrs, ts_iso=T0, body=event)


def records_body(count: int) -> bytes:
    """A body of `count` empty `logRecords` in one scope (each is a `no_event_name` reject)."""
    head = b'{"resourceLogs":[{"scopeLogs":[{"logRecords":['
    return head + b",".join([b"{}"] * count) + b"]}]}]}"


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


def with_unknown_fields(value: Any) -> Any:
    """The same body with an unknown field added to every object, at every level."""
    if isinstance(value, dict):
        out = {key: with_unknown_fields(item) for key, item in value.items()}
        out["unknownFutureField"] = {"nested": [1, 2, {"deep": True}]}
        return out
    if isinstance(value, list):
        return [with_unknown_fields(item) for item in value]
    return value


# --- the T2 body and its variants ---------------------------------------------------------------


def test_t2_body_decodes_to_three_records_and_six_dropped_attributes() -> None:
    raw = dump(t2_body())
    result = decode(raw)
    r_a, r_b, r_c = result.records
    assert [r.event_name for r in result.records] == [
        "skill_activated",
        "api_request",
        "user_prompt",
    ]
    assert [r.seq for r in result.records] == [0, 1, 2]
    assert [r.ts for r in result.records] == [
        "2026-11-26T10:00:00.000Z",
        "2026-11-26T10:00:01.000Z",
        "2026-11-26T10:00:02.000Z",
    ]
    assert result.attrs_dropped == 6  # R-a terminal.type; R-b 2; R-c prompt, prompt_text, terminal
    assert dict(result.rejected) == {}
    assert result.ignored == 0
    assert dict(result.unknown_events) == {}
    assert result.records_total == 3
    assert result.bytes_in == len(raw)
    assert result.content_type == JSON_TYPE
    for record in result.records:
        assert (record.source, record.session_id, record.prompt_id) == ("otel", "S1", "P1")
        assert (record.agent, record.agent_version) == ("claude-code", "2.1.332")
        assert (1, "ur-1") in record.user_candidates
    assert r_a.skill_key == "alpha"
    assert (r_b.attrs["cost_usd_micros"], r_b.attrs["input_tokens"], r_b.request_id) == (
        221,
        4,
        "req-1",
    )
    assert dict(r_c.attrs) == {
        "command_name": "alpha",
        "command_source": "custom",
        "prompt_length": 20,
    }


def test_the_sentinel_and_the_raw_user_id_never_reach_a_repr_of_the_result() -> None:
    result = decode(dump(t2_body()))
    assert SENTINEL not in repr(result)
    assert "ur-1" not in repr(result)  # user_candidates have repr=False


def test_numbers_instead_of_strings_and_unknown_extra_fields_give_identical_results() -> None:
    plain_body = dump(t2_body())
    numeric_body = dump(numeric_ints(t2_body()))
    extended_body = dump(with_unknown_fields(numeric_ints(t2_body())))
    assert b'"intValue": 4}' in numeric_body  # the variants really differ on the wire
    assert b'"timeUnixNano": 1795687200000000000' in numeric_body
    assert b"unknownFutureField" in extended_body
    plain = decode(plain_body)
    for variant_body in (numeric_body, extended_body):
        variant = decode(variant_body)
        assert variant.records == plain.records
        same_but_wire(plain, variant)
        assert variant.bytes_in == len(variant_body)


def test_gzip_body_equals_plain_body() -> None:
    raw = dump(t2_body())
    packed = gzip.compress(raw)
    plain = decode(raw)
    zipped = decode(packed, encoding="gzip")
    assert zipped.records == plain.records
    same_but_wire(plain, zipped)
    assert decode(packed, encoding=" GZip ").records == plain.records


def test_decoding_twice_gives_equal_independent_results() -> None:
    raw = dump(otel_body([otel_rec("user_prompt"), otel_rec("future_event")]))
    first, second = decode(raw), decode(raw)
    assert first == second
    assert first.rejected is not second.rejected  # nothing is shared between two calls
    assert first.unknown_events is not second.unknown_events


# --- content negotiation ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json; charset=utf-8",
        "Application/JSON",
        " APPLICATION/Json ;charset=UTF-8",
        "application/json;charset=utf-8;x=y",
        "application/json;",
    ],
)
def test_charset_parameter_and_upper_case_media_type_are_accepted(content_type: str) -> None:
    result = decode(b"{}", content_type)
    assert result.content_type == JSON_TYPE


def test_text_plain_is_415() -> None:
    assert failure(b"{}", "text/plain").status == 415
    assert failure(dump(t2_body()), "text/plain; charset=utf-8").status == 415


@pytest.mark.parametrize(
    "content_type",
    [
        None,
        "",
        "  ",
        "text/json",
        "application/jsonx",
        "application/json5",
        "application/xml",
        "application/json, text/plain",
        "multipart/form-data; boundary=x",
    ],
)
def test_other_or_missing_content_types_are_415(content_type: str | None) -> None:
    assert failure(b"{}", content_type).status == 415


@pytest.mark.parametrize(
    "content_type",
    [otlp.PROTOBUF_TYPE, "application/x-protobuf; charset=utf-8", "APPLICATION/X-PROTOBUF"],
)
def test_protobuf_is_415(content_type: str) -> None:
    assert otlp.PROTOBUF_TYPE == "application/x-protobuf"
    assert failure(b"{}", content_type).status == 415  # the type alone decides, the body is valid


@pytest.mark.parametrize(
    "encoding", ["br", "deflate", "zstd", "compress", "gzip, identity", "gzip,gzip", "x-gzip"]
)
def test_unknown_content_encoding_is_415(encoding: str) -> None:
    assert failure(b"{}", JSON_TYPE, encoding).status == 415


@pytest.mark.parametrize("encoding", [None, "", "identity", "IDENTITY", " identity "])
def test_identity_encoding_is_plain(encoding: str | None) -> None:
    raw = dump(t2_body())
    result = decode(raw, encoding=encoding)
    assert result.records == decode(raw).records
    assert len(result.records) == 3
    assert result.bytes_in == len(raw)


# --- malformed bodies ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b"",
        b"   ",
        b"not json",
        b'{"a": 1} trailing',
        b'{"resourceLogs": [}',
        b"\xef\xbb\xbf{}",  # a UTF-8 byte order mark is not JSON
        b"\xff\xfe{}",
        b'{"k": "\xc3\x28"}',  # invalid UTF-8 inside a string
        "{}".encode("utf-16"),
        b'{"a": ' + b"9" * 5000 + b"}",  # an integer past the interpreter's digit limit
        b"[" * 200_000,  # nesting deeper than the parser's recursion limit
    ],
    ids=lambda raw: f"{len(raw)}-bytes-{raw[:12]!r}",
)
def test_broken_json_is_400(raw: bytes) -> None:
    assert failure(raw).status == 400


@pytest.mark.parametrize(
    "raw",
    [
        b'{"resourceLogs": NaN}',
        b'{"x": Infinity}',
        b'{"x": -Infinity}',
        b'{"resourceLogs": [{"unknown": [1, NaN]}]}',
    ],
)
def test_nan_constant_is_400(raw: bytes) -> None:
    assert failure(raw).status == 400


@pytest.mark.parametrize(
    "raw", [b"[]", b'"x"', b"1", b"null", b"true", b"[{}]", b'[{"resourceLogs": []}]']
)
def test_top_level_array_is_400(raw: bytes) -> None:
    error = failure(raw)
    assert error.status == 400


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b'{"other": 1}',
        b'{"resourceLogs": []}',
        b'{"resourceLogs": null}',
        b'{"resourceLogs": [{}]}',
        b'{"resourceLogs": [{"scopeLogs": []}]}',
        b'{"resourceLogs": [{"scopeLogs": [{}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": []}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": null}]}]}',
    ],
)
def test_empty_object_is_an_empty_result(raw: bytes) -> None:
    result = decode(raw)
    assert result.records == ()
    assert dict(result.rejected) == {}
    assert (result.ignored, result.attrs_dropped, result.records_total) == (0, 0, 0)
    assert dict(result.unknown_events) == {}
    assert (result.bytes_in, result.content_type) == (len(raw), JSON_TYPE)


NOT_A_LIST: list[object] = [{}, "x", 1, 1.5, True, {"values": []}]


@pytest.mark.parametrize("bad", NOT_A_LIST)
def test_resource_logs_not_a_list_is_400(bad: object) -> None:
    assert failure(dump({"resourceLogs": bad})).status == 400


@pytest.mark.parametrize("bad", NOT_A_LIST)
def test_scope_logs_and_log_records_not_a_list_are_400(bad: object) -> None:
    assert failure(dump({"resourceLogs": [{"scopeLogs": bad}]})).status == 400
    assert failure(dump({"resourceLogs": [{"scopeLogs": [{"logRecords": bad}]}]})).status == 400


@pytest.mark.parametrize(
    "value",
    [
        {"resourceLogs": [1]},
        {"resourceLogs": ["x"]},
        {"resourceLogs": [[]]},
        {"resourceLogs": [{"scopeLogs": [None]}]},
        {"resourceLogs": [{"scopeLogs": ["x"]}]},
        {"resourceLogs": [{"resource": "x"}]},
        {"resourceLogs": [{"resource": {"attributes": {}}}]},
        {"resourceLogs": [{"resource": {"attributes": [1]}}]},
        {"resourceLogs": [{"scopeLogs": [{"scope": "x"}]}]},
    ],
)
def test_malformed_structure_below_the_lists_is_400(value: object) -> None:
    assert failure(dump(value)).status == 400


@pytest.mark.parametrize(
    "packed",
    [
        b"not gzip at all",
        b"",
        gzip.compress(dump(t2_body()))[:-6],  # truncated
        gzip.compress(dump(t2_body())) + b"junk",  # bytes after the member
    ],
    ids=["not-gzip", "empty", "truncated", "trailing-bytes"],
)
def test_corrupt_gzip_is_400(packed: bytes) -> None:
    assert failure(packed, encoding="gzip").status == 400


# --- the caps -----------------------------------------------------------------------------------


def test_gzip_bomb_past_the_cap_is_413_without_allocating_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cap = 64 * 1024
    inflated = 32 * 1024 * 1024
    monkeypatch.setattr(otlp_value, "MAX_BODY_BYTES", cap)
    bomb = gzip.compress(b"{" + b" " * inflated + b"}", compresslevel=9)
    assert len(bomb) < cap  # the wire check alone cannot stop it
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        error = failure(bomb, encoding="gzip")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert error.status == 413
    assert peak < 2 * 1024 * 1024  # a few chunks, never the 32 MiB


def test_undecoded_body_over_the_cap_is_413_through_the_same_attribute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert otlp_value.MAX_BODY_BYTES == 64 * 1024 * 1024  # the real cap, before the change
    monkeypatch.setattr(otlp_value, "MAX_BODY_BYTES", 1024)
    at_cap = b"{" + b" " * 1022 + b"}"
    assert len(at_cap) == 1024
    assert decode(at_cap).records == ()
    assert failure(b"{" + b" " * 1023 + b"}").status == 413
    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(64))
    assert failure(gzip.compress(noise), encoding="gzip").status == 413  # wire over the cap


def test_inflated_body_exactly_at_the_cap_passes_and_one_over_is_413(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(otlp_value, "MAX_BODY_BYTES", 1024)
    at_cap = gzip.compress(b"{" + b" " * 1022 + b"}")
    over = gzip.compress(b"{" + b" " * 1023 + b"}")
    assert decode(at_cap, encoding="gzip").records == ()
    assert failure(over, encoding="gzip").status == 413


def test_otlp_module_has_no_own_copy_of_the_cap() -> None:
    assert not hasattr(otlp, "MAX_BODY_BYTES")
    tree = ast.parse(OTLP_SOURCE.read_text(encoding="utf-8"))
    stored = {
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    read_through_module = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == "MAX_BODY_BYTES"
        and isinstance(n.value, ast.Name)
        and n.value.id == "otlp_value"
    ]
    literals = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}
    assert "MAX_BODY_BYTES" not in stored | imported
    assert read_through_module
    assert 64 * 1024 * 1024 not in literals


def test_too_many_records_is_413(monkeypatch: pytest.MonkeyPatch) -> None:
    assert otlp.MAX_RECORDS_PER_BODY == 100_000
    assert failure(records_body(100_001)).status == 413
    at_cap = decode(records_body(100_000))
    assert dict(at_cap.rejected) == {"no_event_name": 100_000}
    assert at_cap.records_total == 100_000


def test_the_record_count_adds_up_across_resources_and_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(otlp, "MAX_RECORDS_PER_BODY", 3)
    block: dict[str, Any] = {"scopeLogs": [{"logRecords": [{}, {}]}]}
    assert (
        decode(dump({"resourceLogs": [block, {"scopeLogs": [{"logRecords": [{}]}]}]})).records_total
        == 3
    )
    assert failure(dump({"resourceLogs": [block, block]})).status == 413
    split: dict[str, Any] = {"scopeLogs": [{"logRecords": [{}, {}]}, {"logRecords": [{}, {}]}]}
    assert failure(dump({"resourceLogs": [split]})).status == 413


# --- the walk -----------------------------------------------------------------------------------


def test_record_without_name_is_rejected_and_the_others_survive() -> None:
    nameless = log_record(None, [("session.id", "S1")], ts_iso=T0)
    skill = otel_rec("skill_activated", [("skill.name", "alpha")])
    result = decode(dump(otel_body([otel_rec("user_prompt"), nameless, skill])))
    assert [r.event_name for r in result.records] == ["user_prompt", "skill_activated"]
    assert dict(result.rejected) == {"no_event_name": 1}
    assert (result.ignored, result.records_total) == (0, 3)


@pytest.mark.parametrize("junk", [1, "x", [], None, True, 1.5])
def test_a_record_that_is_not_an_object_is_one_bad_record(junk: object) -> None:
    good = otel_rec("user_prompt")
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [junk, good]}]}]}
    result = decode(dump(body))
    assert len(result.records) == 1
    assert dict(result.rejected) == {"bad_record": 1}
    assert result.records_total == 2


def test_every_reject_reason_is_counted_by_name() -> None:
    no_session = log_record("user_prompt", [], ts_iso=T0)
    nameless = log_record(None, [("session.id", "S1")], ts_iso=T0)
    records = [no_session, no_session, nameless, otel_rec("future_event"), otel_rec("user_prompt")]
    result = decode(dump(otel_body(records)))
    assert dict(result.rejected) == {"bad_session_id": 2, "no_event_name": 1}
    assert (result.ignored, len(result.records), result.records_total) == (1, 1, 5)


def test_unknown_events_are_counted_by_safe_name_and_capped_at_64() -> None:
    names = [f"future_event_{i:02d}" for i in range(70)]
    records = [otel_rec(name) for name in names for _ in range(2)]
    result = decode(dump(otel_body([*records, otel_rec("user_prompt")])))
    assert result.ignored == 140  # exact beyond the cap
    assert len(result.unknown_events) == 64
    assert list(result.unknown_events) == names[:64]  # first seen, in body order
    assert set(result.unknown_events.values()) == {2}
    assert len(result.records) == 1
    assert result.records_total == 141


def test_hostile_event_name_is_hashed_in_unknown_events() -> None:
    hostile = "evil name\x1b[31m\n<script>alert(1)</script>"
    scrubbed = "evil name[31m<script>alert(1)</script>"  # the control characters are removed first
    long_name = "n" * 5000
    records = [otel_rec(hostile), otel_rec(long_name), otel_rec("fine_event_name")]
    result = decode(dump(otel_body(records)))
    first, second, third = list(result.unknown_events)
    assert first == "invalid:" + hashlib.sha256(scrubbed.encode()).hexdigest()[:12]
    assert second == "invalid:" + hashlib.sha256(("n" * 4096).encode()).hexdigest()[:12]
    assert third == "fine_event_name"
    assert result.ignored == 3
    assert "<script>" not in repr(result)


def test_hook_scope_records_decode_with_the_envelope_agent() -> None:
    hook_scope = {
        "scope": {"name": HOOK_SCOPE},
        "logRecords": [hook_record(), hook_record(envelope_id="E-2")],
    }
    flush = {"resourceLogs": [{"scopeLogs": [hook_scope]}]}  # no resource at all, like the flush
    other_resource = [{"key": "service.name", "value": {"stringValue": "other-tool"}}]
    with_resource = {
        "resourceLogs": [{"resource": {"attributes": other_resource}, "scopeLogs": [hook_scope]}]
    }
    for body in (flush, with_resource):
        result = decode(dump(body))
        first, second = result.records
        assert (first.source, first.event_name, first.agent) == (
            "hook",
            "skill.loaded",
            "claude-code",
        )
        assert (first.agent_version, first.session_id, first.prompt_id) == (None, "S1", "P1")
        assert (first.attrs["envelope_id"], second.attrs["envelope_id"]) == ("E-1", "E-2")
        assert (1, "ur-1") in first.user_candidates
        assert result.records_total == 2


def test_scopes_of_one_resource_are_decoded_by_their_own_scope_name() -> None:
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]}
    body = {
        "resourceLogs": [
            {
                "resource": resource,
                "scopeLogs": [
                    {"scope": {"name": SCOPE}, "logRecords": [otel_rec("user_prompt")]},
                    {"scope": {"name": HOOK_SCOPE}, "logRecords": [hook_record()]},
                    {"logRecords": [otel_rec("user_prompt", session="S9")]},  # no scope at all
                ],
            }
        ]
    }
    result = decode(dump(body))
    assert [(r.source, r.session_id) for r in result.records] == [
        ("otel", "S1"),
        ("hook", "S1"),
        ("otel", "S9"),
    ]


def test_two_resources_keep_their_own_agent_and_version() -> None:
    other = [("service.name", "other-tool"), ("service.version", "1.0.0")]
    ours = [("service.name", "claude-code"), ("service.version", "2.1.332"), ("enduser.id", "ur-2")]
    first = body_of(other, SCOPE, [otel_rec("user_prompt", session="SA")])["resourceLogs"][0]
    second = body_of(ours, SCOPE, [otel_rec("user_prompt", session="SB")])["resourceLogs"][0]
    result = decode(dump({"resourceLogs": [first, second]}))
    assert [(r.session_id, r.agent, r.agent_version) for r in result.records] == [
        ("SA", "unknown", "1.0.0"),
        ("SB", "claude-code", "2.1.332"),
    ]
    assert result.records[0].user_candidates == ()
    assert (1, "ur-2") in result.records[1].user_candidates


def test_receive_ms_is_the_last_time_fallback_and_defaults_to_the_clock() -> None:
    undated = log_record("user_prompt", [("session.id", "S1")])
    raw = dump(otel_body([undated, otel_rec("user_prompt", ts_iso=T0)]))
    assert [r.ts for r in decode(raw).records] == [RECEIVE_TS, T0]
    before = SystemClock().now_ms()
    defaulted = otlp.decode_logs(raw, JSON_TYPE, None)
    after = SystemClock().now_ms()
    assert before <= parse_utc(defaulted.records[0].ts) <= after
    assert defaulted.records[1].ts == T0
    zero = otlp.decode_logs(raw, JSON_TYPE, None, receive_ms=0)  # an explicit 0 is not "no value"
    assert zero.records[0].ts == "1970-01-01T00:00:00.000Z"
    positional: Any = otlp.decode_logs  # receive_ms is keyword only
    with pytest.raises(TypeError):
        positional(raw, JSON_TYPE, None, RECEIVE_MS)


def test_bytes_in_is_the_wire_size_and_content_type_is_reported() -> None:
    raw = dump(t2_body())
    packed = gzip.compress(raw)
    assert len(packed) != len(raw)
    plain = decode(raw, "application/json; charset=utf-8")
    zipped = decode(packed, "APPLICATION/JSON", "gzip")
    assert plain.bytes_in == len(raw)
    assert zipped.bytes_in == len(packed)
    assert plain.content_type == zipped.content_type == JSON_TYPE


# --- privacy and hygiene ------------------------------------------------------------------------


def _sentinel_cases() -> list[tuple[bytes, str | None, str | None]]:
    marker = SENTINEL.encode()
    packed = gzip.compress(b'{"secret": "' + marker + b'"}')
    return [
        (b'{"resourceLogs": "' + marker + b'"}', JSON_TYPE, None),
        (b'{"secret": "' + marker + b'", "x": NaN}', JSON_TYPE, None),
        (b'{"secret": "' + marker + b'"', JSON_TYPE, None),
        (marker + b"\xff", JSON_TYPE, None),
        (b'["' + marker + b'"]', JSON_TYPE, None),
        (b'{"resourceLogs": [{"scopeLogs": ["' + marker + b'"]}]}', JSON_TYPE, None),
        (b'{"resourceLogs": [{"resource": {"attributes": "' + marker + b'"}}]}', JSON_TYPE, None),
        (b'{"resourceLogs": ["' + marker + b'"]}', JSON_TYPE, None),
        (packed[:-5], JSON_TYPE, "gzip"),
        (b"{}", SENTINEL + "/x", None),
        (b"{}", JSON_TYPE, SENTINEL),
        (marker, otlp.PROTOBUF_TYPE, None),
    ]


@pytest.mark.parametrize(("raw", "content_type", "encoding"), _sentinel_cases())
def test_error_messages_never_contain_body_text(
    raw: bytes, content_type: str | None, encoding: str | None
) -> None:
    error = failure(raw, content_type, encoding)
    assert SENTINEL not in str(error)
    assert SENTINEL not in repr(error)
    assert error.args == (str(error),)
    assert error.__context__ is None or error.__suppress_context__  # no payload as a chained cause


def test_otlp_module_imports_no_network_process_or_database_module() -> None:
    tree = ast.parse(OTLP_SOURCE.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            roots.add(node.module.split(".")[0])
    forbidden = {"http", "socket", "subprocess", "sqlite3", "urllib", "ssl", "asyncio", "threading"}
    assert not roots & forbidden


# --- properties ---------------------------------------------------------------------------------

_KEYS = st.sampled_from(
    ["resourceLogs", "scopeLogs", "logRecords", "resource", "scope", "attributes", "name", "key"]
) | st.text(max_size=4)
_JSON_VALUES = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(-(10**20), 10**20)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=8),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(_KEYS, children, max_size=5),
    max_leaves=25,
)


@SETTINGS
@given(value=_JSON_VALUES)
def test_any_json_value_is_a_result_or_a_400(value: object) -> None:
    raw = dump(value)
    try:
        result = decode(raw)
    except OtlpDecodeError as error:
        assert error.status == 400
        return
    assert result.bytes_in == len(raw)
    assert result.content_type == JSON_TYPE


@SETTINGS
@given(
    kinds=st.lists(
        st.sampled_from(["good", "nameless", "unknown", "no_session", "junk"]), max_size=30
    )
)
def test_every_record_is_counted_exactly_once(kinds: list[str]) -> None:
    by_kind: dict[str, object] = {
        "good": otel_rec("user_prompt"),
        "nameless": log_record(None, [("session.id", "S1")], ts_iso=T0),
        "unknown": otel_rec("future_event"),
        "no_session": log_record("user_prompt", [], ts_iso=T0),
        "junk": 7,
    }
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [by_kind[kind] for kind in kinds]}]}]}
    result = decode(dump(body))
    assert result.records_total == len(kinds)
    assert len(result.records) == kinds.count("good")
    assert result.ignored == kinds.count("unknown")
    assert result.rejected.get("no_event_name", 0) == kinds.count("nameless")
    assert result.rejected.get("bad_session_id", 0) == kinds.count("no_session")
    assert result.rejected.get("bad_record", 0) == kinds.count("junk")
