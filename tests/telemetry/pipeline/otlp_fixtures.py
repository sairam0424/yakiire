"""Generic OTLP/JSON builders for the S05 pipeline tests (M1, unit U6).

Plain functions, no conftest. They build the dicts `json.loads` would return for an
`ExportLogsServiceRequest`, with int64 as decimal strings (the OTLP/JSON form). The canary values
are the spec ids (`ur-1`) and a sentinel that must never reach a database file.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping
from typing import Any

SENTINEL = "TOPSECRET-SENTINEL-1"
USER_REF = "ur-1"
PSEUDONYM_KEY = bytes(range(32))

Pairs = Mapping[str, object] | Iterable[tuple[str, object] | Mapping[str, Any]]


def any_value(x: object) -> dict[str, Any]:
    """The AnyValue object of a Python value; int64 goes out as a decimal string."""
    if x is None:
        return {}
    if isinstance(x, bool):
        return {"boolValue": x}
    if isinstance(x, int):
        return {"intValue": str(x)}
    if isinstance(x, float):
        return {"doubleValue": x}
    if isinstance(x, str):
        return {"stringValue": x}
    if isinstance(x, bytes):
        return {"bytesValue": base64.b64encode(x).decode("ascii")}
    if isinstance(x, list | tuple):
        return {"arrayValue": {"values": [any_value(item) for item in x]}}
    if isinstance(x, Mapping):
        return {"kvlistValue": {"values": [attr(str(k), v) for k, v in x.items()]}}
    raise TypeError(f"no AnyValue for {type(x).__name__}")


def attr(k: str, v: object) -> dict[str, Any]:
    """One `{key, value}` attribute."""
    return {"key": k, "value": any_value(v)}


def _attr_list(attrs: Pairs) -> list[dict[str, Any]]:
    """A mapping, `(key, value)` pairs (duplicates allowed) or ready attribute dicts."""
    pairs = attrs.items() if isinstance(attrs, Mapping) else attrs
    out: list[dict[str, Any]] = []
    for pair in pairs:
        if isinstance(pair, Mapping):
            out.append(dict(pair))
        else:
            out.append(attr(pair[0], pair[1]))
    return out


def log_record(
    name: str | None = None,
    attrs: Pairs = (),
    ts_iso: str | None = None,
    nano: int | str | None = None,
    body: object = None,
) -> dict[str, Any]:
    """One `logRecord`: `event.name` and `event.timestamp` attributes first, then `attrs`."""
    items: list[dict[str, Any]] = []
    if name is not None:
        items.append(attr("event.name", name))
    if ts_iso is not None:
        items.append(attr("event.timestamp", ts_iso))
    items.extend(_attr_list(attrs))
    record: dict[str, Any] = {"attributes": items}
    if nano is not None:
        record["timeUnixNano"] = str(nano)
    if body is not None:
        record["body"] = any_value(body)
    return record


def body_of(
    resource_attrs: Pairs, scope: str, records: Iterable[Mapping[str, Any]]
) -> dict[str, Any]:
    """A one-resource, one-scope `ExportLogsServiceRequest` body."""
    return {
        "resourceLogs": [
            {
                "resource": {"attributes": _attr_list(resource_attrs)},
                "scopeLogs": [{"scope": {"name": scope}, "logRecords": [dict(r) for r in records]}],
            }
        ]
    }


# --- the T2 body of S05 (spec lines 423 to 428), used by the record, body and store tests ---------

T2_SCOPE = "com.anthropic.claude_code.events"
T2_SESSION = "S1"
T2_PROMPT = "P1"
#: The `user.id` every T2 record carries. PROPOSAL: the spec names no value; a long id of its own
#: keeps the alias scenario of T2 (a later body with `user.id=u-9`) independent of this body.
T2_RECORD_USER_ID = "u-t2-record-5c3e91a7d40b"


def _t2_common(sequence: int, user_id: str) -> list[tuple[str, object]]:
    """The attributes each T2 record carries besides its event fields."""
    return [
        ("session.id", T2_SESSION),
        ("prompt.id", T2_PROMPT),
        ("event.sequence", sequence),
        ("user.id", user_id),
        ("terminal.type", "iTerm.app"),
    ]


def t2_body(
    *, resource_user_id: str = USER_REF, record_user_id: str = T2_RECORD_USER_ID
) -> dict[str, object]:
    """The body of T2: resource `claude-code` 2.1.332 with `enduser.id=ur-1`, three records.

    The two keyword arguments change only the raw ids (the resource `enduser.id` and the `user.id`
    of the three records); the canary tests use them to run the same body with unique long ids.

    R-a `skill_activated` (seq 0, with both `event.timestamp` and `timeUnixNano`), R-b
    `api_request` (seq 1, `cost_usd_micros` as the int64 string "221") and R-c `user_prompt` (seq 2,
    carrying the sentinel as `prompt` and `prompt_text`). PROPOSAL: the spec gives the timestamps
    of R-b and R-c only as "event.timestamp", so they are one and two seconds after R-a.
    """
    r_a = log_record(
        "skill_activated",
        _t2_common(0, record_user_id)
        + [
            ("skill.name", "alpha"),
            ("invocation_trigger", "user-slash"),
            ("skill.source", "projectSettings"),
        ],
        ts_iso="2026-11-26T10:00:00.000Z",
        nano="1795687200000000000",
    )
    r_b = log_record(
        "api_request",
        _t2_common(1, record_user_id)
        + [
            ("model", "claude-haiku-5-5"),
            ("cost_usd", 0.00022101),
            ("cost_usd_micros", 221),
            ("input_tokens", 4),
            ("output_tokens", 66),
            ("cache_read_tokens", 18431),
            ("cache_creation_tokens", 18667),
            ("request_id", "req-1"),
            ("query_source", "sdk"),
            ("skill.name", "alpha"),
            ("anthropic.provider", "bedrock"),
        ],
        ts_iso="2026-11-26T10:00:01.000Z",
    )
    r_c = log_record(
        "user_prompt",
        _t2_common(2, record_user_id)
        + [
            ("prompt", SENTINEL),
            ("prompt_text", SENTINEL),
            ("prompt_length", 20),
            ("command_name", "alpha"),
            ("command_source", "custom"),
        ],
        ts_iso="2026-11-26T10:00:02.000Z",
    )
    resource = [
        ("service.name", "claude-code"),
        ("service.version", "2.1.332"),
        ("enduser.id", resource_user_id),
    ]
    return dict(body_of(resource, T2_SCOPE, [r_a, r_b, r_c]))
