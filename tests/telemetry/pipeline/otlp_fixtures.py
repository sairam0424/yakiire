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
