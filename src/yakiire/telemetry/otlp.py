"""OTLP/JSON request body decode: `decode_logs` (S05 2.3, 4.5 and 5.3 steps 1 and 2).

The top layer of the OTLP decoder. It negotiates the content type and encoding, bounds the body,
parses the JSON, walks `resourceLogs` / `scopeLogs` / `logRecords` and hands every record to
`otlp_record.decode_record`. It owns no database and no clock beyond one read of the receive time.

Failures are `OtlpDecodeError(status, message)` with a fixed plain message that never holds payload
text, and they are raised outside any `except` block so the payload is not even kept as a chained
cause:

* 415: the media type (the part before `;`, stripped and lower-cased) is not `application/json`,
  or the encoding is neither absent, empty, `identity` nor `gzip`. Protobuf is 415 too: its
  decoder needs the `otlp-protobuf` extra, which a later milestone adds.
* 413: the wire body, or the inflated body, is over `otlp_value.MAX_BODY_BYTES`; more than
  `MAX_RECORDS_PER_BODY` records in one body.
* 400: corrupt gzip, invalid UTF-8, invalid JSON, a `NaN` / `Infinity` constant, nesting too deep
  for the parser, a top level that is not an object, or `resourceLogs`, `scopeLogs` or `logRecords`
  present but not a list.

An object without `resourceLogs` is a valid, empty result. The cap is read from the module
`otlp_value` at call time (no copy here), so a test can lower it with `monkeypatch.setattr`.

PROPOSALS where the spec is silent:

* `receive_ms` is an optional keyword (the spec signature has none): None reads
  `SystemClock().now_ms()` once at the top, so a caller written from the spec still works;
* an explicit JSON `null` for `resourceLogs`, `scopeLogs`, `logRecords`, `resource`, `scope` or
  their inner lists counts as absent, as protobuf JSON does for any field;
* a `resourceLogs` or `scopeLogs` item that is not an object is a 400 (the number of records it
  hides cannot be told), while a `logRecords` item that is not an object is one `bad_record`;
* the `charset` parameter is ignored: OTLP/JSON is UTF-8, anything else fails as invalid UTF-8 or
  invalid JSON;
* unknown fields at every level are skipped, int64 may be a decimal string or a JSON number.

Standard library, `core.clock` and the telemetry modules named below only: no http, socket,
subprocess or sqlite import. Nothing here is loaded by `import yakiire`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from yakiire.core.clock import SystemClock
from yakiire.telemetry import otlp_value, privacy
from yakiire.telemetry.otlp_record import decode_record
from yakiire.telemetry.pipeline_types import (
    DecodeResult,
    LogRecord,
    OtlpDecodeError,
    cap_unknown,
)

__all__ = ["JSON_TYPE", "MAX_RECORDS_PER_BODY", "PROTOBUF_TYPE", "decode_logs"]

#: More records than this in one body answer 413 (read at call time).
MAX_RECORDS_PER_BODY: int = 100_000
JSON_TYPE: Final[str] = "application/json"
PROTOBUF_TYPE: Final[str] = "application/x-protobuf"

_GZIP: Final[str] = "gzip"
_PLAIN_ENCODINGS: Final[frozenset[str]] = frozenset({"", "identity"})
#: Stands for "json.loads failed", so the failure is raised outside the `except` block.
_INVALID: Final[object] = object()


@dataclass(frozen=True, slots=True)
class _Block:
    """One `scopeLogs` item with the decoded attributes of its resource."""

    resource_attrs: dict[str, object]
    scope_name: str | None
    records: list[object]


def decode_logs(
    body: bytes,
    content_type: str | None,
    content_encoding: str | None,
    *,
    receive_ms: int | None = None,
) -> DecodeResult:
    """Decode one OTLP/JSON `ExportLogsServiceRequest` body; `OtlpDecodeError` when it is refused.

    `body` is the request body as received (still gzip when `content_encoding` says so),
    `receive_ms` the receive time in epoch milliseconds, used for a record that carries no time.
    `bytes_in` of the result is the wire size, `content_type` the normalised media type.
    """
    now_ms = SystemClock().now_ms() if receive_ms is None else receive_ms
    media_type = _media_type(content_type)
    raw = _plain_body(body, content_encoding)
    blocks = _blocks(_parse_json(raw))
    return _tally(blocks, now_ms, len(body), media_type)


def _media_type(content_type: str | None) -> str:
    """The normalised media type when it is JSON, else 415."""
    media = "" if content_type is None else content_type.split(";", 1)[0].strip().lower()
    if media == JSON_TYPE:
        return media
    if media == PROTOBUF_TYPE:
        raise OtlpDecodeError(415, "protobuf bodies are not supported")
    raise OtlpDecodeError(415, "unsupported content type")


def _plain_body(body: bytes, content_encoding: str | None) -> bytes:
    """The body without its content encoding, bounded before and after the inflate."""
    encoding = "" if content_encoding is None else content_encoding.strip().lower()
    if encoding != _GZIP and encoding not in _PLAIN_ENCODINGS:
        raise OtlpDecodeError(415, "unsupported content encoding")
    if len(body) > otlp_value.MAX_BODY_BYTES:
        raise OtlpDecodeError(413, "body too large")
    return otlp_value.inflate_bounded(body) if encoding == _GZIP else body


def _reject_constant(_name: str) -> object:
    """`parse_constant` hook: `NaN`, `Infinity` and `-Infinity` are not valid OTLP numbers."""
    raise ValueError("non-finite JSON constant")


def _parse_json(raw: bytes) -> Mapping[str, object]:
    """The top-level object of a strict UTF-8 JSON body, else 400."""
    parsed: object
    try:
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        parsed = _INVALID
    if parsed is _INVALID:
        raise OtlpDecodeError(400, "body is not valid JSON")
    if not isinstance(parsed, dict):
        raise OtlpDecodeError(400, "body must be a JSON object")
    return parsed


def _list_field(parent: Mapping[str, object], key: str) -> list[object]:
    """`parent[key]` as a list: absent or null is empty, any other type is 400."""
    value = parent.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise OtlpDecodeError(400, f"{key} must be a list")
    return value


def _object_items(parent: Mapping[str, object], key: str) -> list[Mapping[str, object]]:
    """The items of the list `parent[key]`, each of which has to be an object."""
    items: list[Mapping[str, object]] = []
    for item in _list_field(parent, key):
        if not isinstance(item, Mapping):
            raise OtlpDecodeError(400, f"{key} items must be objects")
        items.append(item)
    return items


def _object_field(parent: Mapping[str, object], key: str) -> Mapping[str, object]:
    """`parent[key]` as an object: absent or null is empty, any other type is 400."""
    value = parent.get(key)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise OtlpDecodeError(400, f"{key} must be an object")
    return value


def _scope_name(scope_log: Mapping[str, object]) -> str | None:
    """The scrubbed `scope.name` of a `scopeLogs` item, None when it has none."""
    name = _object_field(scope_log, "scope").get("name")
    if not isinstance(name, str):
        return None
    return otlp_value.clean_text(name) or None


def _blocks(root: Mapping[str, object]) -> list[_Block]:
    """The structure walk: every `scopeLogs` item with its resource, record count checked first."""
    blocks: list[_Block] = []
    total = 0
    for resource_log in _object_items(root, "resourceLogs"):
        attributes = _object_field(resource_log, "resource").get("attributes")
        resource_attrs = {} if attributes is None else otlp_value.decode_attributes(attributes)
        for scope_log in _object_items(resource_log, "scopeLogs"):
            records = _list_field(scope_log, "logRecords")
            total += len(records)
            if total > MAX_RECORDS_PER_BODY:
                raise OtlpDecodeError(413, "too many log records")
            blocks.append(_Block(resource_attrs, _scope_name(scope_log), records))
    return blocks


def _tally(blocks: list[_Block], receive_ms: int, wire_bytes: int, media_type: str) -> DecodeResult:
    """Decode every record in body order and add the outcomes up."""
    records: list[LogRecord] = []
    rejected: dict[str, int] = {}
    unknown: dict[str, int] = {}
    ignored = 0
    dropped = 0
    for block in blocks:
        for raw in block.records:
            outcome = decode_record(raw, block.resource_attrs, block.scope_name, receive_ms)
            if outcome.record is not None:
                records.append(outcome.record)
                dropped += outcome.dropped
            elif outcome.rejected_reason is not None:
                reason = outcome.rejected_reason
                rejected[reason] = rejected.get(reason, 0) + 1
            elif outcome.ignored_name is not None:
                ignored += 1
                name = privacy.safe_name(outcome.ignored_name)
                unknown[name] = unknown.get(name, 0) + 1
    return DecodeResult(
        records=tuple(records),
        rejected=rejected,
        ignored=ignored,
        attrs_dropped=dropped,
        unknown_events=cap_unknown(unknown),
        bytes_in=wire_bytes,
        content_type=media_type,
    )
