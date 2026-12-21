"""Hook envelopes wrapped as one OTLP/JSON logs request (S05 4.2 flush shape, M1 unit U9).

`wrap_envelopes` is the writer side of the one decoder: the flush of the hook spool and the local
drain both turn envelopes into this body and give it to `otlp.decode_logs`, so local mode and the
receiver read hook events through the same code. The body has ONE `resourceLogs` entry without a
`resource` (hook records carry no resource) and ONE `scopeLogs` entry named `HOOK_SCOPE`.

Per envelope there is one `logRecord`:

* `timeUnixNano` is `emitted_at` in nanoseconds, as a decimal string (the OTLP/JSON int64 form);
* `body` is the `event` as a string and the attributes start with `event.name` and
  `event.timestamp`, which carry `event` and `emitted_at` (so those two keys are not repeated);
* the four renames of the spec: `user_ref` to `enduser.id`, `session_id` to `session.id`,
  `prompt_id` to `prompt.id`, `envelope_id` to `yakiire.envelope_id`;
* every other key goes out verbatim in envelope order, unknown keys too. The wrapper never filters:
  the allowlist, the casts and the count of dropped attributes belong to the decoder alone.

AnyValue typing: `bool` is checked before `int` (a bool is an int in Python), an `int` is an
`intValue` DECIMAL STRING, a `float` a `doubleValue`, a `str` a `stringValue`. A `None` value skips
the attribute. A list or mapping value is carried as an array or key/value list down to the
decoder's depth cap, so the decoder, not the wrapper, drops it and counts it.

An envelope whose `emitted_at` is not a `...Z` timestamp (or lies before 1970), whose `event` or
`session_id` is missing or empty, or that holds a number that is not finite raises
`PayloadRejected`. The message names the field and never the value, and the error is raised outside
any `except` block so the value is not even kept as a chained cause.

PROPOSALS where the spec is silent:

* `event` and `emitted_at` are not repeated as attributes (`event.name` and `event.timestamp` carry
  them), so a decoder that finds no `event.timestamp` reads the time from `timeUnixNano`;
* an envelope key that equals one of the wire names (`event.name`, `event.timestamp`,
  `enduser.id`, `session.id`, `prompt.id`, `yakiire.envelope_id`) is not copied, so a stray key
  can never take the place of an id the wrapper wrote;
* the JSON text is ASCII (`\\uXXXX` escapes), which is valid UTF-8 and cannot fail on a lone
  surrogate.

Standard library, `core.clock` and the telemetry modules named below only: no network import and
no process start. Nothing here is loaded by `import yakiire`, the hook emitter or any registered
command.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from typing import Final

from yakiire.core.clock import parse_utc
from yakiire.telemetry import otlp_value
from yakiire.telemetry.pipeline_types import HOOK_SCOPE, PayloadRejected

__all__ = ["wrap_envelopes"]

_NS_PER_MS: Final[int] = 1_000_000

#: Envelope field -> wire attribute: the four renames the flush applies (S05 4.2).
_RENAMES: Final[Mapping[str, str]] = {
    "user_ref": "enduser.id",
    "session_id": "session.id",
    "prompt_id": "prompt.id",
    "envelope_id": "yakiire.envelope_id",
}
#: Carried by `event.name` / the body and by `event.timestamp` / `timeUnixNano`.
_CARRIED: Final[frozenset[str]] = frozenset({"event", "emitted_at"})
#: Wire names the wrapper writes itself; an envelope key with one of these names is not copied.
_WIRE_NAMES: Final[frozenset[str]] = frozenset(
    {"event.name", "event.timestamp", *_RENAMES.values()}
)


def wrap_envelopes(envelopes: Sequence[Mapping[str, object]]) -> bytes:
    """Compact OTLP/JSON for the envelopes, in order; `PayloadRejected` for an invalid envelope."""
    records = [_log_record(envelope) for envelope in envelopes]
    request = {
        "resourceLogs": [{"scopeLogs": [{"scope": {"name": HOOK_SCOPE}, "logRecords": records}]}]
    }
    return json.dumps(request, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _log_record(envelope: Mapping[str, object]) -> dict[str, object]:
    """One `logRecord` object for one envelope."""
    event = _required_text(envelope, "event")
    _required_text(envelope, "session_id")
    emitted_at = _required_text(envelope, "emitted_at")
    millis = _emitted_ms(emitted_at)
    attributes = [_attribute("event.name", event), _attribute("event.timestamp", emitted_at)]
    for key, value in envelope.items():
        if value is None or key in _CARRIED:
            continue
        if key not in _RENAMES and key in _WIRE_NAMES:
            continue
        attributes.append(_attribute(_RENAMES.get(key, key), value))
    return {
        "timeUnixNano": str(millis * _NS_PER_MS),
        "body": {"stringValue": event},
        "attributes": attributes,
    }


def _required_text(envelope: Mapping[str, object], key: str) -> str:
    """The non-empty string at `key`; `key` is a fixed field name, never a value."""
    value = envelope.get(key)
    if isinstance(value, str) and value:
        return value
    raise PayloadRejected(f"envelope field {key} is missing or not text")


def _emitted_ms(text: str) -> int:
    """Epoch milliseconds of `emitted_at`; the failure is raised outside the `except` block."""
    millis: int | None
    try:
        millis = parse_utc(text)
    except ValueError:
        millis = None
    if millis is None or millis < 0:
        raise PayloadRejected("envelope field emitted_at is not a UTC timestamp")
    return millis


def _attribute(key: str, value: object) -> dict[str, object]:
    return {"key": key, "value": _any_value(value, 0)}


def _any_value(value: object, depth: int) -> dict[str, object]:
    """The AnyValue object of a JSON value; `{}` (no value) for None, an unknown type, too deep."""
    if isinstance(value, bool):  # before int: a bool is an int
        return {"boolValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PayloadRejected("envelope holds a number that is not finite")
        return {"doubleValue": value}
    if depth >= otlp_value.MAX_DEPTH:
        return {}
    if isinstance(value, list | tuple):
        return {"arrayValue": {"values": [_any_value(item, depth + 1) for item in value]}}
    if isinstance(value, Mapping):
        pairs = [
            {"key": str(key), "value": _any_value(item, depth + 1)} for key, item in value.items()
        ]
        return {"kvlistValue": {"values": pairs}}
    return {}
