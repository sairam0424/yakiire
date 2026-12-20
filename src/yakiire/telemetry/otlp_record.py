"""Record-level OTLP decode: one logRecord into a `Decoded` (S05 2.3, 4.3 and 5.3 steps 3 to 5).

`decode_record` is the middle layer of the OTLP decoder. It builds on `otlp_value` (AnyValue and
scrub), `otel_allow` (allowlist projection and cost) and `otel_resource` (agent, tags and user ids),
so it never sees a raw wire value except the few typed fields of the record itself (`eventName`,
`body`, `timeUnixNano`, `observedTimeUnixNano`). The body layer above walks `resourceLogs`, calls it
once per record and sums the outcomes.

Exactly one of `record`, `rejected_reason` and `ignored_name` of the result is set, and `dropped` is
nonzero only together with a record. The function never raises for a value it is given: a record
that is not an object, or whose attribute list is malformed, is rejected as `bad_record`.

Order of the steps, so the first fault wins: `bad_record`, `no_event_name`, an event name the scope
does not know (ignored, the body layer counts the name), `bad_session_id`, and for the hook scope
`no_envelope_id`.

Event name: `eventName`, else the attribute `event.name`, else the body string without a leading
`claude_code.`. Time: the attribute `event.timestamp`, else `timeUnixNano`, else
`observedTimeUnixNano` (nanoseconds, floored to milliseconds), else the receive time.

PROPOSALS where the spec is silent (kept small on purpose):

* a `timeUnixNano` of 0 or less is the OTLP "unset" value and falls through to the next source, and
  so does an `event.timestamp` before 1970;
* for the hook scope the envelope's own `emitted_at` is tried right after `event.timestamp`, so a
  re-sent envelope keeps the same `ts` and the minimum-`(ts, envelope_id)` upsert stays stable;
* an id attribute that is present and invalid counts as one dropped attribute exactly once: the
  allowlist projection already counts the id keys it keeps or refuses, so only `prompt.id`, which
  the projection consumes, adds a drop here;
* for the hook scope only the wire form of the four renamed envelope fields is read, a stray
  `user_ref`, `session_id`, `prompt_id` or `envelope_id` attribute is ignored.

Standard library, `core.clock` and the telemetry modules named above only. Nothing here is loaded
by `import yakiire`, the hook emitter or any registered command.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry import otel_allow, otel_resource, otlp_value, privacy
from yakiire.telemetry.pipeline_types import (
    HOOK_SCOPE,
    Decoded,
    LogRecord,
    OtlpDecodeError,
    Scalar,
)

__all__ = ["Decoded", "decode_record"]

_ID_MAX: Final[int] = 128
_BODY_PREFIX: Final[str] = "claude_code."
_NS_PER_MS: Final[int] = 1_000_000
_NANO_KEYS: Final[tuple[str, ...]] = ("timeUnixNano", "observedTimeUnixNano")
_OTEL_TIME_KEYS: Final[tuple[str, ...]] = ("event.timestamp",)
_HOOK_TIME_KEYS: Final[tuple[str, ...]] = ("event.timestamp", "emitted_at")

#: (wire attribute, envelope field): the four renames the hook flush applies (S05 4.2).
_HOOK_RENAMES: Final[tuple[tuple[str, str], ...]] = (
    ("enduser.id", "user_ref"),
    ("session.id", "session_id"),
    ("prompt.id", "prompt_id"),
    ("yakiire.envelope_id", "envelope_id"),
)
_HOOK_WIRE_KEYS: Final[frozenset[str]] = frozenset(wire for wire, _ in _HOOK_RENAMES)
_HOOK_FIELD_KEYS: Final[frozenset[str]] = frozenset(field for _, field in _HOOK_RENAMES)
#: Wire keys that become typed columns of the record: not envelope fields, not counted as dropped.
_COLUMN_KEYS: Final[frozenset[str]] = frozenset({"event.name", "event.timestamp", "event.sequence"})


@dataclass(frozen=True, slots=True)
class _Fields:
    """The scope-specific part of a record, before the shared ids and time are added."""

    attrs: dict[str, Scalar]
    dropped: int
    agent: str
    agent_version: str | None
    team_key: str | None
    is_eval: bool
    user_candidates: tuple[tuple[int, str], ...]
    skill_key: str | None


def decode_record(
    record: object,
    resource_attrs: Mapping[str, object],
    scope_name: str | None,
    receive_ms: int,
) -> Decoded:
    """Decode one `logRecord` (the object `json.loads` returned) into a `Decoded`.

    `resource_attrs` are the already decoded attributes of the enclosing resource, `scope_name` the
    instrumentation scope name (`HOOK_SCOPE` for the hook emitter's own records) and `receive_ms`
    the receive time in epoch milliseconds, used when the record carries no time at all.
    """
    if not isinstance(record, Mapping):
        return Decoded(rejected_reason="bad_record")
    try:
        raw_attrs = record.get("attributes")
        attrs = otlp_value.decode_attributes([] if raw_attrs is None else raw_attrs)
    except OtlpDecodeError:
        return Decoded(rejected_reason="bad_record")
    name = _event_name(record, attrs)
    if name is None:
        return Decoded(rejected_reason="no_event_name")
    is_hook = scope_name == HOOK_SCOPE
    if name not in (otel_allow.HOOK_EVENTS if is_hook else otel_allow.ALLOWLISTS):
        return Decoded(ignored_name=name)
    session_id = privacy.clean_token(attrs.get("session.id"), _ID_MAX)
    if session_id is None:
        return Decoded(rejected_reason="bad_session_id")
    fields = _hook_fields(name, attrs) if is_hook else _otel_fields(name, attrs, resource_attrs)
    if fields is None:
        return Decoded(rejected_reason="no_envelope_id")
    prompt_id = privacy.clean_token(attrs.get("prompt.id"), _ID_MAX)
    bad_prompt_id = "prompt.id" in attrs and prompt_id is None
    time_keys = _HOOK_TIME_KEYS if is_hook else _OTEL_TIME_KEYS
    log_record = LogRecord(
        source="hook" if is_hook else "otel",
        event_name=name,
        ts=format_utc_ms(_event_ms(record, attrs, time_keys, receive_ms)),
        seq=otlp_value.to_int(attrs.get("event.sequence")),
        session_id=session_id,
        prompt_id=prompt_id,
        agent=fields.agent,
        agent_version=fields.agent_version,
        agent_id=_token(attrs, "agent_id"),
        parent_agent_id=_token(attrs, "parent_agent_id"),
        tool_use_id=_token(attrs, "tool_use_id"),
        request_id=_token(attrs, "request_id"),
        skill_key=fields.skill_key,
        team_key=fields.team_key,
        is_eval=fields.is_eval,
        attrs=fields.attrs,
        user_candidates=fields.user_candidates,
    )
    return Decoded(record=log_record, dropped=fields.dropped + int(bad_prompt_id))


def _token(attrs: Mapping[str, object], key: str) -> str | None:
    """An id attribute as a clean token, None when it is absent or invalid."""
    return privacy.clean_token(attrs.get(key), _ID_MAX)


def _clean_name(value: object) -> str | None:
    """A non-empty string after the scrub, else None."""
    if not isinstance(value, str):
        return None
    return otlp_value.clean_text(value) or None


def _event_name(record: Mapping[str, object], attrs: Mapping[str, object]) -> str | None:
    """`eventName`, else the attribute `event.name`, else the body without `claude_code.`."""
    for candidate in (record.get("eventName"), attrs.get("event.name")):
        name = _clean_name(candidate)
        if name is not None:
            return name
    body = otlp_value.decode_any_value(record.get("body"))
    if isinstance(body, str):
        return _clean_name(body.removeprefix(_BODY_PREFIX))
    return None


def _parse_text_time(value: object) -> int | None:
    """Epoch milliseconds of a `...Z` string, None when it is not one or lies before 1970."""
    if not isinstance(value, str):
        return None
    try:
        millis = parse_utc(value)
    except ValueError:
        return None
    return millis if millis >= 0 else None


def _event_ms(
    record: Mapping[str, object],
    attrs: Mapping[str, object],
    text_keys: tuple[str, ...],
    receive_ms: int,
) -> int:
    """The time of the record in epoch milliseconds: text attributes, nanosecond fields, receive."""
    for key in text_keys:
        parsed = _parse_text_time(attrs.get(key))
        if parsed is not None:
            return parsed
    for key in _NANO_KEYS:
        nanos = otlp_value.to_int(record.get(key))
        if nanos is not None and nanos > 0:
            return nanos // _NS_PER_MS
    return max(receive_ms, 0)


def _undo_renames(attrs: Mapping[str, object]) -> dict[str, object]:
    """The envelope the flush wrapped: the four renames undone, the column keys left out."""
    envelope = {
        key: value
        for key, value in attrs.items()
        if key not in _HOOK_WIRE_KEYS and key not in _HOOK_FIELD_KEYS and key not in _COLUMN_KEYS
    }
    for wire, field in _HOOK_RENAMES:
        if wire in attrs:
            envelope[field] = attrs[wire]
    return envelope


def _hook_fields(name: str, attrs: Mapping[str, object]) -> _Fields | None:
    """The fields of a hook record; None when the envelope has no usable `envelope_id`."""
    envelope = _undo_renames(attrs)
    kept, dropped = otel_allow.project_hook_attrs(name, envelope)
    if "envelope_id" not in kept:
        return None
    skill = kept.get("skill")
    return _Fields(
        attrs=kept,
        dropped=dropped,
        agent=otel_resource.hook_agent(envelope.get("agent")),
        agent_version=None,
        team_key=otel_resource.team_key(envelope.get("team")),
        is_eval=envelope.get("is_eval") is True,
        user_candidates=otel_resource.hook_user_candidates(envelope),
        skill_key=skill if isinstance(skill, str) else None,
    )


def _otel_fields(
    name: str, attrs: Mapping[str, object], resource_attrs: Mapping[str, object]
) -> _Fields:
    """The fields of an OTel record: projection, cost, and the resource-level session fields."""
    kept, dropped = otel_allow.project_otel(name, attrs)
    if name == "api_request":
        micros = otel_allow.derive_cost_micros(kept)
        if micros is not None:
            kept = {**kept, "cost_usd_micros": micros}
    skill = kept.get("skill.name") if name == "skill_activated" else None
    return _Fields(
        attrs=kept,
        dropped=dropped,
        agent=otel_resource.canonical_agent(resource_attrs.get("service.name")),
        agent_version=privacy.clean_token(resource_attrs.get("service.version"), _ID_MAX),
        team_key=otel_resource.team_key(resource_attrs.get("yakiire.team")),
        is_eval=otel_resource.is_eval_resource(resource_attrs),
        user_candidates=otel_resource.user_candidates(attrs, resource_attrs),
        skill_key=skill if isinstance(skill, str) else None,
    )
