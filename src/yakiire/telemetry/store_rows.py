"""Event and API request row writers of the S05 pipeline (milestone M1) and the privacy guard.

Plain SQL over a `sqlite3.Connection` the caller owns: nothing here commits, the store runs every
ingest inside one `BEGIN IMMEDIATE` transaction and these functions take part in it.

Content derived keys (contract rule 3). Two arrivals of one event must meet on one key whatever
the channel, so the key is built from the event and never from the batch:

* a hook row with a `tool_use_id`: `t:<event>:<tool_use_id>`;
* a hook row without one: `h:<envelope_id>`;
* an OTel `tool_result` or `tool_decision` row with a `tool_use_id`: `t:<event>:<tool_use_id>`;
* every other row: `s:` plus the sha256 of `session_id`, `event_name`, `ts`, `seq` and `prompt_id`
  joined with the 0x1f separator. `seq` and `prompt_id` serialise as the empty string only when
  they are None, so `seq` 0 (the text `0`) and no `seq` give different keys.

`request_key` is the key of `tel_api_request`: the `request_id`, else a valid
`client_request_id` attribute, else the generic key above.

The hook upsert. A hook row with a `tool_use_id` can arrive several times (the spool is re-sent,
a replay re-reads it). `insert_event` keeps the copy with the smallest `(ts, envelope_id)` and
moves `ts`, `attrs_json`, `batch_id` and `received_at` together with it, so the stored row is the
same in every arrival order and always points at the batch of the copy it holds. Whether a write
inserted, changed or left the row is decided by a SELECT of the key inside the same transaction
before the write, because `cursor.rowcount` alone cannot tell an insert from an update.

The writer privacy guard. `assert_clean` refuses a record whose attributes hold a key outside the
allowlist of its event or any key of `privacy.DENYLIST`; both writers call it first, so no caller
can skip it. The error names the event and the key (a hash when the key is not a plain name) and
never a value.

PROPOSALS where the spec is silent: a hook row without a usable `envelope_id` falls back to the
generic key; `attrs_json` is written with `allow_nan=False`, so a NaN that slipped past the casts
fails the batch instead of storing text that is not JSON; the guard accepts for an OTel event
exactly `otel_allow.ALLOWLISTS[event]` (`cost_usd_micros` is already in the `api_request` list).

Standard library, `telemetry.privacy`, `telemetry.otel_allow` and `telemetry.pipeline_types` only.
No network, no process start. Nothing here is loaded by `import yakiire` or by the hook emitter.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from typing import Final, Literal

from yakiire.telemetry import otel_allow, privacy
from yakiire.telemetry.pipeline_types import LogRecord, PrivacyViolation, Scalar

__all__ = ["assert_clean", "dedupe_key", "insert_api_request", "insert_event", "request_key"]

EventOutcome = Literal["inserted", "duplicate", "updated"]
RequestOutcome = Literal["inserted", "duplicate"]

_SEPARATOR: Final[str] = "\x1f"
#: OTel events whose `tool_use_id` identifies the event (S05 5.3).
_TOOL_EVENTS: Final[frozenset[str]] = frozenset({"tool_result", "tool_decision"})
#: Attributes that have a column of their own and are therefore not repeated in `attrs_json`.
_PROMOTED: Final[frozenset[str]] = frozenset(
    {"tool_use_id", "request_id", "agent_id", "parent_agent_id"}
)
_REQUEST_ID_MAX: Final[int] = 128

_EXISTS_SQL: Final[str] = "SELECT 1 FROM tel_event WHERE dedupe_key = ?"

_INSERT_IGNORE_SQL: Final[str] = """
INSERT OR IGNORE INTO tel_event (id, dedupe_key, ts, received_at, batch_id, source, agent,
  event_name, session_id, prompt_id, agent_id, parent_agent_id, tool_use_id, request_id,
  skill_key, seq, attrs_json)
VALUES (:id, :dedupe_key, :ts, :received_at, :batch_id, :source, :agent, :event_name, :session_id,
  :prompt_id, :agent_id, :parent_agent_id, :tool_use_id, :request_id, :skill_key, :seq,
  :attrs_json)
"""

# The WHERE clause keeps the smaller (ts, envelope_id). The timestamps are fixed width, so text
# order is time order. `json_extract` reads the envelope id both rows keep in `attrs_json`.
_UPSERT_SQL: Final[str] = """
INSERT INTO tel_event (id, dedupe_key, ts, received_at, batch_id, source, agent,
  event_name, session_id, prompt_id, agent_id, parent_agent_id, tool_use_id, request_id,
  skill_key, seq, attrs_json)
VALUES (:id, :dedupe_key, :ts, :received_at, :batch_id, :source, :agent, :event_name, :session_id,
  :prompt_id, :agent_id, :parent_agent_id, :tool_use_id, :request_id, :skill_key, :seq,
  :attrs_json)
ON CONFLICT(dedupe_key) DO UPDATE SET
  ts = excluded.ts,
  attrs_json = excluded.attrs_json,
  batch_id = excluded.batch_id,
  received_at = excluded.received_at
WHERE excluded.ts < tel_event.ts
  OR (excluded.ts = tel_event.ts
      AND json_extract(excluded.attrs_json, '$.envelope_id')
        < json_extract(tel_event.attrs_json, '$.envelope_id'))
"""

_API_INSERT_SQL: Final[str] = """
INSERT OR IGNORE INTO tel_api_request (id, request_key, ts, batch_id, session_id, prompt_id,
  agent_id, parent_agent_id, query_source, model, cost_usd_micros, input_tokens, output_tokens,
  cache_read_tokens, cache_creation_tokens, duration_ms, speed, effort, tag_skill, tag_plugin, seq)
VALUES (:id, :request_key, :ts, :batch_id, :session_id, :prompt_id, :agent_id, :parent_agent_id,
  :query_source, :model, :cost_usd_micros, :input_tokens, :output_tokens, :cache_read_tokens,
  :cache_creation_tokens, :duration_ms, :speed, :effort, :tag_skill, :tag_plugin, :seq)
"""


def _generic_key(rec: LogRecord) -> str:
    """`s:` plus the sha256 of the five content fields joined with the 0x1f separator."""
    parts = (
        rec.session_id,
        rec.event_name,
        rec.ts,
        "" if rec.seq is None else str(rec.seq),
        "" if rec.prompt_id is None else rec.prompt_id,
    )
    digest = hashlib.sha256(_SEPARATOR.join(parts).encode("utf-8", "surrogatepass"))
    return "s:" + digest.hexdigest()


def dedupe_key(rec: LogRecord) -> str:
    """The `tel_event.dedupe_key` of a record (contract rule 3)."""
    if rec.tool_use_id is not None and (rec.source == "hook" or rec.event_name in _TOOL_EVENTS):
        return f"t:{rec.event_name}:{rec.tool_use_id}"
    if rec.source == "hook":
        envelope_id = rec.attrs.get("envelope_id")
        if isinstance(envelope_id, str) and envelope_id:
            return f"h:{envelope_id}"
    return _generic_key(rec)


def request_key(rec: LogRecord) -> str:
    """The `tel_api_request.request_key`: request id, else client request id, else generic."""
    if rec.request_id is not None:
        return rec.request_id
    client = privacy.clean_token(rec.attrs.get("client_request_id"), _REQUEST_ID_MAX)
    if client is not None:
        return client
    return _generic_key(rec)


def assert_clean(rec: LogRecord) -> None:
    """Raise `PrivacyViolation` for an attribute outside the event allowlist or on the denylist.

    A hook record may hold the kept envelope fields (`otel_allow.HOOK_KEPT`), an OTel record the
    list of its event (`otel_allow.ALLOWLISTS`; an event without a list holds no attribute).
    The message names the event and the key, never a value.
    """
    if rec.source == "hook":
        allowed = otel_allow.HOOK_KEPT
    else:
        allowed = otel_allow.ALLOWLISTS.get(rec.event_name, frozenset())
    for key in sorted(rec.attrs):
        if key in privacy.DENYLIST:
            raise PrivacyViolation(f"denylisted attribute {key} in a {rec.source} record")
        if key not in allowed:
            raise PrivacyViolation(
                f"attribute {privacy.safe_name(key)} is outside the allowlist of "
                f"{rec.source} event {privacy.safe_name(rec.event_name)}"
            )


def _attrs_json(attrs: Mapping[str, Scalar]) -> str:
    kept = {key: value for key, value in attrs.items() if key not in _PROMOTED}
    return json.dumps(
        kept, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def insert_event(
    conn: sqlite3.Connection,
    *,
    new_id: str,
    batch_id: str,
    received_at: str,
    rec: LogRecord,
) -> EventOutcome:
    """Write one `tel_event` row; `inserted`, `duplicate` (nothing changed) or `updated`.

    OTel rows and hook rows without a `tool_use_id` are written once (`INSERT OR IGNORE`). A hook
    row with a `tool_use_id` is an upsert that keeps the minimum `(ts, envelope_id)` copy and moves
    its batch with it. The batch row `batch_id` must exist (foreign key).
    """
    assert_clean(rec)
    key = dedupe_key(rec)
    existed = conn.execute(_EXISTS_SQL, (key,)).fetchone() is not None
    params: dict[str, object] = {
        "id": new_id,
        "dedupe_key": key,
        "ts": rec.ts,
        "received_at": received_at,
        "batch_id": batch_id,
        "source": rec.source,
        "agent": rec.agent,
        "event_name": rec.event_name,
        "session_id": rec.session_id,
        "prompt_id": rec.prompt_id,
        "agent_id": rec.agent_id,
        "parent_agent_id": rec.parent_agent_id,
        "tool_use_id": rec.tool_use_id,
        "request_id": rec.request_id,
        "skill_key": rec.skill_key,
        "seq": rec.seq,
        "attrs_json": _attrs_json(rec.attrs),
    }
    if rec.source == "hook" and rec.tool_use_id is not None:
        cursor = conn.execute(_UPSERT_SQL, params)
        if not existed:
            return "inserted"
        return "updated" if cursor.rowcount == 1 else "duplicate"
    conn.execute(_INSERT_IGNORE_SQL, params)
    return "duplicate" if existed else "inserted"


def _int_attr(attrs: Mapping[str, Scalar], key: str) -> int | None:
    value = attrs.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text_attr(attrs: Mapping[str, Scalar], key: str) -> str | None:
    value = attrs.get(key)
    return value if isinstance(value, str) else None


def insert_api_request(
    conn: sqlite3.Connection,
    *,
    new_id: str,
    batch_id: str,
    rec: LogRecord,
) -> RequestOutcome:
    """Write one `tel_api_request` row; `duplicate` when its `request_key` is already stored.

    The cost is NULL when neither `cost_usd_micros` nor `cost_usd` was sent; the token columns
    default to 0. The batch row `batch_id` must exist (foreign key).
    """
    assert_clean(rec)
    attrs = rec.attrs
    params: dict[str, object] = {
        "id": new_id,
        "request_key": request_key(rec),
        "ts": rec.ts,
        "batch_id": batch_id,
        "session_id": rec.session_id,
        "prompt_id": rec.prompt_id,
        "agent_id": rec.agent_id,
        "parent_agent_id": rec.parent_agent_id,
        "query_source": _text_attr(attrs, "query_source"),
        "model": _text_attr(attrs, "model"),
        "cost_usd_micros": otel_allow.derive_cost_micros(attrs),
        "input_tokens": _int_attr(attrs, "input_tokens") or 0,
        "output_tokens": _int_attr(attrs, "output_tokens") or 0,
        "cache_read_tokens": _int_attr(attrs, "cache_read_tokens") or 0,
        "cache_creation_tokens": _int_attr(attrs, "cache_creation_tokens") or 0,
        "duration_ms": _int_attr(attrs, "duration_ms"),
        "speed": _text_attr(attrs, "speed"),
        "effort": _text_attr(attrs, "effort"),
        "tag_skill": _text_attr(attrs, "skill.name"),
        "tag_plugin": _text_attr(attrs, "plugin.name"),
        "seq": rec.seq,
    }
    cursor = conn.execute(_API_INSERT_SQL, params)
    return "inserted" if cursor.rowcount == 1 else "duplicate"
