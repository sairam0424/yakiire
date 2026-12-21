"""The invocation builder, part 1 (S05 milestone M2): constants, row types, loader, lane chains.

This module reads what the M1 pipeline stored (`tel_session`, `tel_event`, `tel_api_request`) and
holds the types the builder passes between its stages. Later stages of the same module find the
skill activations and the dirty sessions; `inv_ownership` and `inv_write` build and store the
`tel_invocation` rows. Nothing here writes, begins a transaction or prints.

Time. Every timestamp the pipeline writes is `YYYY-MM-DDTHH:MM:SS.mmmZ`. A boundary that is
compared as a string in SQL (a horizon, a window edge, a retention cutoff) goes through `norm_ts`
first, because `Z` sorts after `.`: `...:03Z` would sort after `...:03.600Z` as text. The loader
orders by the stored text, which is safe because the hook and the OTLP decoder both write the
millisecond form.

Order. `load_session` orders events by (ts, coalesce(seq, -1), dedupe_key) and API requests by
(ts, coalesce(seq, -1), request_key). It never orders by id or rowid, so the order in which batches
arrived cannot change a result (S05-8).

Types. Flags that the table keeps as 0 or 1 (`name_redacted`, `load_failed`, `is_eval`, `has_hook`,
`has_otel`) are `bool` here; the writer turns them back into integers. Rows are frozen slots
dataclasses and the attribute mapping of an event is read-only.

PROPOSALS where the spec is silent: an attribute whose JSON value is not a string, a number or a
boolean (null, list, object, NaN, infinity) is left out of `EventRow.attrs`; a lane has no implicit
root, so the chain of a sub-agent ends at the last parent seen on any row, and `main` appears in a
chain only when some row names it; `Invocation` refuses a `kind` or `quality` outside `KINDS` and
`QUALITIES`, the two sets the table's CHECK constraints allow.

Standard library, `core.clock` and `telemetry.pipeline_types` only. No network, no process start.
"""

from __future__ import annotations

import json
import math
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Literal

from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry.pipeline_types import Scalar

SEAL_DAYS: Final[int] = 14
JOIN_TOL_MS: Final[int] = 5000
SKILLS_PER_USER_DAY: Final[int] = 512
KINDS: Final[tuple[str, ...]] = ("agent", "user", "nested", "inferred")
QUALITIES: Final[tuple[str, ...]] = ("full", "degraded", "hook_only", "otel_only")
MAIN_LANE: Final[str] = "main"

WindowScope = Literal["prompt", "sticky"]
WINDOW_SCOPES: Final[tuple[str, ...]] = ("prompt", "sticky")

_MS_PER_DAY: Final[int] = 86_400_000
_EMPTY_ATTRS: Final[Mapping[str, Scalar]] = MappingProxyType({})

_SESSION_SQL: Final[str] = (
    "SELECT session_id, user_key, team_key, agent, is_eval, has_hook, has_otel"
    " FROM tel_session WHERE session_id = ?"
)
_EVENT_SQL: Final[str] = (
    "SELECT dedupe_key, ts, source, agent, event_name, session_id, prompt_id, agent_id,"
    " parent_agent_id, tool_use_id, request_id, skill_key, seq, attrs_json"
    " FROM tel_event WHERE session_id = ?"
    " ORDER BY ts, coalesce(seq, -1), dedupe_key"
)
_REQUEST_SQL: Final[str] = (
    "SELECT request_key, ts, prompt_id, agent_id, parent_agent_id, model, cost_usd_micros,"
    " input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, tag_skill,"
    " tag_plugin, seq"
    " FROM tel_api_request WHERE session_id = ?"
    " ORDER BY ts, coalesce(seq, -1), request_key"
)


def norm_ts(text: str) -> str:
    """The millisecond form of a `...Z` timestamp; a text that is not one is a `ValueError`."""
    return format_utc_ms(parse_utc(text))


@dataclass(frozen=True, slots=True)
class DeriveConfig:
    """What one build run needs: its clock, the seal age and how a cost window ends.

    `now` is `...Z` text. A row is sealed once it started before `horizon`, `seal_days` days before
    `now`. `window_scope` is `prompt` (a cost window ends with its prompt) or `sticky` (it runs to
    the next activation of the lane). A bad value is a `ValueError` at construction, so a config
    that exists is a config the builder can use.
    """

    now: str
    seal_days: int = SEAL_DAYS
    window_scope: WindowScope = "prompt"

    def __post_init__(self) -> None:
        parse_utc(self.now)
        if (
            not isinstance(self.seal_days, int)
            or isinstance(self.seal_days, bool)
            or self.seal_days < 1
        ):
            raise ValueError("seal_days must be an integer of at least 1")
        if self.window_scope not in WINDOW_SCOPES:
            raise ValueError(f"window_scope must be one of {', '.join(WINDOW_SCOPES)}")
        if self._horizon_ms() < 0:
            raise ValueError("seal_days reaches back before 1970")

    def _horizon_ms(self) -> int:
        return parse_utc(self.now) - self.seal_days * _MS_PER_DAY

    @property
    def horizon(self) -> str:
        """The instant `seal_days` days before `now`, in the millisecond form."""
        return format_utc_ms(self._horizon_ms())


@dataclass(frozen=True, slots=True)
class EventRow:
    """One `tel_event` row; `attrs` is the parsed `attrs_json` (empty when it is unusable)."""

    dedupe_key: str
    ts: str
    source: str
    agent: str
    event_name: str
    session_id: str
    prompt_id: str | None
    agent_id: str | None
    parent_agent_id: str | None
    tool_use_id: str | None
    request_id: str | None
    skill_key: str | None
    seq: int | None
    attrs: Mapping[str, Scalar]


@dataclass(frozen=True, slots=True)
class RequestRow:
    """One `tel_api_request` row; `cost_usd_micros` is None when the sender gave no cost."""

    request_key: str
    ts: str
    prompt_id: str | None
    agent_id: str | None
    parent_agent_id: str | None
    model: str | None
    cost_usd_micros: int | None
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_creation_tokens: int
    tag_skill: str | None
    tag_plugin: str | None
    seq: int | None


@dataclass(frozen=True, slots=True)
class SessionRows:
    """A `tel_session` row with all of its events and API requests, each in content order."""

    session_id: str
    user_key: str | None
    team_key: str | None
    agent: str
    is_eval: bool
    has_hook: bool
    has_otel: bool
    events: tuple[EventRow, ...]
    requests: tuple[RequestRow, ...]


@dataclass(frozen=True, slots=True)
class Invocation:
    """A `tel_invocation` row without its `id` and `built_at`, in the column order of the table."""

    inv_key: str
    session_id: str
    prompt_id: str | None
    lane: str
    user_key: str | None
    team_key: str | None
    agent: str
    skill_key: str
    plugin_name: str | None
    skill_source: str | None
    name_redacted: bool
    kind: str
    tool_use_id: str | None
    skill_version: str | None
    skill_sha256: str | None
    t0: str
    t1: str
    day: str
    batch_size: int
    batch_rank: int
    decision_request_key: str | None
    cost_decision_micros: int | None
    cost_window_micros: int | None
    cost_inv_micros: int | None
    cost_tag_micros: int | None
    ctx_abs_tokens: int | None
    ctx_added_tokens: int | None
    window_requests: int | None
    owner_model: str | None
    latency_ms: int | None
    load_ms: int | None
    load_failed: bool
    tool_calls: int | None
    error_count: int | None
    tools_json: str | None
    is_eval: bool
    quality: str

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        if self.quality not in QUALITIES:
            raise ValueError(f"quality must be one of {', '.join(QUALITIES)}")


def _is_scalar(value: object) -> bool:
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, str | int)


def _parse_attrs(text: object) -> Mapping[str, Scalar]:
    """The scalar members of a JSON object; anything unusable is an empty mapping, no error."""
    if not isinstance(text, str):
        return _EMPTY_ATTRS
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return _EMPTY_ATTRS
    if not isinstance(parsed, dict):
        return _EMPTY_ATTRS
    kept = {key: value for key, value in sorted(parsed.items()) if _is_scalar(value)}
    return MappingProxyType(kept)


def _event_row(row: Sequence[Any]) -> EventRow:
    values = tuple(row)
    return EventRow(
        dedupe_key=str(values[0]),
        ts=str(values[1]),
        source=str(values[2]),
        agent=str(values[3]),
        event_name=str(values[4]),
        session_id=str(values[5]),
        prompt_id=_opt_str(values[6]),
        agent_id=_opt_str(values[7]),
        parent_agent_id=_opt_str(values[8]),
        tool_use_id=_opt_str(values[9]),
        request_id=_opt_str(values[10]),
        skill_key=_opt_str(values[11]),
        seq=_opt_int(values[12]),
        attrs=_parse_attrs(values[13]),
    )


def _request_row(row: Sequence[Any]) -> RequestRow:
    values = tuple(row)
    return RequestRow(
        request_key=str(values[0]),
        ts=str(values[1]),
        prompt_id=_opt_str(values[2]),
        agent_id=_opt_str(values[3]),
        parent_agent_id=_opt_str(values[4]),
        model=_opt_str(values[5]),
        cost_usd_micros=_opt_int(values[6]),
        input_tokens=_count(values[7]),
        output_tokens=_count(values[8]),
        cache_read_tokens=_count(values[9]),
        cache_creation_tokens=_count(values[10]),
        tag_skill=_opt_str(values[11]),
        tag_plugin=_opt_str(values[12]),
        seq=_opt_int(values[13]),
    )


def _opt_str(value: Any) -> str | None:
    return None if value is None else str(value)


def _opt_int(value: Any) -> int | None:
    return None if value is None else int(value)


def _count(value: Any) -> int:
    return 0 if value is None else int(value)


def load_session(conn: sqlite3.Connection, session_id: str) -> SessionRows | None:
    """The stored session with its events and requests, or None when `tel_session` has no row.

    Read only: no write and no transaction of its own (the caller wraps the three reads in one
    when the database may change under it). Events come in the order of (ts, coalesce(seq, -1),
    dedupe_key), requests in (ts, coalesce(seq, -1), request_key); ingest order never matters. An
    empty `session_id` is a `ValueError`. A session without events still loads, with empty tuples.
    """
    if not session_id:
        raise ValueError("session_id must not be empty")
    head = conn.execute(_SESSION_SQL, (session_id,)).fetchone()
    if head is None:
        return None
    events = tuple(_event_row(row) for row in conn.execute(_EVENT_SQL, (session_id,)))
    requests = tuple(_request_row(row) for row in conn.execute(_REQUEST_SQL, (session_id,)))
    return SessionRows(
        session_id=str(head[0]),
        user_key=_opt_str(head[1]),
        team_key=_opt_str(head[2]),
        agent=str(head[3]),
        is_eval=bool(head[4]),
        has_hook=bool(head[5]),
        has_otel=bool(head[6]),
        events=events,
        requests=requests,
    )


def lane_of(row: EventRow | RequestRow) -> str:
    """The lane a row belongs to: its `agent_id`, else the main thread (`main`)."""
    return row.agent_id or MAIN_LANE


def lane_chains(
    events: Sequence[EventRow], requests: Sequence[RequestRow]
) -> Mapping[str, tuple[str, ...]]:
    """For every lane seen on a row, the lane followed by its parent, grandparent and so on.

    The parent of a lane is the `parent_agent_id` seen on its rows; when rows disagree the smallest
    string wins, so the answer does not depend on row order. The walk stops at the first lane it
    has already listed (a cycle, or a lane that is its own parent). A parent that never owns a row
    still appears in the chain, as its last member. The result is read-only and ordered by lane.
    """
    rows: list[EventRow | RequestRow] = [*events, *requests]
    lanes = {lane_of(row) for row in rows}
    parents: dict[str, str] = {}
    for row in rows:
        if row.parent_agent_id:
            lane = lane_of(row)
            known = parents.get(lane)
            if known is None or row.parent_agent_id < known:
                parents[lane] = row.parent_agent_id
    chains: dict[str, tuple[str, ...]] = {}
    for lane in sorted(lanes):
        chain = [lane]
        current = lane
        while (parent := parents.get(current)) is not None and parent not in chain:
            chain.append(parent)
            current = parent
        chains[lane] = tuple(chain)
    return MappingProxyType(chains)
