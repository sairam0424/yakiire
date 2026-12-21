"""The invocation builder, parts 1 to 4 (S05 milestone M2): constants, row types, loader, lanes,
the activations of a session and the dirty-session selection.

This module reads what the M1 pipeline stored (`tel_session`, `tel_event`, `tel_api_request`);
`inv_ownership` and `inv_write` build and store the `tel_invocation` rows. Nothing here writes,
begins a transaction or prints. `load_session` orders events by (ts, coalesce(seq, -1), dedupe_key)
and requests by (ts, coalesce(seq, -1), request_key), never by id or rowid (S05-8).

Time. Timestamps are `YYYY-MM-DDTHH:MM:SS.mmmZ`. A boundary compared as text in SQL (a horizon, a
window edge, a retention cutoff) goes through `norm_ts` first, because `Z` sorts after `.`.

Pairing (`find_activations`). Rows are grouped by `prompt_id` (None is a group of its own) and
taken in (time, coalesce(seq, -1), dedupe_key) order, the time compared as an instant, never as
text. Each `skill_activated` row takes the first still-unpaired hook row of the same base kind
(nested counts as agent) within `JOIN_TOL_MS` and, unless its name is redacted, of the same name.
One activation exists per `skill_activated` row; a hook row that no OTel row takes is an attempt
and is not returned (D-S05-10). Stacked typed commands therefore give one activation.

Without OTel (`has_otel` false, `has_hook` true) the hook rows are all there is: typed always, and
agent-chosen only with a `skill.loaded` or `skill.load_failed` row of the same `tool_use_id` (else
an attempt), as `hook_only` activations of lane `main` without a decision request. Typed ones with
a non-empty `prompt_id` and equal (`prompt_id`, `skill_key`) collapse to the smallest (instant,
source row key), so one command seen by two hook scopes counts once; without a `prompt_id` none is
merged, because a repeat cannot be told from a second command.

Dirty sessions (a PROPOSAL; spec 5.5 step 3 reads `last_event_at` only). A session is dirty when
a stored event or API request came in a batch received at or after `since` (a late replay, or a
hook copy that wins the upsert, has an old `ts` but a new batch), when its `last_event_at` is at
or after `since`, or when an unsealed invocation (`t0` at or after the horizon) differs from its
session row in `user_key`, `team_key`, `agent` or `is_eval`. `since` goes through `norm_ts`.

PROPOSALS where the spec is silent: an attribute whose JSON value is not a string, a number or a
boolean (null, list, object, NaN, infinity) is left out of `EventRow.attrs`; a lane has no implicit
root, so the chain of a sub-agent ends at the last parent seen on any row, and `main` appears in a
chain only when some row names it; `Invocation` refuses a `kind` or `quality` outside `KINDS` and
`QUALITIES`, the two sets the table's CHECK constraints allow; a `skill_activated` row with no
usable name, an unknown or missing `invocation_trigger` or a timestamp that does not parse is
skipped; the decision request of an activation is the first Skill `tool_result` row, in content
order, of its `tool_use_id` whose `request_id` names a stored request.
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

HOOK_CHOSEN: Final[str] = "skill.agent_chosen"
HOOK_TYPED: Final[str] = "skill.user_typed"
HOOK_LOADED: Final[str] = "skill.loaded"
HOOK_LOAD_FAILED: Final[str] = "skill.load_failed"
OTEL_ACTIVATED: Final[str] = "skill_activated"
OTEL_TOOL_RESULT: Final[str] = "tool_result"
SKILL_TOOL: Final[str] = "Skill"
REDACTED_NAMES: Final[frozenset[str]] = frozenset({"custom_skill", "third-party"})

WindowScope = Literal["prompt", "sticky"]
WINDOW_SCOPES: Final[tuple[str, ...]] = ("prompt", "sticky")

_MS_PER_DAY: Final[int] = 86_400_000
_TRIGGER_KINDS: Final[Mapping[str, str]] = MappingProxyType(
    {"claude-proactive": "agent", "user-slash": "user", "nested-skill": "nested"}
)
_HOOK_KINDS: Final[Mapping[str, str]] = MappingProxyType({HOOK_CHOSEN: "agent", HOOK_TYPED: "user"})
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
_DIRTY_SQL: Final[str] = (
    "WITH late(id) AS (SELECT id FROM tel_batch WHERE received_at >= ?1) SELECT s.session_id"
    " FROM tel_session s WHERE ?1 IS NULL OR s.last_event_at >= ?1"
    " OR s.session_id IN (SELECT session_id FROM tel_event WHERE batch_id IN (SELECT id FROM late))"
    " OR s.session_id IN (SELECT session_id FROM tel_api_request WHERE batch_id IN (SELECT id"
    " FROM late)) OR s.session_id IN (SELECT i.session_id FROM tel_invocation i JOIN tel_session t"
    " ON t.session_id = i.session_id WHERE i.t0 >= ?2 AND (i.user_key IS NOT t.user_key"
    " OR i.team_key IS NOT t.team_key OR i.agent IS NOT t.agent OR i.is_eval IS NOT t.is_eval))"
    " ORDER BY s.started_at, s.session_id"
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


@dataclass(frozen=True, slots=True)
class Activation:
    """One skill activation of a session with OTel, before ownership and cost.

    `kind` is the kind of the `skill_activated` row; `paired` says whether a hook row took part;
    `t0` is the earlier of the two timestamps, as the row wrote it; `source_dedupe_key` is the key
    of the `skill_activated` row; `decision_request_key` is None for a typed skill and for an agent
    skill whose decision request was not found.
    """

    skill_key: str
    name_redacted: bool
    kind: str
    lane: str
    prompt_id: str | None
    tool_use_id: str | None
    t0: str
    source_dedupe_key: str
    plugin_name: str | None
    skill_source: str | None
    skill_version: str | None
    skill_sha256: str | None
    decision_request_key: str | None
    quality: str
    paired: bool

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        if self.quality not in QUALITIES:
            raise ValueError(f"quality must be one of {', '.join(QUALITIES)}")


@dataclass(frozen=True, slots=True)
class _Otel:
    ms: int
    row: EventRow
    kind: str
    name: str

    @property
    def base_kind(self) -> str:
        return "agent" if self.kind == "nested" else self.kind


@dataclass(frozen=True, slots=True)
class _Hook:
    ms: int
    row: EventRow
    kind: str
    name: str | None


def step7_key(a: Activation) -> tuple[str, str, str, str]:
    """The order of spec 5.4 step 7: instant, skill, tool use id (None as ''), source row key."""
    return (norm_ts(a.t0), a.skill_key, a.tool_use_id or "", a.source_dedupe_key)


def _text_attr(row: EventRow, name: str) -> str | None:
    value = row.attrs.get(name)
    return value if isinstance(value, str) and value else None


def _instant(row: EventRow) -> int | None:
    try:
        return parse_utc(row.ts)
    except ValueError:
        return None


def _content_order(row: EventRow, ms: int) -> tuple[int, int, str]:
    return (ms, -1 if row.seq is None else row.seq, row.dedupe_key)


def _otel_rows(events: Sequence[EventRow]) -> list[_Otel]:
    found: list[_Otel] = []
    for row in events:
        if row.event_name != OTEL_ACTIVATED:
            continue
        trigger = row.attrs.get("invocation_trigger")
        kind = _TRIGGER_KINDS.get(trigger) if isinstance(trigger, str) else None
        name = row.skill_key or _text_attr(row, "skill.name")
        ms = _instant(row)
        if kind is not None and name is not None and ms is not None:
            found.append(_Otel(ms, row, kind, name))
    return sorted(found, key=lambda item: _content_order(item.row, item.ms))


def _hook_rows(events: Sequence[EventRow]) -> dict[str | None, list[_Hook]]:
    found: list[_Hook] = []
    for row in events:
        kind = _HOOK_KINDS.get(row.event_name)
        ms = _instant(row)
        if kind is not None and ms is not None:
            found.append(_Hook(ms, row, kind, row.skill_key or _text_attr(row, "skill")))
    by_prompt: dict[str | None, list[_Hook]] = {}
    for hook in sorted(found, key=lambda item: _content_order(item.row, item.ms)):
        by_prompt.setdefault(hook.row.prompt_id, []).append(hook)
    return by_prompt


def _takes(otel: _Otel, hook: _Hook) -> bool:
    if hook.kind != otel.base_kind or abs(otel.ms - hook.ms) > JOIN_TOL_MS:
        return False
    return otel.name in REDACTED_NAMES or otel.name == hook.name


def _pair_all(
    otel_rows: Sequence[_Otel], hooks: Mapping[str | None, Sequence[_Hook]]
) -> list[tuple[_Otel, _Hook | None]]:
    taken: dict[str | None, set[int]] = {}
    pairs: list[tuple[_Otel, _Hook | None]] = []
    for otel in otel_rows:
        used = taken.setdefault(otel.row.prompt_id, set())
        group = hooks.get(otel.row.prompt_id, ())
        index = next(
            (i for i, hook in enumerate(group) if i not in used and _takes(otel, hook)), None
        )
        if index is None:
            pairs.append((otel, None))
        else:
            used.add(index)
            pairs.append((otel, group[index]))
    return pairs


def _skill_results(events: Sequence[EventRow]) -> dict[str, list[EventRow]]:
    by_tool_use: dict[str, list[EventRow]] = {}
    for row in events:
        is_skill_result = (
            row.event_name == OTEL_TOOL_RESULT and row.attrs.get("tool_name") == SKILL_TOOL
        )
        if is_skill_result and row.tool_use_id:
            by_tool_use.setdefault(row.tool_use_id, []).append(row)
    return by_tool_use


def _decision_request(
    tool_use_id: str | None,
    results: Mapping[str, Sequence[EventRow]],
    request_keys: frozenset[str],
) -> str | None:
    if tool_use_id is None:
        return None
    for row in results.get(tool_use_id, ()):
        if row.request_id is not None and row.request_id in request_keys:
            return row.request_id
    return None


def _quality(otel: _Otel, hook: _Hook | None, decision: str | None) -> str:
    if hook is None:
        return "otel_only"
    if otel.base_kind == "agent" and decision is None:
        return "degraded"
    return "full"


def _activation(
    otel: _Otel,
    hook: _Hook | None,
    results: Mapping[str, Sequence[EventRow]],
    request_keys: frozenset[str],
) -> Activation:
    hook_name = None if hook is None else hook.name
    tool_use_id = (None if hook is None else hook.row.tool_use_id) or otel.row.tool_use_id
    decision = _decision_request(tool_use_id, results, request_keys)
    return Activation(
        skill_key=hook_name or otel.name,
        name_redacted=hook_name is None and otel.name in REDACTED_NAMES,
        kind=otel.kind,
        lane=lane_of(otel.row),
        prompt_id=otel.row.prompt_id,
        tool_use_id=tool_use_id,
        t0=hook.row.ts if hook is not None and hook.ms < otel.ms else otel.row.ts,
        source_dedupe_key=otel.row.dedupe_key,
        plugin_name=_text_attr(otel.row, "plugin.name"),
        skill_source=_text_attr(otel.row, "skill.source"),
        skill_version=None if hook is None else _text_attr(hook.row, "skill_version"),
        skill_sha256=None if hook is None else _text_attr(hook.row, "skill_sha256"),
        decision_request_key=decision,
        quality=_quality(otel, hook, decision),
        paired=hook is not None,
    )


def _hook_activation(row: EventRow, kind: str, name: str) -> Activation:
    return Activation(
        skill_key=name,
        name_redacted=False,
        kind=kind,
        lane=MAIN_LANE,
        prompt_id=row.prompt_id,
        tool_use_id=row.tool_use_id,
        t0=row.ts,
        source_dedupe_key=row.dedupe_key,
        plugin_name=None,
        skill_source=None,
        skill_version=_text_attr(row, "skill_version"),
        skill_sha256=_text_attr(row, "skill_sha256"),
        decision_request_key=None,
        quality="hook_only",
        paired=False,
    )


def _dedupe_typed(found: Sequence[Activation]) -> list[Activation]:
    kept = [a for a in found if a.kind != "user" or not a.prompt_id]
    typed = sorted(
        (a for a in found if a.kind == "user" and a.prompt_id),
        key=lambda a: (norm_ts(a.t0), a.source_dedupe_key),
    )
    first: dict[tuple[str | None, str], Activation] = {}
    for a in typed:
        first.setdefault((a.prompt_id, a.skill_key), a)
    return [*kept, *first.values()]


def _hook_only_activations(events: Sequence[EventRow]) -> list[Activation]:
    finished = {
        row.tool_use_id
        for row in events
        if row.event_name in (HOOK_LOADED, HOOK_LOAD_FAILED) and row.tool_use_id
    }
    found: list[Activation] = []
    for row in events:
        kind = _HOOK_KINDS.get(row.event_name)
        name = row.skill_key or _text_attr(row, "skill")
        if kind is None or name is None or _instant(row) is None:
            continue
        if kind == "agent" and row.tool_use_id not in finished:
            continue
        found.append(_hook_activation(row, kind, name))
    return _dedupe_typed(found)


def find_activations(session: SessionRows) -> tuple[Activation, ...]:
    """The activations of a session: with OTel one per usable `skill_activated` row, else hook-only.

    Pure: no SQL, no write, no change to `session`. A session without OTel but with hook rows
    takes them as above (typed always, agent-chosen only when finished); one with neither gives
    `()`. The result is ordered by `step7_key`, so it does not depend on the order of the events.
    """
    if session.has_otel:
        results = _skill_results(session.events)
        request_keys = frozenset(request.request_key for request in session.requests)
        pairs = _pair_all(_otel_rows(session.events), _hook_rows(session.events))
        found = [_activation(otel, hook, results, request_keys) for otel, hook in pairs]
    elif session.has_hook:
        found = _hook_only_activations(session.events)
    else:
        return ()
    return tuple(sorted(found, key=step7_key))


def dirty_sessions(
    conn: sqlite3.Connection, since_received_at: str | None, cfg: DeriveConfig
) -> list[str]:
    """The sessions to rebuild (see the module text); read only, ordered, without duplicates."""
    since = None if since_received_at is None else norm_ts(since_received_at)
    return [str(row[0]) for row in conn.execute(_DIRTY_SQL, (since, cfg.horizon))]
