"""Ownership of API requests and tool rows by activation (S05 milestone M2, spec 5.4 step 6).

`assign_owners` answers one question for every `tel_api_request` row and for every `tool_result`,
`api_error` and `compaction` row of a session: which activation, if any, owns it. The answer is the
index of the activation in the sequence the caller passed, which must already be in the order of
spec 5.4 step 7 (`sort_activations`, `invocations.step7_key`). The module reads no database, writes
nothing and never mutates its arguments. `plan_batches` and `provisional_costs` (below) add the
batch rule of step 7 and the provisional cost columns of decision D2; both are pure as well.

Rules, in order (the first that fits wins):

(a) The decision request of an activation goes to that activation, and so does its Skill
    `tool_result` (event `tool_result`, attribute `tool_name` equal to `Skill`, `tool_use_id` equal
    to the activation's). When several activations claim the same request or result, the FIRST in
    step-7 order owns it (decision D1), so every row has one owner or none.
(b) Any other row is owned by an activation with the same `prompt_id` (None equals None) whose `t0`
    is at or before the row's `ts`, compared as instants. The row's own lane is tried first, then
    its nearest ancestor lane, and so on along the lane chain; within the first lane that has an
    eligible activation the one with the latest `t0` wins, and among equal `t0` the one with the
    higher step-7 index (a contract choice: the spec is silent). `window_scope == "sticky"` drops
    the `prompt_id` condition.
(c) Otherwise the row has no owner (None).

Tool rows follow rule (b) one by one; a batch of activations never reassigns them (decision D3).

PROPOSALS where the spec is silent: a row whose `ts` does not parse is unowned by rule (b) (it can
still be claimed by rule (a), which does not look at time); sort ties on equal step-7 keys are
broken by lane, prompt, kind, quality and decision request so the order never depends on the order
of the input; a claim naming a request that is not in the session is ignored.

Batches (spec 5.4 step 7). Per lane, in step-7 order, activation i and the next one of the lane
form a batch when no eligible request lies between them: an eligible request is any request of the
lane (its `agent_id`, else `main`; no ancestor lane) with `t0_i <= ts < t0_{i+1}` other than the
decision request of activation i. Equal `t0` always batch, the decision request of a later
activation inside the interval splits, and a chain of linked pairs is one batch. The rank of a
member is its position in the batch. PROPOSAL: a request whose `ts` does not parse is not eligible.

Provisional costs (decision D2), only for a session with OTel; without it every field is None. For
a batch of k members, the decision total is the cost of the decision requests owned by a member
(each counted once, NULL as 0) and the window total is the cost of the other owned requests. Each
total is split `total // k` with the first `total % k` ranks getting one more. The decision share is
None only when the batch owns no decision request; the window share is never None. `inv` is
`coalesce(decision, 0) + window`; `tag` is the cost of the requests the activation itself owns that
carry its own skill as `tag_skill` (PROPOSAL: the spec is silent). No tie is ever broken by an id.
A cost or context column that would pass the int64 limits of the database holds the limit: ingest
bounds every value it stores, not a sum of them.

`derive_invocations` (spec 5.4 steps 7 to 9) joins the three steps above and fills every column of
`Invocation` except `inv_key`, which stage C assigns (it is '' here). Rows: `input_side` is
`input_tokens + cache_read_tokens + cache_creation_tokens`. The window requests of an activation
are the requests it owns that are not a decision request, in (instant, seq, key) order.
`ctx_abs` is the input side of the decision request, else of the first window request. The
baseline of `ctx_added` is the decision request, else the last request of the lane strictly
before `t0` (a request AT `t0` is a window request); `ctx_added` is None without a baseline or a
window request, when a compaction of the lane lies in `[baseline.ts, first.ts]` (PROPOSAL:
inclusive), or when it would be negative. `t1` is `max(t0, latest ts of the owned requests and
owned event rows)`; `latency_ms` is `t1 - t0`. `load_ms` and `load_failed` come from the Skill
`tool_result` the activation owns for its `tool_use_id`, else from the hook rows `skill.loaded` and
`skill.load_failed` of that id. `tools_json` counts the owned non-Skill `tool_result` rows by
`tool_name` (compact JSON, sorted keys; PROPOSAL: a row without a name counts as `unknown`).

PROPOSAL (the spec text of step 9 reads as a double count): `error_count` is the owned non-Skill
`tool_result` rows with `success` false plus the owned `api_error` rows plus ONE when the load
failed, so a failed Skill `tool_result` counts once, through `load_failed`. A session without OTel
(decision D6) has no costs, context, window, model, latency, tools or errors (all None) and
`t1 = t0`; `load_ms` and `load_failed` still come from the hook rows.
"""

from __future__ import annotations

import json
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise
from types import MappingProxyType
from typing import Final

from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry.invocations import (
    HOOK_LOAD_FAILED,
    HOOK_LOADED,
    OTEL_TOOL_RESULT,
    SKILL_TOOL,
    Activation,
    DeriveConfig,
    EventRow,
    Invocation,
    RequestRow,
    SessionRows,
    lane_chains,
    lane_of,
    norm_ts,
    step7_key,
)
from yakiire.telemetry.otel_allow import INT64_MAX, INT64_MIN

OTEL_API_ERROR: Final[str] = "api_error"
OTEL_COMPACTION: Final[str] = "compaction"
OWNED_EVENT_NAMES: Final[frozenset[str]] = frozenset(
    {OTEL_TOOL_RESULT, OTEL_API_ERROR, OTEL_COMPACTION}
)
UNKNOWN_TOOL: Final[str] = "unknown"


@dataclass(frozen=True, slots=True)
class Ownership:
    """Who owns what: `request_owner` by `request_key`, `event_owner` by `tel_event.dedupe_key`.

    A value is the index of the owning activation in the sequence given to `assign_owners`, or None.
    Both mappings are copied into read-only views on construction.
    """

    request_owner: Mapping[str, int | None]
    event_owner: Mapping[str, int | None]

    def __post_init__(self) -> None:
        object.__setattr__(self, "request_owner", MappingProxyType(dict(self.request_owner)))
        object.__setattr__(self, "event_owner", MappingProxyType(dict(self.event_owner)))


@dataclass(frozen=True, slots=True)
class _Entry:
    index: int
    prompt_id: str | None


@dataclass(frozen=True, slots=True)
class _LaneActivations:
    """The activations of one lane in step-7 order, with their `t0` instants (non-decreasing)."""

    starts: tuple[int, ...]
    entries: tuple[_Entry, ...]


def _sort_key(a: Activation) -> tuple[tuple[str, str, str, str], str, str, str, str, str]:
    return (
        step7_key(a),
        a.lane,
        a.prompt_id or "",
        a.kind,
        a.quality,
        a.decision_request_key or "",
    )


def sort_activations(activations: Iterable[Activation]) -> tuple[Activation, ...]:
    """The activations in the order of spec 5.4 step 7; equal keys are broken by content."""
    return tuple(sorted(activations, key=_sort_key))


def _require_step7_order(activations: Sequence[Activation]) -> None:
    keys = [step7_key(a) for a in activations]
    for earlier, later in pairwise(keys):
        if earlier > later:
            raise ValueError("activations must be in step-7 order (use sort_activations)")


def _by_lane(activations: Sequence[Activation]) -> Mapping[str, _LaneActivations]:
    starts: dict[str, list[int]] = {}
    entries: dict[str, list[_Entry]] = {}
    for index, a in enumerate(activations):
        starts.setdefault(a.lane, []).append(parse_utc(a.t0))
        entries.setdefault(a.lane, []).append(_Entry(index, a.prompt_id))
    return MappingProxyType(
        {lane: _LaneActivations(tuple(starts[lane]), tuple(entries[lane])) for lane in entries}
    )


def _claims(
    session: SessionRows, activations: Sequence[Activation]
) -> tuple[Mapping[str, int], Mapping[str, int]]:
    """Rule (a): the first claimant of each decision request and each Skill `tool_result`."""
    request_keys = {r.request_key for r in session.requests}
    skill_results: dict[str, list[str]] = {}
    for row in session.events:
        is_skill_result = (
            row.event_name == OTEL_TOOL_RESULT and row.attrs.get("tool_name") == SKILL_TOOL
        )
        if is_skill_result and row.tool_use_id:
            skill_results.setdefault(row.tool_use_id, []).append(row.dedupe_key)
    request_claim: dict[str, int] = {}
    event_claim: dict[str, int] = {}
    for index, a in enumerate(activations):
        if a.decision_request_key is not None and a.decision_request_key in request_keys:
            request_claim.setdefault(a.decision_request_key, index)
        if a.tool_use_id is not None:
            for key in skill_results.get(a.tool_use_id, ()):
                event_claim.setdefault(key, index)
    return request_claim, event_claim


def _latest_eligible(
    lane: _LaneActivations, ms: int, prompt_id: str | None, sticky: bool
) -> int | None:
    """The highest index among the lane's activations that started by `ms` and match the prompt.

    The lane is in step-7 order, so `t0` never decreases with the index: the highest eligible
    index has the latest `t0`, and the higher index wins a tie.
    """
    position = bisect_right(lane.starts, ms) - 1
    while position >= 0:
        entry = lane.entries[position]
        if sticky or entry.prompt_id == prompt_id:
            return entry.index
        position -= 1
    return None


def _owner_by_time(
    row: EventRow | RequestRow,
    chains: Mapping[str, tuple[str, ...]],
    lanes: Mapping[str, _LaneActivations],
    sticky: bool,
) -> int | None:
    """Rule (b) and (c) for one row."""
    try:
        ms = parse_utc(row.ts)
    except ValueError:
        return None
    lane = lane_of(row)
    for member in chains.get(lane, (lane,)):
        candidates = lanes.get(member)
        if candidates is None:
            continue
        found = _latest_eligible(candidates, ms, row.prompt_id, sticky)
        if found is not None:
            return found
    return None


def assign_owners(
    session: SessionRows, activations: Sequence[Activation], cfg: DeriveConfig
) -> Ownership:
    """The owner of every request and every tool, error and compaction row of `session`.

    `activations` must be in step-7 order, else `ValueError`. An empty sequence owns nothing: every
    row maps to None. The result has one entry per request and one per owned-kind event row.
    """
    _require_step7_order(activations)
    chains = lane_chains(session.events, session.requests)
    lanes = _by_lane(activations)
    request_claim, event_claim = _claims(session, activations)
    sticky = cfg.window_scope == "sticky"
    request_owner: dict[str, int | None] = {}
    for request in session.requests:
        claimed = request_claim.get(request.request_key)
        request_owner[request.request_key] = (
            claimed if claimed is not None else _owner_by_time(request, chains, lanes, sticky)
        )
    event_owner: dict[str, int | None] = {}
    for event in session.events:
        if event.event_name not in OWNED_EVENT_NAMES:
            continue
        claimed = event_claim.get(event.dedupe_key)
        event_owner[event.dedupe_key] = (
            claimed if claimed is not None else _owner_by_time(event, chains, lanes, sticky)
        )
    return Ownership(request_owner=request_owner, event_owner=event_owner)


@dataclass(frozen=True, slots=True)
class BatchSlot:
    """Where an activation sits in its batch: the batch has `size` members and this is `rank`."""

    size: int
    rank: int

    def __post_init__(self) -> None:
        if self.size < 1 or not 0 <= self.rank < self.size:
            raise ValueError("a batch slot needs size >= 1 and 0 <= rank < size")


@dataclass(frozen=True, slots=True)
class CostParts:
    """The provisional cost columns of one activation, in micro-dollars (None: not measurable)."""

    decision: int | None
    window: int | None
    inv: int | None
    tag: int | None


NO_COST: Final[CostParts] = CostParts(decision=None, window=None, inv=None, tag=None)


@dataclass(frozen=True, slots=True)
class _LaneRequests:
    """The requests of one lane with a usable `ts`, ordered by instant then key."""

    times: tuple[int, ...]
    keys: tuple[str, ...]


def _require_known_owners(activations: Sequence[Activation], ownership: Ownership) -> None:
    for owners in (ownership.request_owner, ownership.event_owner):
        for owner in owners.values():
            if owner is not None and not 0 <= owner < len(activations):
                raise ValueError("ownership names an activation that is not in the sequence")


def _lane_requests(session: SessionRows) -> Mapping[str, _LaneRequests]:
    found: dict[str, list[tuple[int, str]]] = {}
    for request in session.requests:
        try:
            ms = parse_utc(request.ts)
        except ValueError:
            continue
        found.setdefault(lane_of(request), []).append((ms, request.request_key))
    ordered = {lane: sorted(items) for lane, items in found.items()}
    return MappingProxyType(
        {
            lane: _LaneRequests(tuple(ms for ms, _ in items), tuple(key for _, key in items))
            for lane, items in ordered.items()
        }
    )


def _has_eligible(
    requests: _LaneRequests | None, start_ms: int, end_ms: int, own_decision: str | None
) -> bool:
    """Whether a request other than `own_decision` has `start_ms <= ts < end_ms` in the lane."""
    if requests is None or start_ms >= end_ms:
        return False
    low = bisect_left(requests.times, start_ms)
    high = bisect_left(requests.times, end_ms)
    return any(requests.keys[position] != own_decision for position in range(low, high))


def _lane_runs(
    indexes: Sequence[int], activations: Sequence[Activation], requests: _LaneRequests | None
) -> list[list[int]]:
    """The batches of one lane as runs of consecutive activation indexes."""
    starts = [parse_utc(activations[index].t0) for index in indexes]
    runs: list[list[int]] = [[indexes[0]]]
    for position in range(1, len(indexes)):
        own = activations[indexes[position - 1]].decision_request_key
        if _has_eligible(requests, starts[position - 1], starts[position], own):
            runs.append([])
        runs[-1].append(indexes[position])
    return runs


def plan_batches(
    session: SessionRows, activations: Sequence[Activation], ownership: Ownership
) -> tuple[BatchSlot, ...]:
    """The batch slot of every activation, index-aligned with `activations` (spec 5.4 step 7).

    `activations` must be in step-7 order, else `ValueError`; so must an `ownership` that names an
    index outside the sequence. The rank of a member is its position in the step-7 order, so no row
    order and no stored id can change it. Batches depend on lanes, `t0` and requests only; the
    ownership is checked against the sequence but does not alter them.
    """
    _require_step7_order(activations)
    _require_known_owners(activations, ownership)
    requests = _lane_requests(session)
    by_lane: dict[str, list[int]] = {}
    for index, activation in enumerate(activations):
        by_lane.setdefault(activation.lane, []).append(index)
    slots: dict[int, BatchSlot] = {}
    for lane, indexes in by_lane.items():
        for run in _lane_runs(indexes, activations, requests.get(lane)):
            for rank, index in enumerate(run):
                slots[index] = BatchSlot(size=len(run), rank=rank)
    return tuple(slots[index] for index in range(len(activations)))


def _batch_ids(activations: Sequence[Activation], batches: Sequence[BatchSlot]) -> tuple[int, ...]:
    """The batch number of every activation, from the slots `plan_batches` gave.

    The members of a batch are consecutive activations of one lane (other lanes may sit between
    them in the global order), so each lane is walked on its own. Slots that do not make whole
    batches in rank order cannot come from `plan_batches`: a `ValueError`.
    """
    by_lane: dict[str, list[int]] = {}
    for index, activation in enumerate(activations):
        by_lane.setdefault(activation.lane, []).append(index)
    ids: dict[int, int] = {}
    number = 0
    for indexes in by_lane.values():
        position = 0
        while position < len(indexes):
            size = batches[indexes[position]].size
            members = indexes[position : position + size]
            whole = len(members) == size and all(
                batches[member] == BatchSlot(size=size, rank=rank)
                for rank, member in enumerate(members)
            )
            if not whole:
                raise ValueError("batches must be whole batches in rank order (use plan_batches)")
            ids.update((member, number) for member in members)
            position += size
            number += 1
    return tuple(ids[index] for index in range(len(activations)))


def _storable(value: int) -> int:
    """`value`, or the int64 limit it passes (the database holds no larger integer)."""
    return max(INT64_MIN, min(INT64_MAX, value))


def _share(total: int, slot: BatchSlot) -> int:
    """The share of `slot` in `total`: `total // size` and one more for the first `total % size`."""
    return total // slot.size + (1 if slot.rank < total % slot.size else 0)


def _owned_requests(session: SessionRows, ownership: Ownership) -> list[tuple[RequestRow, int]]:
    owned: list[tuple[RequestRow, int]] = []
    for request in session.requests:
        owner = ownership.request_owner.get(request.request_key)
        if owner is not None:
            owned.append((request, owner))
    return owned


def _batch_totals(
    owned: Sequence[tuple[RequestRow, int]],
    decision_keys: frozenset[str],
    batch_ids: Sequence[int],
) -> tuple[Mapping[int, int], Mapping[int, int]]:
    """The decision and the window cost per batch number; a batch with no decision has no entry."""
    decision: dict[int, int] = {}
    window: dict[int, int] = {}
    for request, owner in owned:
        target = decision if request.request_key in decision_keys else window
        batch = batch_ids[owner]
        target[batch] = target.get(batch, 0) + (request.cost_usd_micros or 0)
    return decision, window


def _tag_costs(
    owned: Sequence[tuple[RequestRow, int]], activations: Sequence[Activation]
) -> list[int]:
    costs = [0] * len(activations)
    for request, owner in owned:
        if request.tag_skill == activations[owner].skill_key:
            costs[owner] += request.cost_usd_micros or 0
    return costs


def provisional_costs(
    session: SessionRows,
    activations: Sequence[Activation],
    ownership: Ownership,
    batches: Sequence[BatchSlot],
) -> tuple[CostParts, ...]:
    """The provisional cost columns of every activation, index-aligned (decision D2).

    `batches` must come from `plan_batches` for the same activations, else `ValueError`. A session
    without OTel has no costs: every field of every result is None. Otherwise the cost of every
    owned request is in exactly one batch total, so the `inv` values plus the cost of the unowned
    requests add up to the cost of all requests, unless a column stopped at an int64 limit.
    """
    if len(batches) != len(activations):
        raise ValueError("batches must have one slot per activation")
    _require_known_owners(activations, ownership)
    batch_ids = _batch_ids(activations, batches)
    if not session.has_otel:
        return tuple(NO_COST for _ in activations)
    owned = _owned_requests(session, ownership)
    decision_keys = frozenset(
        a.decision_request_key for a in activations if a.decision_request_key is not None
    )
    decision_totals, window_totals = _batch_totals(owned, decision_keys, batch_ids)
    tags = _tag_costs(owned, activations)
    parts: list[CostParts] = []
    for index, slot in enumerate(batches):
        batch = batch_ids[index]
        decision_total = decision_totals.get(batch)
        decision = None if decision_total is None else _share(decision_total, slot)
        window = _share(window_totals.get(batch, 0), slot)
        parts.append(
            CostParts(
                decision=decision,  # within int64: at most one decision request per member
                window=_storable(window),
                inv=_storable((decision or 0) + window),
                tag=_storable(tags[index]),
            )
        )
    return tuple(parts)


def _ms(text: str) -> int | None:
    try:
        return parse_utc(text)
    except ValueError:
        return None


def _input_side(request: RequestRow) -> int:
    return request.input_tokens + request.cache_read_tokens + request.cache_creation_tokens


def _is_false(value: object) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() == "false")


def _duration(value: object) -> int | None:
    """A whole, non-negative millisecond count from a numeric attribute, else None."""
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return None
    return round(value)


@dataclass(frozen=True, slots=True)
class _LaneHistory:
    """The requests of one lane with a usable `ts`, in (instant, seq, key) order."""

    times: tuple[int, ...]
    requests: tuple[RequestRow, ...]

    def before(self, ms: int) -> RequestRow | None:
        """The last request with `ts` strictly before `ms`."""
        position = bisect_left(self.times, ms)
        return self.requests[position - 1] if position else None


@dataclass(frozen=True, slots=True)
class _Owned:
    """The rows one activation owns; `window` leaves out decision requests, in content order."""

    window: tuple[RequestRow, ...]
    events: tuple[EventRow, ...]
    latest_ms: int | None


@dataclass(frozen=True, slots=True)
class _View:
    """Session-wide lookups shared by every activation of one derivation."""

    requests: Mapping[str, RequestRow]
    history: Mapping[str, _LaneHistory]
    compactions: Mapping[str, tuple[int, ...]]
    hooks: Mapping[str, tuple[EventRow, ...]]


@dataclass(frozen=True, slots=True)
class _Metrics:
    """Columns that come from the owned rows; all None but `t1_ms` for a session without OTel."""

    t1_ms: int
    latency_ms: int | None = None
    ctx_abs: int | None = None
    ctx_added: int | None = None
    window_requests: int | None = None
    owner_model: str | None = None
    tool_calls: int | None = None
    tools_json: str | None = None
    failed_rows: int | None = None


def _timed_requests(session: SessionRows) -> list[tuple[int, RequestRow]]:
    found: list[tuple[int, RequestRow]] = []
    for request in session.requests:
        ms = _ms(request.ts)
        if ms is not None:
            found.append((ms, request))
    return sorted(
        found,
        key=lambda item: (item[0], -1 if item[1].seq is None else item[1].seq, item[1].request_key),
    )


def _view(session: SessionRows, timed: Sequence[tuple[int, RequestRow]]) -> _View:
    lanes: dict[str, list[tuple[int, RequestRow]]] = {}
    for item in timed:
        lanes.setdefault(lane_of(item[1]), []).append(item)
    compactions: dict[str, list[int]] = {}
    hooks: dict[str, list[EventRow]] = {}
    for event in session.events:
        ms = _ms(event.ts)
        if event.event_name == OTEL_COMPACTION and ms is not None:
            compactions.setdefault(lane_of(event), []).append(ms)
        if event.event_name in (HOOK_LOADED, HOOK_LOAD_FAILED) and event.tool_use_id:
            hooks.setdefault(event.tool_use_id, []).append(event)
    return _View(
        requests=MappingProxyType({r.request_key: r for r in session.requests}),
        history=MappingProxyType(
            {
                lane: _LaneHistory(tuple(ms for ms, _ in items), tuple(r for _, r in items))
                for lane, items in lanes.items()
            }
        ),
        compactions=MappingProxyType({lane: tuple(sorted(ms)) for lane, ms in compactions.items()}),
        hooks=MappingProxyType({key: tuple(rows) for key, rows in hooks.items()}),
    )


def _owned_rows(
    session: SessionRows,
    ownership: Ownership,
    timed: Sequence[tuple[int, RequestRow]],
    decision_keys: frozenset[str],
    count: int,
) -> list[_Owned]:
    window: list[list[RequestRow]] = [[] for _ in range(count)]
    events: list[list[EventRow]] = [[] for _ in range(count)]
    latest: dict[int, int] = {}
    for ms, request in timed:
        owner = ownership.request_owner.get(request.request_key)
        if owner is None:
            continue
        latest[owner] = max(latest.get(owner, ms), ms)
        if request.request_key not in decision_keys:
            window[owner].append(request)
    for event in session.events:
        owner = ownership.event_owner.get(event.dedupe_key)
        if owner is None:
            continue
        events[owner].append(event)
        moment = _ms(event.ts)
        if moment is not None:
            latest[owner] = max(latest.get(owner, moment), moment)
    return [_Owned(tuple(window[i]), tuple(events[i]), latest.get(i)) for i in range(count)]


def _ctx_added(
    baseline: RequestRow | None, first: RequestRow | None, compactions: Sequence[int]
) -> int | None:
    if baseline is None or first is None:
        return None
    low, high = _ms(baseline.ts), _ms(first.ts)
    if low is None or high is None:
        return None
    if bisect_right(compactions, high) > bisect_left(compactions, low):
        return None
    delta = _input_side(first) - _input_side(baseline)
    return _storable(delta) if delta >= 0 else None


def _tool_counts(events: Sequence[EventRow]) -> tuple[int, str, int]:
    """(tool calls, tools_json, failed rows) over the owned non-Skill tool results and errors."""
    counts: dict[str, int] = {}
    failed = 0
    for row in events:
        if row.event_name == OTEL_API_ERROR:
            failed += 1
        elif row.event_name == OTEL_TOOL_RESULT and row.attrs.get("tool_name") != SKILL_TOOL:
            name = row.attrs.get("tool_name")
            label = name if isinstance(name, str) and name else UNKNOWN_TOOL
            counts[label] = counts.get(label, 0) + 1
            if _is_false(row.attrs.get("success")):
                failed += 1
    tools_json = json.dumps(counts, sort_keys=True, separators=(",", ":"))
    return sum(counts.values()), tools_json, failed


def _metrics(a: Activation, t0_ms: int, owned: _Owned, view: _View) -> _Metrics:
    decision = None if a.decision_request_key is None else view.requests.get(a.decision_request_key)
    first = owned.window[0] if owned.window else None
    history = view.history.get(a.lane)
    prior = None if history is None else history.before(t0_ms)
    anchor = first if decision is None else decision
    t1_ms = t0_ms if owned.latest_ms is None else max(t0_ms, owned.latest_ms)
    calls, tools_json, failed = _tool_counts(owned.events)
    return _Metrics(
        t1_ms=t1_ms,
        latency_ms=t1_ms - t0_ms,
        ctx_abs=None if anchor is None else _storable(_input_side(anchor)),
        ctx_added=_ctx_added(
            prior if decision is None else decision, first, view.compactions.get(a.lane, ())
        ),
        window_requests=len(owned.window),
        owner_model=None if first is None else first.model,
        tool_calls=calls,
        tools_json=tools_json,
        failed_rows=failed,
    )


def _load_info(
    a: Activation, owned: Sequence[EventRow], hooks: Mapping[str, Sequence[EventRow]]
) -> tuple[int | None, bool]:
    """(load_ms, load_failed): the owned Skill `tool_result` of the tool use id, else hook rows."""
    if a.tool_use_id is None:
        return None, False
    results = [
        row
        for row in owned
        if row.event_name == OTEL_TOOL_RESULT
        and row.attrs.get("tool_name") == SKILL_TOOL
        and row.tool_use_id == a.tool_use_id
    ]
    rows = hooks.get(a.tool_use_id, ())
    loaded = [row for row in rows if row.event_name == HOOK_LOADED]
    durations = (_duration(row.attrs.get("duration_ms")) for row in (*results, *loaded))
    load_ms = next((value for value in durations if value is not None), None)
    failed = any(_is_false(row.attrs.get("success")) for row in results) or any(
        row.event_name == HOOK_LOAD_FAILED for row in rows
    )
    return load_ms, failed


def _invocation(
    session: SessionRows,
    a: Activation,
    slot: BatchSlot,
    cost: CostParts,
    owned: _Owned,
    view: _View,
) -> Invocation:
    t0 = norm_ts(a.t0)
    t0_ms = parse_utc(t0)
    metrics = _metrics(a, t0_ms, owned, view) if session.has_otel else _Metrics(t1_ms=t0_ms)
    load_ms, load_failed = _load_info(a, owned.events, view.hooks)
    failed = metrics.failed_rows
    return Invocation(
        inv_key="",
        session_id=session.session_id,
        prompt_id=a.prompt_id,
        lane=a.lane,
        user_key=session.user_key,
        team_key=session.team_key,
        agent=session.agent,
        skill_key=a.skill_key,
        plugin_name=a.plugin_name,
        skill_source=a.skill_source,
        name_redacted=a.name_redacted,
        kind=a.kind,
        tool_use_id=a.tool_use_id,
        skill_version=a.skill_version,
        skill_sha256=a.skill_sha256,
        t0=t0,
        t1=format_utc_ms(metrics.t1_ms),
        day=t0[:10],
        batch_size=slot.size,
        batch_rank=slot.rank,
        decision_request_key=a.decision_request_key,
        cost_decision_micros=cost.decision,
        cost_window_micros=cost.window,
        cost_inv_micros=cost.inv,
        cost_tag_micros=cost.tag,
        ctx_abs_tokens=metrics.ctx_abs,
        ctx_added_tokens=metrics.ctx_added,
        window_requests=metrics.window_requests,
        owner_model=metrics.owner_model,
        latency_ms=metrics.latency_ms,
        load_ms=load_ms,
        load_failed=load_failed,
        tool_calls=metrics.tool_calls,
        error_count=None if failed is None else failed + (1 if load_failed else 0),
        tools_json=metrics.tools_json,
        is_eval=session.is_eval,
        quality=a.quality,
    )


def derive_invocations(
    session: SessionRows, activations: Sequence[Activation], cfg: DeriveConfig
) -> list[Invocation]:
    """One `Invocation` per activation, in step-7 order, with every column but `inv_key` ('').

    Pure: reads `session` and `activations`, writes and mutates nothing. The activations may come
    in any order (they are sorted here); two calls on equal input return equal lists.
    """
    ordered = sort_activations(activations)
    ownership = assign_owners(session, ordered, cfg)
    batches = plan_batches(session, ordered, ownership)
    costs = provisional_costs(session, ordered, ownership, batches)
    timed = _timed_requests(session)
    decision_keys = frozenset(
        a.decision_request_key for a in ordered if a.decision_request_key is not None
    )
    owned = _owned_rows(session, ownership, timed, decision_keys, len(ordered))
    view = _view(session, timed)
    return [
        _invocation(session, a, batches[i], costs[i], owned[i], view) for i, a in enumerate(ordered)
    ]
