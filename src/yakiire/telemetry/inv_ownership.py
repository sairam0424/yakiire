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
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise
from types import MappingProxyType
from typing import Final

from yakiire.core.clock import parse_utc
from yakiire.telemetry.invocations import (
    OTEL_TOOL_RESULT,
    SKILL_TOOL,
    Activation,
    DeriveConfig,
    EventRow,
    RequestRow,
    SessionRows,
    lane_chains,
    lane_of,
    step7_key,
)

OTEL_API_ERROR: Final[str] = "api_error"
OTEL_COMPACTION: Final[str] = "compaction"
OWNED_EVENT_NAMES: Final[frozenset[str]] = frozenset(
    {OTEL_TOOL_RESULT, OTEL_API_ERROR, OTEL_COMPACTION}
)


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
    requests add up to the cost of all requests.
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
                decision=decision, window=window, inv=(decision or 0) + window, tag=tags[index]
            )
        )
    return tuple(parts)
