"""Ownership of API requests and tool rows by activation (S05 milestone M2, spec 5.4 step 6).

`assign_owners` answers one question for every `tel_api_request` row and for every `tool_result`,
`api_error` and `compaction` row of a session: which activation, if any, owns it. The answer is the
index of the activation in the sequence the caller passed, which must already be in the order of
spec 5.4 step 7 (`sort_activations`, `invocations.step7_key`). The module reads no database, writes
nothing and never mutates its arguments; cost, window and batch arithmetic belong to later units.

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
"""

from __future__ import annotations

from bisect import bisect_right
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
