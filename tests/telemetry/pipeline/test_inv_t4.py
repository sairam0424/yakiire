"""S05 pipeline M2, unit U06: batches (spec 5.4 step 7) and the provisional cost columns (D2).

Timelines are typed by hand from spec S05 section 5.4 steps 6 and 7 and the T3, T4 and T4b
examples of section 6; the expected numbers are written out, not computed by the code under test.
Four tests read T3 and T4 back through the shipped store and loader and compare with the spec
tables in `inv_support`. The shuffle test runs on in-memory `SessionRows` (no database in the
loop). Nothing is mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

import dataclasses
import random
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    T3_EXPECTED,
    T3_SESSION,
    T4_EXPECTED,
    T4_SESSION,
    T4_VARIANTS,
    at,
    ingest,
    make_store,
    shuffled_ingest,
    t3_records,
    t4_records,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.inv_ownership import (
    BatchSlot,
    CostParts,
    Ownership,
    assign_owners,
    plan_batches,
    provisional_costs,
    sort_activations,
)
from yakiire.telemetry.invocations import (
    Activation,
    DeriveConfig,
    RequestRow,
    SessionRows,
    find_activations,
    load_session,
)
from yakiire.telemetry.pipeline_types import LogRecord

CFG = DeriveConfig(now=FIXED_NOW)
SEEDS = (1, 2, 3, 4)
SHUFFLES = 300


def _request(key: str, offset: int, cost: int | None = None, **columns: Any) -> RequestRow:
    base: dict[str, Any] = {
        "request_key": key,
        "ts": at(offset),
        "prompt_id": "P1",
        "agent_id": None,
        "parent_agent_id": None,
        "model": None,
        "cost_usd_micros": cost,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "tag_skill": None,
        "tag_plugin": None,
        "seq": None,
    }
    base.update(columns)
    return RequestRow(**base)


def _act(skill: str, offset: int, **columns: Any) -> Activation:
    base: dict[str, Any] = {
        "skill_key": skill,
        "name_redacted": False,
        "kind": "agent",
        "lane": "main",
        "prompt_id": "P1",
        "tool_use_id": None,
        "t0": at(offset),
        "source_dedupe_key": f"o-{skill}",
        "plugin_name": None,
        "skill_source": None,
        "skill_version": None,
        "skill_sha256": None,
        "decision_request_key": None,
        "quality": "full",
        "paired": True,
    }
    base.update(columns)
    return Activation(**base)


def _session(requests: Sequence[RequestRow] = (), *, has_otel: bool = True) -> SessionRows:
    return SessionRows(
        session_id="S1",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        is_eval=False,
        has_hook=True,
        has_otel=has_otel,
        events=(),
        requests=tuple(requests),
    )


def _plan(
    session: SessionRows, activations: Sequence[Activation]
) -> tuple[tuple[Activation, ...], tuple[BatchSlot, ...], tuple[CostParts, ...]]:
    ordered = sort_activations(activations)
    ownership = assign_owners(session, ordered, CFG)
    batches = plan_batches(session, ordered, ownership)
    return ordered, batches, provisional_costs(session, ordered, ownership, batches)


def _shapes(
    requests: Sequence[RequestRow], activations: Sequence[Activation]
) -> list[tuple[int, int]]:
    _, batches, _ = _plan(_session(requests), activations)
    return [(slot.size, slot.rank) for slot in batches]


def _costs(
    requests: Sequence[RequestRow], activations: Sequence[Activation], *, has_otel: bool = True
) -> list[tuple[int | None, int | None, int | None]]:
    _, _, parts = _plan(_session(requests, has_otel=has_otel), activations)
    return [(p.decision, p.window, p.inv) for p in parts]


def _overwrite(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _t4_pair(second_decision: str = "R0", second_t0: int = 10) -> list[Activation]:
    return [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0"),
        _act("beta", second_t0, tool_use_id="T2", decision_request_key=second_decision),
    ]


# Batches: consecutive activations of a lane with no eligible request between them.


def test_two_activations_with_nothing_between_them_form_a_batch() -> None:
    assert _shapes([], [_act("alpha", 0), _act("beta", 10)]) == [(2, 0), (2, 1)]


def test_a_request_between_two_activations_splits_them() -> None:
    assert _shapes([_request("R1", 5)], [_act("alpha", 0), _act("beta", 10)]) == [(1, 0), (1, 0)]


def test_the_own_decision_request_of_the_earlier_activation_does_not_split() -> None:
    requests = [_request("R0", 3, 40)]
    shared = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0"),
        _act("beta", 10, tool_use_id="T2", decision_request_key="R0"),
    ]
    typed_second = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0"),
        _act("beta", 10, kind="user"),
    ]
    assert _shapes(requests, shared) == [(2, 0), (2, 1)]
    assert _shapes(requests, typed_second) == [(2, 0), (2, 1)]


def test_the_decision_request_of_the_later_activation_splits() -> None:
    requests = [_request("R9", 5, 7)]
    assert _shapes(requests, _t4_pair("R9")) == [(1, 0), (1, 0)]


def test_equal_t0_always_batch_even_with_a_request_at_that_instant() -> None:
    acts = [_act("alpha", 0), _act("beta", 0)]
    assert _shapes([], acts) == [(2, 0), (2, 1)]
    assert _shapes([_request("R1", 0)], acts) == [(2, 0), (2, 1)]


@pytest.mark.parametrize(
    ("offset", "splits"),
    [(-1, False), (0, True), (9, True), (10, False), (11, False)],
)
def test_the_interval_is_closed_at_t0_i_and_open_at_the_next_t0(offset: int, splits: bool) -> None:
    shapes = _shapes([_request("R1", offset)], [_act("alpha", 0), _act("beta", 10)])
    assert shapes == ([(1, 0), (1, 0)] if splits else [(2, 0), (2, 1)])


def test_requests_of_other_lanes_do_not_split() -> None:
    in_child = [_request("R1", 5, agent_id="A1", parent_agent_id="main")]
    assert _shapes(in_child, [_act("alpha", 0), _act("beta", 10)]) == [(2, 0), (2, 1)]
    in_main = [_request("R2", 5)]
    child_acts = [_act("alpha", 0, lane="A1"), _act("beta", 10, lane="A1")]
    assert _shapes(in_main, child_acts) == [(2, 0), (2, 1)]


def test_a_chain_of_linked_pairs_is_one_batch_and_a_gap_cuts_it() -> None:
    acts = [_act("alpha", 0), _act("beta", 10), _act("gamma", 20)]
    assert _shapes([], acts) == [(3, 0), (3, 1), (3, 2)]
    assert _shapes([_request("R1", 15)], acts) == [(2, 0), (2, 1), (1, 0)]
    assert _shapes([_request("R1", 5)], acts) == [(1, 0), (2, 0), (2, 1)]


def test_batches_are_planned_per_lane_and_aligned_with_the_input() -> None:
    acts = [_act("alpha", 0), _act("beta", 5, lane="A1"), _act("gamma", 10)]
    assert _shapes([], acts) == [(2, 0), (1, 0), (2, 1)]
    split = [_request("R1", 7)]
    assert _shapes(split, acts) == [(1, 0), (1, 0), (1, 0)]


def test_a_request_without_a_usable_ts_never_splits() -> None:
    bad = dataclasses.replace(_request("R1", 5), ts="not-a-time")
    assert _shapes([bad], [_act("alpha", 0), _act("beta", 10)]) == [(2, 0), (2, 1)]


def test_no_activations_give_empty_results() -> None:
    ownership = Ownership(request_owner={}, event_owner={})
    session = _session([_request("R1", 0, 5)])
    assert plan_batches(session, [], ownership) == ()
    assert provisional_costs(session, [], ownership, []) == ()


def test_the_inputs_are_not_mutated_and_two_runs_agree() -> None:
    session = _session([_request("R0", -1000, 40), _request("R1", 1000, 101)])
    acts = tuple(_t4_pair())
    before = (dataclasses.replace(session), acts)
    first = _plan(session, acts)
    assert _plan(session, acts) == first
    assert (session, acts) == before


@pytest.mark.parametrize(("size", "rank"), [(0, 0), (1, -1), (1, 1), (2, 2)])
def test_a_batch_slot_must_hold_its_rank(size: int, rank: int) -> None:
    with pytest.raises(ValueError, match="size >= 1"):
        BatchSlot(size=size, rank=rank)


def test_results_are_frozen() -> None:
    slot = BatchSlot(size=2, rank=1)
    parts = CostParts(decision=1, window=2, inv=3, tag=0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(slot, "rank", 0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(parts, "inv", 0)


def test_unsorted_activations_and_foreign_owners_are_value_errors() -> None:
    empty = Ownership(request_owner={}, event_owner={})
    with pytest.raises(ValueError, match="step-7 order"):
        plan_batches(_session(), [_act("beta", 10), _act("alpha", 0)], empty)
    for owner in (3, -1):
        foreign = Ownership(request_owner={"R1": owner}, event_owner={})
        with pytest.raises(ValueError, match="not in the sequence"):
            plan_batches(_session(), [_act("alpha", 0)], foreign)
        with pytest.raises(ValueError, match="not in the sequence"):
            provisional_costs(_session(), [_act("alpha", 0)], foreign, [BatchSlot(1, 0)])


def test_slots_that_do_not_match_the_activations_are_value_errors() -> None:
    acts = [_act("alpha", 0), _act("beta", 10)]
    empty = Ownership(request_owner={}, event_owner={})
    with pytest.raises(ValueError, match="one slot per activation"):
        provisional_costs(_session(), acts, empty, [BatchSlot(1, 0)])
    for slots in (
        [BatchSlot(2, 1), BatchSlot(2, 0)],
        [BatchSlot(2, 0), BatchSlot(1, 0)],
        [BatchSlot(3, 0), BatchSlot(3, 1)],
    ):
        with pytest.raises(ValueError, match="whole batches"):
            provisional_costs(_session(), acts, empty, slots)


# Costs: T4 and T4b by hand (decision 20, window 50, inv 70).


def test_t4_shared_decision_is_split_between_both_members() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 100)]
    assert _costs(requests, _t4_pair()) == [(20, 50, 70), (20, 50, 70)]


def test_t4_remainder_of_the_window_goes_to_the_first_rank() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 101)]
    assert _costs(requests, _t4_pair()) == [(20, 51, 71), (20, 50, 70)]


def test_t4_a_later_decision_request_makes_two_batches() -> None:
    requests = [_request("R0", -1000, 40), _request("R9", 5, 7), _request("R1", 1000, 100)]
    assert _costs(requests, _t4_pair("R9")) == [(40, 0, 40), (7, 100, 107)]


def test_t4b_equal_t0_ranks_alpha_first() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 101)]
    assert _costs(requests, _t4_pair(second_t0=0)) == [(20, 51, 71), (20, 50, 70)]


def test_t4b_two_activations_of_one_skill_rank_by_tool_use_id() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 101)]
    acts = [
        _act("alpha", 0, tool_use_id="T2", decision_request_key="R0", source_dedupe_key="o-2"),
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0", source_dedupe_key="o-1"),
    ]
    ordered, batches, parts = _plan(_session(requests), acts)
    assert [a.tool_use_id for a in ordered] == ["T1", "T2"]
    assert [slot.rank for slot in batches] == [0, 1]
    assert [p.inv for p in parts] == [71, 70]


@pytest.mark.parametrize(
    ("window_cost", "shares"),
    [(100, [34, 33, 33]), (101, [34, 34, 33]), (102, [34, 34, 34]), (2, [1, 1, 0])],
)
def test_a_total_is_split_floor_with_the_remainder_on_the_first_ranks(
    window_cost: int, shares: list[int]
) -> None:
    acts = [_act("alpha", 0), _act("beta", 0), _act("gamma", 0)]
    found = _costs([_request("R1", 10, window_cost)], acts)
    assert [window for _, window, _ in found] == shares
    assert sum(shares) == window_cost


def test_the_decision_total_sums_each_distinct_decision_request_once() -> None:
    requests = [_request("Ra", -100, 10), _request("Rb", -90, 11)]
    acts = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="Ra"),
        _act("beta", 10, tool_use_id="T2", decision_request_key="Rb"),
    ]
    assert _costs(requests, acts) == [(11, 0, 11), (10, 0, 10)]


def test_a_null_cost_counts_as_zero_and_a_decision_request_keeps_the_share_present() -> None:
    requests = [_request("R0", -1000, None), _request("R1", 1000, None), _request("R2", 1100, 4)]
    assert _costs(requests, _t4_pair()) == [(0, 2, 2), (0, 2, 2)]


def test_a_session_without_otel_has_no_cost_anywhere() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 100)]
    acts = [_act("alpha", 0, quality="hook_only", paired=False, kind="user"), _act("beta", 10)]
    _, _, parts = _plan(_session(requests, has_otel=False), acts)
    assert parts == (CostParts(None, None, None, None),) * 2


def test_a_typed_member_of_a_batch_with_a_decision_request_gets_a_share() -> None:
    requests = [_request("R0", -1000, 40), _request("R1", 1000, 100)]
    acts = [
        _act("alpha", 0, kind="user"),
        _act("beta", 10, tool_use_id="T2", decision_request_key="R0"),
    ]
    assert _costs(requests, acts) == [(20, 50, 70), (20, 50, 70)]


def test_a_batch_without_a_decision_request_has_no_decision_cost() -> None:
    acts = [_act("alpha", 0, kind="user")]
    assert _costs([_request("R1", 10, 100)], acts) == [(None, 100, 100)]
    assert _costs([], acts) == [(None, 0, 0)]


def test_a_decision_request_owned_outside_the_batch_is_not_counted_twice() -> None:
    requests = [_request("R0", -1000, 40), _request("S", 50, 6), _request("R1", 1000, 100)]
    acts = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0"),
        _act("beta", 100, tool_use_id="T2", decision_request_key="R0"),
    ]
    assert _costs(requests, acts) == [(40, 6, 46), (None, 100, 100)]


def test_cost_tag_sums_what_the_activation_owns_under_its_own_skill() -> None:
    requests = [
        _request("R0", -1000, 40, tag_skill="alpha"),
        _request("W1", 500, 5, tag_skill="alpha"),
        _request("W2", 600, 9, tag_skill="beta"),
        _request("W3", 700, 3),
        _request("R9", 990, 2, tag_skill="beta"),
    ]
    acts = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="R0"),
        _act("beta", 1000, tool_use_id="T2", decision_request_key="R9"),
    ]
    _, _, parts = _plan(_session(requests), acts)
    assert [p.tag for p in parts] == [45, 2]


def test_cost_tag_is_zero_without_a_match_and_none_without_otel() -> None:
    requests = [_request("W1", 10, 5, tag_skill="other"), _request("W2", 20, 7)]
    acts = [_act("alpha", 0, kind="user")]
    assert _plan(_session(requests), acts)[2][0].tag == 0
    assert _plan(_session(requests, has_otel=False), acts)[2][0].tag is None


# Conservation on three hand timelines: the inv values plus the unowned cost are all the cost.


def _timeline_remainder() -> tuple[list[RequestRow], list[Activation]]:
    requests = [
        _request("U", -200, 5),
        _request("Ra", -100, 10),
        _request("Rb", -90, 20),
        _request("W1", 500, 31),
        _request("W2", 600, None),
    ]
    acts = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="Ra"),
        _act("beta", 10, tool_use_id="T2", decision_request_key="Rb"),
        _act("gamma", 20, kind="user"),
    ]
    return requests, acts


def _timeline_lanes() -> tuple[list[RequestRow], list[Activation]]:
    child = {"agent_id": "A1", "parent_agent_id": "main"}
    grandchild = {"agent_id": "A2", "parent_agent_id": "A1"}
    requests = [
        _request("Ra", -50, 30),
        _request("X", 50, 11, **child),
        _request("Rb", 90, 12, **child),
        _request("M1", 200, 7),
        _request("C1", 210, 9, **child),
        _request("C2", 220, 4, **grandchild),
    ]
    acts = [
        _act("alpha", 0, tool_use_id="T1", decision_request_key="Ra"),
        _act("beta", 100, tool_use_id="T2", decision_request_key="Rb", lane="A1"),
    ]
    return requests, acts


def _timeline_prompts() -> tuple[list[RequestRow], list[Activation]]:
    requests = [
        _request("R0", -500, 15),
        _request("W", 100, 1),
        _request("Q", 200, 50, prompt_id="P2"),
        _request("R5", 990, 8),
        _request("W9", 2000, 100),
    ]
    acts = [
        _act("alpha", 0, kind="user"),
        _act("beta", 0, tool_use_id="T2", decision_request_key="R0"),
        _act("gamma", 1000, tool_use_id="T3", decision_request_key="R5"),
    ]
    return requests, acts


TIMELINES: list[Any] = [
    pytest.param(_timeline_remainder, [21, 20, 20], id="remainder"),
    pytest.param(_timeline_lanes, [48, 25], id="lanes"),
    pytest.param(_timeline_prompts, [9, 7, 108], id="prompts"),
]


@pytest.mark.parametrize(("build", "expected_inv"), TIMELINES)
def test_conservation_on_a_hand_timeline(
    build: Callable[[], tuple[list[RequestRow], list[Activation]]], expected_inv: list[int]
) -> None:
    requests, acts = build()
    session = _session(requests)
    ordered, _, parts = _plan(session, acts)
    ownership = assign_owners(session, ordered, CFG)
    assert [p.inv for p in parts] == expected_inv
    assert all(p.inv == (p.decision or 0) + (p.window or 0) for p in parts)
    total = sum(r.cost_usd_micros or 0 for r in requests)
    unowned = sum(
        r.cost_usd_micros or 0 for r in requests if ownership.request_owner[r.request_key] is None
    )
    assert sum(p.inv or 0 for p in parts) + unowned == total


# The spec timelines read back through the store, and independence from row and ingest order.


def _stored_session(
    records: Sequence[LogRecord], session_id: str, seed: int | None = None
) -> SessionRows:
    conn = memory_db()
    try:
        store = make_store(conn)
        if seed is None:
            ingest(store, records)
        else:
            shuffled_ingest(store, records, seed)
        loaded = load_session(conn, session_id)
    finally:
        conn.close()
    assert loaded is not None
    return loaded


def _outcome(
    session: SessionRows,
) -> tuple[tuple[Activation, ...], tuple[BatchSlot, ...], tuple[CostParts, ...]]:
    return _plan(session, find_activations(session))


def test_t3_costs_follow_the_spec() -> None:
    ordered, _, parts = _outcome(_stored_session(t3_records(), T3_SESSION))
    assert len(ordered) == len(T3_EXPECTED)
    for activation, part in zip(ordered, parts, strict=True):
        expected = T3_EXPECTED[activation.skill_key]
        assert part.decision == expected["cost_decision_micros"]
        assert part.window == expected["cost_window_micros"]
        assert part.inv == expected["cost_inv_micros"]


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_batches_and_costs_follow_the_spec(variant: str) -> None:
    ordered, batches, parts = _outcome(_stored_session(t4_records(variant), T4_SESSION))
    assert len(ordered) == len(T4_EXPECTED[variant])
    for activation, slot, part in zip(ordered, batches, parts, strict=True):
        assert activation.tool_use_id is not None
        expected = T4_EXPECTED[variant][activation.tool_use_id]
        assert activation.skill_key == expected["skill_key"]
        assert slot.size == expected["batch_size"]
        assert slot.rank == expected["batch_rank"]
        assert part.decision == expected["cost_decision_micros"]
        assert part.window == expected["cost_window_micros"]
        assert part.inv == expected["cost_inv_micros"]


@pytest.mark.parametrize("variant", T4_VARIANTS)
@pytest.mark.parametrize("seed", SEEDS)
def test_t4_results_do_not_depend_on_the_order_batches_arrived(variant: str, seed: int) -> None:
    forward = _outcome(_stored_session(t4_records(variant), T4_SESSION))
    shuffled = _outcome(_stored_session(t4_records(variant), T4_SESSION, seed))
    assert shuffled == forward


def _shuffled(session: SessionRows, seed: int) -> SessionRows:
    rng = random.Random(seed)
    events = list(session.events)
    requests = list(session.requests)
    rng.shuffle(events)
    rng.shuffle(requests)
    return dataclasses.replace(session, events=tuple(events), requests=tuple(requests))


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_300_shuffles_of_the_input_rows_give_identical_output(variant: str) -> None:
    session = _stored_session(t4_records(variant), T4_SESSION)
    reference = _outcome(session)
    for seed in range(SHUFFLES):
        assert _outcome(_shuffled(session, seed)) == reference
