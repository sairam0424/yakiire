"""S05 pipeline M2, unit U05: ownership of requests and tool rows (spec 5.4 step 6).

Rows and activations are built by hand, so every expected owner is typed from the rules of spec
S05 section 5.4 step 6 and the batch rule of step 7; a few tests read the T3 and T4 timelines of
section 6 back through the shipped store and loader. An owner is the index of the activation in the
sorted sequence. Nothing is mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

import copy
import dataclasses
import itertools
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    T3_SESSION,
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
    OWNED_EVENT_NAMES,
    Ownership,
    assign_owners,
    sort_activations,
)
from yakiire.telemetry.invocations import (
    Activation,
    DeriveConfig,
    EventRow,
    RequestRow,
    SessionRows,
    find_activations,
    load_session,
    step7_key,
)
from yakiire.telemetry.pipeline_types import LogRecord, Scalar

PROMPT_SCOPE = DeriveConfig(now=FIXED_NOW)
STICKY_SCOPE = DeriveConfig(now=FIXED_NOW, window_scope="sticky")
SEEDS = (1, 2, 3, 4)


def _event(key: str, name: str, ts: str, **columns: Any) -> EventRow:
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": ts,
        "source": "otel",
        "agent": "claude-code",
        "event_name": name,
        "session_id": "S1",
        "prompt_id": "P1",
        "agent_id": None,
        "parent_agent_id": None,
        "tool_use_id": None,
        "request_id": None,
        "skill_key": None,
        "seq": None,
        "attrs": {},
    }
    base.update(columns)
    return EventRow(**base)


def _tool(
    key: str, ts: str, *, tool: str = "Read", tool_use_id: str | None = None, **columns: Any
) -> EventRow:
    attrs: Mapping[str, Scalar] = {"tool_name": tool, "success": True}
    return _event(key, "tool_result", ts, tool_use_id=tool_use_id, attrs=attrs, **columns)


def _request(key: str, ts: str, **columns: Any) -> RequestRow:
    base: dict[str, Any] = {
        "request_key": key,
        "ts": ts,
        "prompt_id": "P1",
        "agent_id": None,
        "parent_agent_id": None,
        "model": None,
        "cost_usd_micros": None,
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


def _act(skill: str, t0: str, **columns: Any) -> Activation:
    base: dict[str, Any] = {
        "skill_key": skill,
        "name_redacted": False,
        "kind": "agent",
        "lane": "main",
        "prompt_id": "P1",
        "tool_use_id": None,
        "t0": t0,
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


def _session(events: Sequence[EventRow] = (), requests: Sequence[RequestRow] = ()) -> SessionRows:
    return SessionRows(
        session_id="S1",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        is_eval=False,
        has_hook=True,
        has_otel=True,
        events=tuple(events),
        requests=tuple(requests),
    )


def _request_owners(
    requests: Sequence[RequestRow],
    activations: Sequence[Activation],
    *,
    events: Sequence[EventRow] = (),
    cfg: DeriveConfig = PROMPT_SCOPE,
) -> dict[str, int | None]:
    return dict(assign_owners(_session(events, requests), activations, cfg).request_owner)


def _event_owners(
    events: Sequence[EventRow],
    activations: Sequence[Activation],
    *,
    requests: Sequence[RequestRow] = (),
    cfg: DeriveConfig = PROMPT_SCOPE,
) -> dict[str, int | None]:
    return dict(assign_owners(_session(events, requests), activations, cfg).event_owner)


def _overwrite(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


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


# Rule (a): the decision request and the Skill tool_result belong to their activation.


def test_decision_request_before_t0_goes_to_its_activation() -> None:
    owners = _request_owners(
        [_request("R0", at(-1000)), _request("R9", at(-1000))],
        [_act("alpha", at(0), tool_use_id="T1", decision_request_key="R0")],
    )
    assert owners == {"R0": 0, "R9": None}


def test_rule_a_beats_rule_b_for_a_decision_request() -> None:
    first = _act("alpha", at(0), tool_use_id="T1", decision_request_key="R1")
    second = _act("beta", at(100), tool_use_id="T2", decision_request_key="R2")
    owners = _request_owners([_request("R1", at(500)), _request("R2", at(500))], [first, second])
    assert owners == {"R1": 0, "R2": 1}


def test_shared_decision_request_goes_to_the_first_claimant() -> None:
    first = _act("alpha", at(0), tool_use_id="T1", decision_request_key="R0")
    second = _act("beta", at(10), tool_use_id="T2", decision_request_key="R0")
    owners = _request_owners([_request("R0", at(-1000)), _request("R1", at(1000))], [first, second])
    assert owners == {"R0": 0, "R1": 1}


def test_claim_on_a_request_the_session_does_not_hold_is_ignored() -> None:
    owners = _request_owners(
        [_request("R1", at(10))], [_act("alpha", at(0), decision_request_key="R404")]
    )
    assert owners == {"R1": 0}


def test_skill_tool_result_goes_to_its_activation_even_after_a_later_start() -> None:
    first = _act("alpha", at(0), tool_use_id="T1")
    second = _act("beta", at(100), tool_use_id="T2")
    events = [
        _tool("e1", at(150), tool="Skill", tool_use_id="T1"),
        _tool("e2", at(120), tool="Skill", tool_use_id="T2"),
    ]
    assert _event_owners(events, [first, second]) == {"e1": 0, "e2": 1}


def test_a_tool_result_of_another_tool_with_the_same_tool_use_id_is_not_claimed() -> None:
    first = _act("alpha", at(0), tool_use_id="T1")
    second = _act("beta", at(100), tool_use_id="T2")
    events = [_tool("e1", at(150), tool="Bash", tool_use_id="T1")]
    assert _event_owners(events, [first, second]) == {"e1": 1}


def test_a_shared_skill_tool_result_goes_to_the_first_claimant() -> None:
    first = _act("alpha", at(0), tool_use_id="T1")
    second = _act("beta", at(100), tool_use_id="T1")
    events = [_tool("e1", at(500), tool="Skill", tool_use_id="T1")]
    assert _event_owners(events, [first, second]) == {"e1": 0}


# Rule (b): the latest start by the row's instant, in the row's lane chain.


def test_the_latest_t0_wins_and_a_row_before_the_next_start_stays_with_the_earlier() -> None:
    acts = [_act("alpha", at(0)), _act("beta", at(100))]
    requests = [_request("early", at(50)), _request("late", at(200))]
    assert _request_owners(requests, acts) == {"early": 0, "late": 1}


def test_a_nested_skill_is_the_innermost_owner_while_it_runs() -> None:
    outer = _act("alpha", at(0))
    inner = _act("beta", at(10), kind="nested")
    requests = [_request("before", at(5)), _request("during", at(20)), _request("after", at(900))]
    assert _request_owners(requests, [outer, inner]) == {"before": 0, "during": 1, "after": 1}


def test_a_row_before_every_activation_is_unowned() -> None:
    acts = [_act("alpha", at(100))]
    assert _request_owners([_request("R1", at(50))], acts) == {"R1": None}
    assert _event_owners([_tool("e1", at(50))], acts) == {"e1": None}


def test_a_tool_result_between_two_batch_members_goes_to_the_earlier_member() -> None:
    acts = [_act("alpha", at(0)), _act("beta", at(1000))]
    events = [_tool("mid", at(500)), _tool("edge", at(1000))]
    requests = [_request("R1", at(999)), _request("R2", at(1000))]
    assert _event_owners(events, acts) == {"mid": 0, "edge": 1}
    assert _request_owners(requests, acts) == {"R1": 0, "R2": 1}


def test_equal_t0_goes_to_the_higher_step7_index() -> None:
    acts = [_act("alpha", at(0)), _act("beta", at(0))]
    assert _request_owners([_request("R1", at(10))], acts) == {"R1": 1}


def test_equal_t0_of_one_skill_goes_to_the_higher_tool_use_id() -> None:
    acts = [_act("alpha", at(0), tool_use_id="T1"), _act("alpha", at(0), tool_use_id="T2")]
    assert _request_owners([_request("R1", at(10))], acts) == {"R1": 1}


def test_t0_equal_to_ts_owns_and_one_millisecond_earlier_does_not() -> None:
    acts = [_act("alpha", at(100))]
    requests = [_request("R1", at(99)), _request("R2", at(100)), _request("R3", at(101))]
    assert _request_owners(requests, acts) == {"R1": None, "R2": 0, "R3": 0}


def test_instants_are_compared_not_text() -> None:
    # '.' sorts before 'Z', so as text 10:00:00.000Z is smaller than 10:00:00Z.
    acts = [_act("alpha", "2026-11-26T10:00:00Z")]
    requests = [_request("same", "2026-11-26T10:00:00.000Z"), _request("before", at(-1))]
    assert _request_owners(requests, acts) == {"same": 0, "before": None}


# Lanes.


def test_own_lane_beats_a_later_activation_of_the_ancestor_lane() -> None:
    child = _act("alpha", at(100), lane="A1")
    parent = _act("beta", at(200), lane="main")
    requests = [
        _request("in_child", at(300), agent_id="A1", parent_agent_id="main"),
        _request("in_main", at(300)),
    ]
    assert _request_owners(requests, [child, parent]) == {"in_child": 0, "in_main": 1}


def test_the_ancestor_lane_is_the_fallback_when_the_own_lane_has_nothing_eligible() -> None:
    parent = _act("alpha", at(0), lane="main")
    child_later = _act("beta", at(500), lane="A1")
    requests = [
        _request("no_own", at(300), agent_id="A1", parent_agent_id="main"),
        _request("own", at(600), agent_id="A1", parent_agent_id="main"),
    ]
    assert _request_owners(requests, [parent, child_later]) == {"no_own": 0, "own": 1}


def test_the_nearest_ancestor_is_tried_before_the_grandparent() -> None:
    grand = _act("alpha", at(0), lane="main")
    mid = _act("beta", at(100), lane="A1")
    requests = [_request("deep", at(300), agent_id="A2", parent_agent_id="A1")]
    events = [_tool("seed", at(0), agent_id="A1", parent_agent_id="main")]
    assert _request_owners(requests, [grand, mid], events=events) == {"deep": 1}
    assert _request_owners(requests, [grand], events=events) == {"deep": 0}


def test_siblings_and_descendants_never_own_a_row() -> None:
    sibling = _act("alpha", at(0), lane="B1")
    requests = [_request("R1", at(10), agent_id="A1", parent_agent_id="main")]
    assert _request_owners(requests, [sibling]) == {"R1": None}
    child = _act("beta", at(0), lane="A1")
    rows = [
        _request("in_main", at(10)),
        _request("in_child", at(10), agent_id="A1", parent_agent_id="main"),
    ]
    assert _request_owners(rows, [child]) == {"in_main": None, "in_child": 0}


def test_a_cycle_of_lane_parents_ends_and_still_finds_the_ancestor() -> None:
    in_b = _act("alpha", at(0), lane="B")
    in_a = _act("beta", at(0), lane="A")
    from_a = _request("from_a", at(10), agent_id="A", parent_agent_id="B")
    from_b = _request("from_b", at(10), agent_id="B", parent_agent_id="A")
    assert _request_owners([from_a, from_b], [in_b]) == {"from_a": 0, "from_b": 0}
    assert _request_owners([from_a, from_b], [in_a]) == {"from_a": 0, "from_b": 0}


# Prompts and the sticky scope.


def test_a_row_of_another_prompt_is_unowned_under_prompt_scope_and_owned_when_sticky() -> None:
    acts = [_act("alpha", at(0), prompt_id="P1")]
    requests = [_request("R1", at(10), prompt_id="P2")]
    assert _request_owners(requests, acts) == {"R1": None}
    assert _request_owners(requests, acts, cfg=STICKY_SCOPE) == {"R1": 0}


def test_sticky_scope_still_takes_the_latest_t0_across_prompts() -> None:
    acts = [_act("alpha", at(0), prompt_id="P1"), _act("beta", at(100), prompt_id="P2")]
    requests = [_request("R1", at(200), prompt_id="P1")]
    assert _request_owners(requests, acts) == {"R1": 0}
    assert _request_owners(requests, acts, cfg=STICKY_SCOPE) == {"R1": 1}


def test_none_prompt_matches_none_and_nothing_else() -> None:
    acts = [_act("alpha", at(0), prompt_id=None), _act("beta", at(50), prompt_id="P1")]
    requests = [
        _request("none_late", at(100), prompt_id=None),
        _request("p1_late", at(100), prompt_id="P1"),
        _request("none_early", at(25), prompt_id=None),
        _request("p1_early", at(25), prompt_id="P1"),
    ]
    assert _request_owners(requests, acts) == {
        "none_late": 0,
        "p1_late": 1,
        "none_early": 0,
        "p1_early": None,
    }


# Order of the input.


def test_unsorted_activations_raise_a_value_error() -> None:
    by_time = [_act("beta", at(100)), _act("alpha", at(0))]
    by_skill = [_act("beta", at(0)), _act("alpha", at(0))]
    for unsorted in (by_time, by_skill):
        with pytest.raises(ValueError, match="step-7 order"):
            assign_owners(_session(), unsorted, PROMPT_SCOPE)


def test_sort_activations_gives_step7_order_whatever_the_input_order() -> None:
    twins = [
        _act("beta", at(0), tool_use_id="T2", source_dedupe_key="o-1"),
        _act("alpha", at(100)),
        _act("alpha", at(0), tool_use_id="T9"),
        _act("beta", at(0), tool_use_id="T2", source_dedupe_key="o-1", lane="A1"),
    ]
    expected = sort_activations(twins)
    keys = [step7_key(a) for a in expected]
    assert keys == sorted(keys)
    assert [(a.skill_key, a.lane) for a in expected] == [
        ("alpha", "main"),
        ("beta", "A1"),
        ("beta", "main"),
        ("alpha", "main"),
    ]
    for permutation in itertools.permutations(twins):
        assert sort_activations(permutation) == expected
    assign_owners(_session(), expected, PROMPT_SCOPE)


def test_sort_activations_accepts_any_iterable_and_returns_a_tuple() -> None:
    acts = [_act("beta", at(0)), _act("alpha", at(0))]
    result = sort_activations(a for a in acts)
    assert isinstance(result, tuple)
    assert [a.skill_key for a in result] == ["alpha", "beta"]


# Which rows are covered, and a few edge cases.


def test_every_request_and_every_owned_kind_of_event_has_an_entry() -> None:
    acts = [_act("alpha", at(0))]
    events = [
        _tool("tool", at(10)),
        _event("err", "api_error", at(20)),
        _event("cmp", "compaction", at(30)),
        _event("act", "skill_activated", at(0)),
        _event("api", "api_request", at(5)),
        _event("hook", "skill.loaded", at(1), source="hook"),
    ]
    ownership = assign_owners(_session(events, [_request("R1", at(10))]), acts, PROMPT_SCOPE)
    assert ownership.event_owner == {"tool": 0, "err": 0, "cmp": 0}
    assert ownership.request_owner == {"R1": 0}
    assert frozenset(("tool_result", "api_error", "compaction")) == OWNED_EVENT_NAMES


def test_empty_activations_own_nothing_but_every_row_is_listed() -> None:
    events = [_tool("tool", at(10)), _event("cmp", "compaction", at(30))]
    ownership = assign_owners(_session(events, [_request("R1", at(10))]), [], PROMPT_SCOPE)
    assert ownership.request_owner == {"R1": None}
    assert ownership.event_owner == {"tool": None, "cmp": None}


def test_a_session_without_rows_gives_empty_mappings() -> None:
    ownership = assign_owners(_session(), [_act("alpha", at(0))], PROMPT_SCOPE)
    assert ownership.request_owner == {}
    assert ownership.event_owner == {}


def test_an_unparseable_ts_is_unowned_by_time_but_a_claim_still_applies() -> None:
    acts = [_act("alpha", at(0), tool_use_id="T1", decision_request_key="R1")]
    events = [
        _tool("bad", "not-a-time"),
        _tool("claimed", "not-a-time", tool="Skill", tool_use_id="T1"),
    ]
    requests = [_request("R1", "not-a-time"), _request("R2", "not-a-time")]
    assert _event_owners(events, acts, requests=requests) == {"bad": None, "claimed": 0}
    assert _request_owners(requests, acts, events=events) == {"R1": 0, "R2": None}


# Purity and the result type.


def test_the_inputs_are_not_mutated() -> None:
    acts = [_act("alpha", at(0), tool_use_id="T1"), _act("beta", at(100), tool_use_id="T2")]
    session = _session(
        [_tool("e1", at(50), tool="Skill", tool_use_id="T1"), _tool("e2", at(150))],
        [_request("R1", at(10)), _request("R2", at(120))],
    )
    acts_before = copy.deepcopy(acts)
    session_before = copy.deepcopy(session)
    assign_owners(session, acts, STICKY_SCOPE)
    assert acts == acts_before
    assert session == session_before


def test_two_builds_return_equal_results() -> None:
    acts = [_act("alpha", at(0)), _act("beta", at(0))]
    session = _session([_tool("e1", at(50))], [_request("R1", at(10)), _request("R2", at(20))])
    assert assign_owners(session, acts, PROMPT_SCOPE) == assign_owners(session, acts, PROMPT_SCOPE)


def test_ownership_is_frozen_and_its_mappings_are_read_only() -> None:
    ownership = Ownership(request_owner={"R1": 0}, event_owner={"e1": None})
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(ownership, "request_owner", {})
    view: Any = ownership.request_owner
    with pytest.raises(TypeError):
        view["R1"] = 1
    with pytest.raises(TypeError):
        view["R2"] = 1


def test_ownership_copies_what_it_is_given() -> None:
    given = {"R1": 0}
    ownership = Ownership(request_owner=given, event_owner={})
    given["R1"] = 7
    given["R2"] = 8
    assert ownership.request_owner == {"R1": 0}


# The T3 and T4 timelines of spec section 6, read back through the store.


def _tool_result_owners(session: SessionRows, ownership: Ownership) -> dict[str | None, int | None]:
    return {
        row.tool_use_id: ownership.event_owner[row.dedupe_key]
        for row in session.events
        if row.event_name == "tool_result"
    }


def _owners_of(session: SessionRows) -> Ownership:
    activations = find_activations(session)
    assert sort_activations(activations) == activations
    return assign_owners(session, activations, PROMPT_SCOPE)


def test_t3_requests_and_tool_rows_follow_the_spec() -> None:
    session = _stored_session(t3_records(), T3_SESSION)
    ownership = _owners_of(session)
    # alpha is index 0 (typed at 00.000), beta index 1 (chosen at 03.600, decision R2).
    assert ownership.request_owner == {"R1": 0, "R2": 1, "R3": 1, "R4": 1, "R5": None}
    assert _tool_result_owners(session, ownership) == {"T-read": 0, "T1": 1, "T-bash": 1}


@pytest.mark.parametrize("seed", SEEDS)
def test_t3_ownership_does_not_depend_on_the_order_batches_arrived(seed: int) -> None:
    forward = _owners_of(_stored_session(t3_records(), T3_SESSION))
    shuffled = _owners_of(_stored_session(t3_records(), T3_SESSION, seed))
    assert shuffled == forward


_T4_REQUEST_OWNERS: dict[str, dict[str, int | None]] = {
    "shared_decision": {"R0": 0, "R1": 1},
    "r1_101": {"R0": 0, "R1": 1},
    "later_decision": {"R0": 0, "R9": 1, "R1": 1},
    "equal_t0": {"R0": 0, "R1": 1},
    "same_skill_equal_t0": {"R0": 0, "R1": 1},
}


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_decision_requests_and_the_window_request_follow_the_spec(variant: str) -> None:
    session = _stored_session(t4_records(variant), T4_SESSION)
    ownership = _owners_of(session)
    assert ownership.request_owner == _T4_REQUEST_OWNERS[variant]
    assert _tool_result_owners(session, ownership) == {"T1": 0, "T2": 1}


@pytest.mark.parametrize("variant", T4_VARIANTS)
@pytest.mark.parametrize("seed", SEEDS)
def test_t4_ownership_does_not_depend_on_the_order_batches_arrived(variant: str, seed: int) -> None:
    forward = _owners_of(_stored_session(t4_records(variant), T4_SESSION))
    shuffled = _owners_of(_stored_session(t4_records(variant), T4_SESSION, seed))
    assert shuffled == forward
