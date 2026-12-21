"""S05 pipeline M2, unit U03b: the activations of a session without OTel (hook-only).

Rows are built by hand (`EventRow`, `SessionRows`) so every expected value is typed from spec S05
section 5.4 and decisions D-S05-10 (existence) and D5 (typed dedupe); two tests read hook rows
back through the shipped store and loader to see the two-scope case the dedupe exists for.
Nothing is mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_support import at, hook_event, ingest, make_store, shuffled_ingest
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.invocations import (
    HOOK_CHOSEN,
    HOOK_LOAD_FAILED,
    HOOK_LOADED,
    HOOK_TYPED,
    Activation,
    EventRow,
    SessionRows,
    find_activations,
    load_session,
    step7_key,
)
from yakiire.telemetry.pipeline_types import LogRecord, Scalar

ORDERS = ("forward", "reversed", "seed1", "seed2", "seed3", "seed4")


def _hook(
    key: str,
    event: str,
    skill: str | None,
    *,
    ts: str | None = None,
    prompt: str | None = "P1",
    tool_use_id: str | None = None,
    **columns: Any,
) -> EventRow:
    attrs: dict[str, Scalar] = {"envelope_id": key}
    if skill is not None:
        attrs["skill"] = skill
    attrs.update(columns.pop("attrs", {}))
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": ts or at(0),
        "source": "hook",
        "agent": "claude-code",
        "event_name": event,
        "session_id": "S1",
        "prompt_id": prompt,
        "agent_id": None,
        "parent_agent_id": None,
        "tool_use_id": tool_use_id,
        "request_id": None,
        "skill_key": skill,
        "seq": None,
        "attrs": attrs,
    }
    base.update(columns)
    return EventRow(**base)


def _typed(key: str, skill: str | None, **columns: Any) -> EventRow:
    return _hook(key, HOOK_TYPED, skill, **columns)


def _chosen(key: str, skill: str | None, tool_use_id: str | None, **columns: Any) -> EventRow:
    return _hook(key, HOOK_CHOSEN, skill, tool_use_id=tool_use_id, **columns)


def _session(
    events: Sequence[EventRow], *, has_hook: bool = True, has_otel: bool = False
) -> SessionRows:
    return SessionRows(
        session_id="S1",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        is_eval=False,
        has_hook=has_hook,
        has_otel=has_otel,
        events=tuple(events),
        requests=(),
    )


def _acts(events: Sequence[EventRow]) -> tuple[Activation, ...]:
    return find_activations(_session(events))


def _only(events: Sequence[EventRow]) -> Activation:
    found = _acts(events)
    assert len(found) == 1
    return found[0]


def _ordered(events: Sequence[EventRow], name: str) -> list[EventRow]:
    order = list(events)
    if name == "reversed":
        order.reverse()
    elif name.startswith("seed"):
        random.Random(int(name.removeprefix("seed"))).shuffle(order)
    return order


def _keys(found: Sequence[Activation]) -> list[str]:
    return [item.source_dedupe_key for item in found]


def _stored(records: Sequence[LogRecord], seed: int | None = None) -> SessionRows:
    conn = memory_db()
    try:
        store = make_store(conn)
        if seed is None:
            ingest(store, records)
        else:
            shuffled_ingest(store, records, seed)
        loaded = load_session(conn, "S1")
    finally:
        conn.close()
    assert loaded is not None
    return loaded


# -- existence (D-S05-10) ---------------------------------------------------------------------


def test_a_typed_row_always_counts_without_any_other_row() -> None:
    found = _only([_typed("h1", "alpha")])
    assert found.kind == "user"
    assert found.skill_key == "alpha"
    assert found.source_dedupe_key == "h1"


def test_an_agent_chosen_row_counts_when_a_loaded_row_has_its_tool_use_id() -> None:
    found = _only(
        [
            _chosen("t:chosen:T1", "alpha", "T1"),
            _hook("t:loaded:T1", HOOK_LOADED, "alpha", tool_use_id="T1"),
        ]
    )
    assert found.kind == "agent"
    assert found.tool_use_id == "T1"
    assert found.source_dedupe_key == "t:chosen:T1"


def test_an_agent_chosen_row_counts_when_a_load_failed_row_has_its_tool_use_id() -> None:
    found = _only(
        [
            _chosen("t:chosen:T1", "alpha", "T1"),
            _hook("t:failed:T1", HOOK_LOAD_FAILED, "alpha", tool_use_id="T1"),
        ]
    )
    assert found.kind == "agent"
    assert found.tool_use_id == "T1"


def test_an_agent_chosen_row_without_a_finishing_row_is_an_attempt() -> None:
    assert _acts([_chosen("t:chosen:T1", "alpha", "T1")]) == ()


def test_a_loaded_row_of_another_tool_use_id_does_not_finish_the_call() -> None:
    events = [
        _chosen("t:chosen:T1", "alpha", "T1"),
        _hook("t:loaded:T2", HOOK_LOADED, "beta", tool_use_id="T2"),
    ]
    assert _acts(events) == ()


def test_an_orphan_loaded_or_load_failed_row_creates_nothing() -> None:
    events = [
        _hook("t:loaded:T1", HOOK_LOADED, "alpha", tool_use_id="T1"),
        _hook("t:failed:T2", HOOK_LOAD_FAILED, "beta", tool_use_id="T2"),
    ]
    assert _acts(events) == ()


def test_an_agent_chosen_row_without_a_tool_use_id_never_counts() -> None:
    events = [
        _chosen("h:c1", "alpha", None),
        _hook("h:l1", HOOK_LOADED, "alpha", tool_use_id=None),
    ]
    assert _acts(events) == ()


def test_a_mixed_session_keeps_typed_and_finished_calls_and_drops_attempts() -> None:
    events = [
        _typed("h:a", "alpha", ts=at(0)),
        _chosen("t:chosen:T1", "beta", "T1", ts=at(10)),
        _hook("t:loaded:T1", HOOK_LOADED, "beta", tool_use_id="T1", ts=at(20)),
        _chosen("t:chosen:T2", "gamma", "T2", ts=at(30)),
    ]
    assert _keys(_acts(events)) == ["h:a", "t:chosen:T1"]


def test_other_hook_events_never_create_an_activation() -> None:
    events = [_hook("h:s", "skill.shell_injected", "alpha"), _hook("h:t", "tool.called", "alpha")]
    assert _acts(events) == ()


# -- the fields of a hook-only activation -----------------------------------------------------


def test_a_hook_only_activation_carries_the_hook_row_and_no_otel_facts() -> None:
    found = _only(
        [
            _typed(
                "h1",
                "alpha",
                ts=at(40),
                prompt="P7",
                attrs={"skill_version": "1.2.3", "skill_sha256": "ab" * 32},
            )
        ]
    )
    assert found == Activation(
        skill_key="alpha",
        name_redacted=False,
        kind="user",
        lane="main",
        prompt_id="P7",
        tool_use_id=None,
        t0=at(40),
        source_dedupe_key="h1",
        plugin_name=None,
        skill_source=None,
        skill_version="1.2.3",
        skill_sha256="ab" * 32,
        decision_request_key=None,
        quality="hook_only",
        paired=False,
    )


@pytest.mark.parametrize("kind", ["typed", "chosen"])
def test_quality_is_hook_only_and_there_is_no_decision_request(kind: str) -> None:
    if kind == "typed":
        events = [_typed("h1", "alpha")]
    else:
        events = [
            _chosen("t:chosen:T1", "alpha", "T1"),
            _hook("t:loaded:T1", HOOK_LOADED, "alpha", tool_use_id="T1"),
        ]
    found = _only(events)
    assert found.quality == "hook_only"
    assert found.decision_request_key is None
    assert found.paired is False


def test_a_missing_or_malformed_version_and_hash_are_none() -> None:
    bare = _only([_typed("h1", "alpha")])
    odd = _only([_typed("h2", "alpha", attrs={"skill_version": 3, "skill_sha256": ""})])
    assert (bare.skill_version, bare.skill_sha256) == (None, None)
    assert (odd.skill_version, odd.skill_sha256) == (None, None)


def test_the_lane_is_always_main_for_a_hook_row() -> None:
    found = _only([_typed("h1", "alpha", agent_id="sub-1", parent_agent_id="main-1")])
    assert found.lane == "main"


def test_a_redacted_looking_name_is_not_marked_redacted_without_otel() -> None:
    found = _only([_typed("h1", "custom_skill")])
    assert found.skill_key == "custom_skill"
    assert found.name_redacted is False


def test_the_skill_attribute_names_a_row_without_a_skill_key() -> None:
    found = _only([_typed("h1", None, attrs={"skill": "alpha"})])
    assert found.skill_key == "alpha"


def test_a_row_with_no_name_or_an_unparseable_time_is_skipped() -> None:
    events = [_typed("h1", None), _typed("h2", "alpha", ts="not a time"), _typed("h3", "beta")]
    assert _keys(_acts(events)) == ["h3"]


# -- typed dedupe (D5) ------------------------------------------------------------------------


@pytest.mark.parametrize("order", ORDERS)
def test_two_scopes_of_one_typed_command_collapse_to_the_earlier_row(order: str) -> None:
    events = [
        _typed("h:late", "alpha", ts=at(40)),
        _typed("h:early", "alpha", ts=at(0)),
        _typed("h:mid", "alpha", ts=at(10)),
    ]
    assert _keys(_acts(_ordered(events, order))) == ["h:early"]


@pytest.mark.parametrize("order", ORDERS)
def test_equal_instants_are_broken_by_the_smaller_row_key(order: str) -> None:
    events = [_typed("h:c", "alpha"), _typed("h:a", "alpha"), _typed("h:b", "alpha")]
    assert _keys(_acts(_ordered(events, order))) == ["h:a"]


def test_the_earlier_instant_wins_even_when_its_text_sorts_later() -> None:
    whole = _typed("h:b", "alpha", ts="2026-11-26T10:00:03Z")
    millis = _typed("h:a", "alpha", ts="2026-11-26T10:00:03.600Z")
    assert _keys(_acts([millis, whole])) == ["h:b"]
    assert _keys(_acts([whole, millis])) == ["h:b"]


def test_the_row_that_stays_keeps_its_own_time_text() -> None:
    found = _only(
        [_typed("h:b", "alpha", ts="2026-11-26T10:00:03Z"), _typed("h:c", "alpha", ts=at(4000))]
    )
    assert found.t0 == "2026-11-26T10:00:03Z"
    assert found.source_dedupe_key == "h:b"


@pytest.mark.parametrize("prompt", [None, ""])
def test_typed_rows_without_a_prompt_id_are_never_merged(prompt: str | None) -> None:
    events = [_typed("h:a", "alpha", prompt=prompt), _typed("h:b", "alpha", prompt=prompt)]
    assert _keys(_acts(events)) == ["h:a", "h:b"]


def test_typed_rows_of_different_skills_are_not_merged() -> None:
    events = [_typed("h:a", "alpha"), _typed("h:b", "beta")]
    assert _keys(_acts(events)) == ["h:a", "h:b"]


def test_typed_rows_of_different_prompts_are_not_merged() -> None:
    events = [_typed("h:a", "alpha", prompt="P1"), _typed("h:b", "alpha", prompt="P2")]
    assert _keys(_acts(events)) == ["h:a", "h:b"]


def test_a_typed_row_and_an_agent_row_of_one_prompt_and_skill_are_not_merged() -> None:
    events = [
        _typed("h:a", "alpha"),
        _chosen("t:chosen:T1", "alpha", "T1"),
        _hook("t:loaded:T1", HOOK_LOADED, "alpha", tool_use_id="T1"),
    ]
    assert sorted(_keys(_acts(events))) == ["h:a", "t:chosen:T1"]


def test_agent_rows_of_one_prompt_and_skill_are_never_merged() -> None:
    events = [
        _chosen("t:chosen:T1", "alpha", "T1"),
        _hook("t:loaded:T1", HOOK_LOADED, "alpha", tool_use_id="T1"),
        _chosen("t:chosen:T2", "alpha", "T2"),
        _hook("t:loaded:T2", HOOK_LOADED, "alpha", tool_use_id="T2"),
    ]
    assert len(_acts(events)) == 2


def test_merging_in_one_group_leaves_other_groups_alone() -> None:
    events = [
        _typed("h:a1", "alpha", prompt="P1", ts=at(5)),
        _typed("h:a2", "alpha", prompt="P1", ts=at(0)),
        _typed("h:b1", "beta", prompt="P1", ts=at(1)),
        _typed("h:a3", "alpha", prompt="P2", ts=at(2)),
        _typed("h:n1", "alpha", prompt=None, ts=at(3)),
        _typed("h:n2", "alpha", prompt=None, ts=at(4)),
    ]
    assert _keys(_acts(events)) == ["h:a2", "h:b1", "h:a3", "h:n1", "h:n2"]


# -- order and gates --------------------------------------------------------------------------


@pytest.mark.parametrize("order", ORDERS)
def test_the_result_is_in_step7_order_whatever_the_event_order(order: str) -> None:
    events = [
        _typed("h:3", "beta", prompt="P2", ts=at(30)),
        _typed("h:1", "alpha", prompt="P1", ts=at(10)),
        _chosen("t:chosen:T1", "gamma", "T1", ts=at(20)),
        _hook("t:loaded:T1", HOOK_LOADED, "gamma", tool_use_id="T1", ts=at(25)),
        _typed("h:2", "alpha", prompt=None, ts=at(10)),
    ]
    found = _acts(_ordered(events, order))
    assert _keys(found) == ["h:1", "h:2", "t:chosen:T1", "h:3"]
    assert list(found) == sorted(found, key=step7_key)


def test_a_session_with_neither_hook_nor_otel_returns_nothing() -> None:
    session = _session([_typed("h1", "alpha")], has_hook=False, has_otel=False)
    assert find_activations(session) == ()


def test_a_session_without_events_returns_nothing() -> None:
    assert _acts([]) == ()


def test_find_activations_does_not_touch_its_input() -> None:
    session = _session([_typed("h:b", "alpha"), _typed("h:a", "alpha")])
    before = session.events
    find_activations(session)
    assert session.events == before
    assert [row.dedupe_key for row in session.events] == ["h:b", "h:a"]


# -- through the store ------------------------------------------------------------------------


def _two_scope_records() -> list[LogRecord]:
    return [
        hook_event(
            HOOK_TYPED, session="S1", ts=at(0), prompt="P1", skill="alpha", envelope_id="env-b"
        ),
        hook_event(
            HOOK_TYPED, session="S1", ts=at(40), prompt="P1", skill="alpha", envelope_id="env-a"
        ),
        hook_event(
            HOOK_TYPED, session="S1", ts=at(900), prompt="P2", skill="alpha", envelope_id="env-c"
        ),
    ]


@pytest.mark.parametrize("seed", [None, 1, 2, 3])
def test_two_hook_scopes_of_one_command_give_one_activation_through_the_store(
    seed: int | None,
) -> None:
    session = _stored(_two_scope_records(), seed)
    assert (session.has_hook, session.has_otel) == (True, False)
    assert sum(1 for row in session.events if row.event_name == HOOK_TYPED) == 3
    found = find_activations(session)
    assert [(item.prompt_id, item.t0) for item in found] == [("P1", at(0)), ("P2", at(900))]
    assert all(item.quality == "hook_only" for item in found)


def test_an_agent_call_is_counted_through_the_store_only_once_it_finished() -> None:
    records = [
        hook_event(
            HOOK_CHOSEN,
            session="S1",
            ts=at(0),
            prompt="P1",
            tool_use_id="T1",
            skill="alpha",
            envelope_id="env-1",
        ),
        hook_event(
            HOOK_CHOSEN,
            session="S1",
            ts=at(10),
            prompt="P1",
            tool_use_id="T2",
            skill="beta",
            envelope_id="env-2",
        ),
        hook_event(
            HOOK_LOADED,
            session="S1",
            ts=at(20),
            prompt="P1",
            tool_use_id="T2",
            skill="beta",
            envelope_id="env-3",
        ),
    ]
    found = find_activations(_stored(records))
    assert [(item.skill_key, item.tool_use_id) for item in found] == [("beta", "T2")]
