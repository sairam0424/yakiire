"""S05 pipeline M2, unit U03a: pairing of OTel and hook rows, kinds, decision request, quality.

Rows are built by hand (`EventRow`, `RequestRow`, `SessionRows`) so every expected value is typed
from spec S05 section 5.4 steps 2 to 5 and decision D-S05-10; a few tests read the T3 and T4
timelines of spec section 6 back through the shipped store and loader. Nothing is mocked, no guard
module is imported, no process and no network.
"""

from __future__ import annotations

import dataclasses
import random
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_support import (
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
from yakiire.telemetry import invocations
from yakiire.telemetry.invocations import (
    HOOK_CHOSEN,
    HOOK_LOAD_FAILED,
    HOOK_LOADED,
    HOOK_TYPED,
    JOIN_TOL_MS,
    Activation,
    EventRow,
    RequestRow,
    SessionRows,
    find_activations,
    load_session,
    step7_key,
)
from yakiire.telemetry.pipeline_types import LogRecord, Scalar

ORDER_NAMES = ("forward", "reversed", "seed1", "seed2", "seed3", "seed4", "seed5", "seed6")
SEEDS = (1, 2, 3)


def _event(key: str, name: str, **columns: Any) -> EventRow:
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": at(0),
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


def _otel(
    key: str,
    skill: str | None,
    trigger: str | None,
    *,
    ts: str | None = None,
    extra: Mapping[str, Scalar] | None = None,
    **columns: Any,
) -> EventRow:
    attrs: dict[str, Scalar] = {}
    if trigger is not None:
        attrs["invocation_trigger"] = trigger
    if skill is not None:
        attrs["skill.name"] = skill
    attrs.update(extra or {})
    return _event(
        key,
        "skill_activated",
        ts=ts or at(0),
        skill_key=skill,
        attrs=attrs,
        **columns,
    )


def _hook(
    key: str,
    event: str,
    skill: str | None,
    *,
    ts: str | None = None,
    prompt: str | None = "P1",
    tool_use_id: str | None = None,
    **attrs: Scalar,
) -> EventRow:
    kept: dict[str, Scalar] = {"envelope_id": key}
    if skill is not None:
        kept["skill"] = skill
    kept.update(attrs)
    return _event(
        key,
        event,
        source="hook",
        ts=ts or at(0),
        prompt_id=prompt,
        tool_use_id=tool_use_id,
        skill_key=skill,
        attrs=kept,
    )


def _result(
    key: str,
    tool_use_id: str | None,
    request_id: str | None,
    *,
    tool_name: str = "Skill",
) -> EventRow:
    return _event(
        key,
        "tool_result",
        tool_use_id=tool_use_id,
        request_id=request_id,
        attrs={"tool_name": tool_name, "success": True},
    )


def _request(key: str) -> RequestRow:
    return RequestRow(
        request_key=key,
        ts=at(0),
        prompt_id="P1",
        agent_id=None,
        parent_agent_id=None,
        model=None,
        cost_usd_micros=None,
        input_tokens=0,
        output_tokens=0,
        cache_read_tokens=0,
        cache_creation_tokens=0,
        tag_skill=None,
        tag_plugin=None,
        seq=None,
    )


def _session(
    events: Sequence[EventRow], requests: Sequence[RequestRow] = (), *, has_otel: bool = True
) -> SessionRows:
    return SessionRows(
        session_id="S1",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        is_eval=False,
        has_hook=True,
        has_otel=has_otel,
        events=tuple(events),
        requests=tuple(requests),
    )


def _acts(
    events: Sequence[EventRow], requests: Sequence[RequestRow] = ()
) -> tuple[Activation, ...]:
    return find_activations(_session(events, requests))


def _only(events: Sequence[EventRow], requests: Sequence[RequestRow] = ()) -> Activation:
    found = _acts(events, requests)
    assert len(found) == 1
    return found[0]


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


def _overwrite(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _ordered(events: Sequence[EventRow], name: str) -> list[EventRow]:
    order = list(events)
    if name == "reversed":
        order.reverse()
    elif name.startswith("seed"):
        random.Random(int(name.removeprefix("seed"))).shuffle(order)
    return order


# -- constants and the type -------------------------------------------------------------------


def test_the_event_names_are_the_ones_the_hook_and_the_otel_allowlist_use() -> None:
    assert HOOK_CHOSEN == "skill.agent_chosen"
    assert HOOK_TYPED == "skill.user_typed"
    assert HOOK_LOADED == "skill.loaded"
    assert HOOK_LOAD_FAILED == "skill.load_failed"
    assert invocations.OTEL_ACTIVATED == "skill_activated"


def test_an_activation_is_frozen_and_has_no_instance_dict() -> None:
    activation = _only([_otel("o1", "alpha", "user-slash")])
    assert not hasattr(activation, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(activation, "kind", "agent")


def test_an_activation_refuses_a_kind_or_quality_the_table_does_not_allow() -> None:
    activation = _only([_otel("o1", "alpha", "user-slash")])
    with pytest.raises(ValueError, match="kind must be one of"):
        dataclasses.replace(activation, kind="loud")
    with pytest.raises(ValueError, match="quality must be one of"):
        dataclasses.replace(activation, quality="great")


# -- kinds and pairing ------------------------------------------------------------------------


def test_an_agent_activation_pairs_with_the_chosen_hook_row() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "claude-proactive", ts=at(0)),
            _hook("h1", HOOK_CHOSEN, "alpha", ts=at(100), tool_use_id="T1"),
            _result("r1", "T1", "R1"),
        ],
        [_request("R1")],
    )
    assert found.paired is True
    assert found.kind == "agent"
    assert found.skill_key == "alpha"
    assert found.name_redacted is False
    assert found.tool_use_id == "T1"
    assert found.decision_request_key == "R1"
    assert found.quality == "full"
    assert found.source_dedupe_key == "o1"
    assert found.t0 == at(0)
    assert found.lane == "main"
    assert found.prompt_id == "P1"


def test_a_user_activation_pairs_with_the_typed_hook_row_and_needs_no_decision() -> None:
    found = _only([_otel("o1", "alpha", "user-slash"), _hook("h1", HOOK_TYPED, "alpha", ts=at(50))])
    assert found.paired is True
    assert found.kind == "user"
    assert found.tool_use_id is None
    assert found.decision_request_key is None
    assert found.quality == "full"


@pytest.mark.parametrize(
    ("trigger", "hook_event"),
    [("claude-proactive", HOOK_TYPED), ("user-slash", HOOK_CHOSEN)],
)
def test_an_activation_does_not_take_a_hook_row_of_the_other_base_kind(
    trigger: str, hook_event: str
) -> None:
    found = _only([_otel("o1", "alpha", trigger), _hook("h1", hook_event, "alpha")])
    assert found.paired is False
    assert found.quality == "otel_only"
    assert found.skill_key == "alpha"


def test_a_nested_activation_pairs_with_the_chosen_hook_row() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "nested-skill"),
            _hook("h1", HOOK_CHOSEN, "alpha", tool_use_id="T1"),
            _result("r1", "T1", "R1"),
        ],
        [_request("R1")],
    )
    assert found.kind == "nested"
    assert found.paired is True
    assert found.quality == "full"


def test_a_nested_activation_does_not_take_a_typed_hook_row() -> None:
    found = _only([_otel("o1", "alpha", "nested-skill"), _hook("h1", HOOK_TYPED, "alpha")])
    assert found.kind == "nested"
    assert found.paired is False


@pytest.mark.parametrize(
    ("hook_offset_ms", "pairs"),
    [
        (-5001, False),
        (-5000, True),
        (-1, True),
        (0, True),
        (4999, True),
        (JOIN_TOL_MS, True),
        (5001, False),
    ],
)
def test_the_join_tolerance_is_inclusive_at_5000_milliseconds(
    hook_offset_ms: int, pairs: bool
) -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", ts=at(10_000)),
            _hook("h1", HOOK_TYPED, "alpha", ts=at(10_000 + hook_offset_ms)),
        ]
    )
    assert found.paired is pairs


def test_the_tolerance_compares_instants_not_text() -> None:
    # 10:00:03Z has no fraction; as text it sorts after 10:00:03.600Z, as an instant before it.
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", ts="2026-11-26T10:00:03Z"),
            _hook("h1", HOOK_TYPED, "alpha", ts="2026-11-26T10:00:08.000Z"),
        ]
    )
    assert found.paired is True
    late = _only(
        [
            _otel("o1", "alpha", "user-slash", ts="2026-11-26T10:00:03Z"),
            _hook("h1", HOOK_TYPED, "alpha", ts="2026-11-26T10:00:08.001Z"),
        ]
    )
    assert late.paired is False


def test_a_name_that_differs_leaves_both_rows_unpaired_and_returns_one_activation() -> None:
    found = _acts([_otel("o1", "alpha", "user-slash"), _hook("h1", HOOK_TYPED, "beta")])
    assert [(a.skill_key, a.paired, a.quality) for a in found] == [("alpha", False, "otel_only")]


@pytest.mark.parametrize("literal", ["custom_skill", "third-party"])
def test_a_redacted_name_pairs_by_kind_and_time_only(literal: str) -> None:
    found = _only([_otel("o1", literal, "user-slash"), _hook("h1", HOOK_TYPED, "alpha")])
    assert found.paired is True
    assert found.skill_key == "alpha"
    assert found.name_redacted is False


@pytest.mark.parametrize("literal", ["custom_skill", "third-party"])
def test_a_redacted_name_still_needs_the_same_base_kind(literal: str) -> None:
    found = _only([_otel("o1", literal, "claude-proactive"), _hook("h1", HOOK_TYPED, "alpha")])
    assert found.paired is False
    assert found.skill_key == literal
    assert found.name_redacted is True


def test_a_redacted_name_still_needs_the_hook_row_inside_the_tolerance() -> None:
    found = _only(
        [
            _otel("o1", "custom_skill", "user-slash", ts=at(0)),
            _hook("h1", HOOK_TYPED, "alpha", ts=at(5001)),
        ]
    )
    assert found.paired is False
    assert found.name_redacted is True


@pytest.mark.parametrize("literal", ["custom_skill", "third-party"])
def test_an_unpaired_redacted_name_keeps_the_literal_and_is_flagged(literal: str) -> None:
    found = _only([_otel("o1", literal, "claude-proactive")])
    assert found.skill_key == literal
    assert found.name_redacted is True
    assert found.quality == "otel_only"


def test_an_unpaired_plain_name_is_not_flagged_as_redacted() -> None:
    assert _only([_otel("o1", "alpha", "user-slash")]).name_redacted is False


def test_a_redacted_activation_paired_with_a_nameless_hook_row_keeps_the_literal() -> None:
    found = _only([_otel("o1", "custom_skill", "user-slash"), _hook("h1", HOOK_TYPED, None)])
    assert found.paired is True
    assert found.skill_key == "custom_skill"
    assert found.name_redacted is True


def test_the_hook_name_comes_from_the_skill_attribute_when_the_column_is_empty() -> None:
    hook = _hook("h1", HOOK_TYPED, "alpha")
    hook = dataclasses.replace(hook, skill_key=None)
    assert _only([_otel("o1", "alpha", "user-slash"), hook]).paired is True


# -- existence --------------------------------------------------------------------------------


@pytest.mark.parametrize("event", [HOOK_CHOSEN, HOOK_TYPED])
def test_hook_rows_alone_make_no_invocation_in_a_session_with_otel(event: str) -> None:
    assert _acts([_hook("h1", event, "alpha", tool_use_id="T1")]) == ()


def test_loaded_and_load_failed_hook_rows_are_not_activations() -> None:
    assert _acts([_hook("h1", HOOK_LOADED, "alpha"), _hook("h2", HOOK_LOAD_FAILED, "alpha")]) == ()


def test_an_unpaired_hook_row_beside_an_activation_is_an_attempt_not_a_second_invocation() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash"),
            _hook("h1", HOOK_TYPED, "alpha", prompt="P2"),
            _hook("h2", HOOK_CHOSEN, "beta", tool_use_id="T9"),
        ]
    )
    assert [(a.skill_key, a.paired) for a in found] == [("alpha", False)]


@pytest.mark.parametrize("order", ["forward", "reversed"])
def test_stacked_typed_commands_give_one_invocation_paired_with_the_first(order: str) -> None:
    events = [
        _otel("o1", "alpha", "user-slash"),
        _hook("h:a", HOOK_TYPED, "alpha", skill_version="v-a"),
        _hook("h:b", HOOK_TYPED, "alpha", skill_version="v-b"),
    ]
    found = _only(_ordered(events, order))
    assert found.paired is True
    assert found.skill_version == "v-a"


def test_a_stacked_pair_with_two_activations_pairs_each_once() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash", seq=0),
            _otel("o2", "alpha", "user-slash", seq=1),
            _hook("h:a", HOOK_TYPED, "alpha", skill_version="v-a"),
            _hook("h:b", HOOK_TYPED, "alpha", skill_version="v-b"),
        ]
    )
    assert [(a.source_dedupe_key, a.skill_version) for a in found] == [
        ("o1", "v-a"),
        ("o2", "v-b"),
    ]


@pytest.mark.parametrize("trigger", ["bogus", "", "USER-SLASH", "user_slash", None])
def test_an_activation_with_an_unknown_or_missing_trigger_is_skipped_without_raising(
    trigger: str | None,
) -> None:
    found = _acts([_otel("o1", "alpha", trigger), _otel("o2", "beta", "user-slash")])
    assert [a.skill_key for a in found] == ["beta"]


def test_an_activation_with_a_trigger_that_is_not_text_is_skipped() -> None:
    row = _event(
        "o1",
        "skill_activated",
        skill_key="alpha",
        attrs={"invocation_trigger": 3, "skill.name": "alpha"},
    )
    assert _acts([row]) == ()


def test_an_activation_without_any_name_is_skipped() -> None:
    assert _acts([_otel("o1", None, "user-slash")]) == ()


def test_the_activation_name_falls_back_to_the_skill_name_attribute() -> None:
    row = dataclasses.replace(_otel("o1", "alpha", "user-slash"), skill_key=None)
    assert _only([row]).skill_key == "alpha"


def test_a_row_whose_timestamp_does_not_parse_is_skipped_without_raising() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash", ts="not a time"),
            _otel("o2", "beta", "user-slash"),
            _hook("h1", HOOK_TYPED, "beta", ts="also not a time"),
        ]
    )
    assert [(a.skill_key, a.paired) for a in found] == [("beta", False)]


# -- prompt groups and the order of pairing ---------------------------------------------------


def test_a_hook_row_of_another_prompt_does_not_pair() -> None:
    found = _only(
        [_otel("o1", "alpha", "user-slash"), _hook("h1", HOOK_TYPED, "alpha", prompt="P2")]
    )
    assert found.paired is False


def test_rows_without_a_prompt_id_pair_with_each_other() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", prompt_id=None),
            _hook("h1", HOOK_TYPED, "alpha", prompt=None),
        ]
    )
    assert found.paired is True
    assert found.prompt_id is None


@pytest.mark.parametrize(("otel_prompt", "hook_prompt"), [(None, "P1"), ("P1", None)])
def test_a_missing_prompt_id_does_not_pair_with_a_present_one(
    otel_prompt: str | None, hook_prompt: str | None
) -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", prompt_id=otel_prompt),
            _hook("h1", HOOK_TYPED, "alpha", prompt=hook_prompt),
        ]
    )
    assert found.paired is False


def test_two_prompts_pair_independently() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash", ts=at(0), prompt_id="P1"),
            _otel("o2", "alpha", "user-slash", ts=at(100), prompt_id="P2"),
            _hook("h1", HOOK_TYPED, "alpha", ts=at(0), prompt="P2", skill_version="v-p2"),
        ]
    )
    assert [(a.prompt_id, a.paired, a.skill_version) for a in found] == [
        ("P1", False, None),
        ("P2", True, "v-p2"),
    ]


def test_a_hook_row_is_taken_once_and_the_earlier_activation_takes_it() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash", ts=at(0)),
            _otel("o2", "alpha", "user-slash", ts=at(100)),
            _hook("h1", HOOK_TYPED, "alpha", ts=at(50)),
        ]
    )
    assert [(a.source_dedupe_key, a.paired) for a in found] == [("o1", True), ("o2", False)]


def test_an_activation_skips_a_hook_row_of_another_name_and_takes_the_next() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash"),
            _hook("h1", HOOK_TYPED, "beta", skill_version="v-beta"),
            _hook("h2", HOOK_TYPED, "alpha", ts=at(100), skill_version="v-alpha"),
        ]
    )
    assert found.paired is True
    assert found.skill_version == "v-alpha"


def test_activations_take_hook_rows_in_seq_order_before_key_order() -> None:
    found = _acts(
        [
            _otel("o-z", "alpha", "user-slash", seq=0),
            _otel("o-a", "alpha", "user-slash", seq=1),
            _hook("h1", HOOK_TYPED, "alpha", skill_version="v1"),
            _hook("h2", HOOK_TYPED, "alpha", skill_version="v2"),
        ]
    )
    assert [(a.source_dedupe_key, a.skill_version) for a in found] == [
        ("o-a", "v2"),
        ("o-z", "v1"),
    ]


# -- t0, lane, identity columns --------------------------------------------------------------------


def test_t0_is_the_earlier_of_the_two_timestamps_as_the_row_wrote_it() -> None:
    hook_first = _only(
        [
            _otel("o1", "alpha", "user-slash", ts="2026-11-26T10:00:03.600Z"),
            _hook("h1", HOOK_TYPED, "alpha", ts="2026-11-26T10:00:03Z"),
        ]
    )
    assert hook_first.t0 == "2026-11-26T10:00:03Z"
    otel_first = _only(
        [
            _otel("o1", "alpha", "user-slash", ts="2026-11-26T10:00:03Z"),
            _hook("h1", HOOK_TYPED, "alpha", ts="2026-11-26T10:00:03.600Z"),
        ]
    )
    assert otel_first.t0 == "2026-11-26T10:00:03Z"


def test_t0_of_an_unpaired_activation_is_its_own_timestamp() -> None:
    assert _only([_otel("o1", "alpha", "user-slash", ts=at(7))]).t0 == at(7)


def test_the_lane_is_the_agent_id_of_the_activation_row_else_main() -> None:
    sub = _only([_otel("o1", "alpha", "claude-proactive", agent_id="A1")])
    main = _only([_otel("o1", "alpha", "claude-proactive")])
    assert (sub.lane, main.lane) == ("A1", "main")


def test_the_lane_comes_from_the_activation_row_not_the_hook_row() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "claude-proactive", agent_id="A1"),
            _hook("h1", HOOK_CHOSEN, "alpha", tool_use_id="T1"),
        ]
    )
    assert found.lane == "A1"


def test_the_tool_use_id_is_the_hook_rows_else_the_activation_rows() -> None:
    hook_id = _only(
        [
            _otel("o1", "alpha", "claude-proactive", tool_use_id="T-otel"),
            _hook("h1", HOOK_CHOSEN, "alpha", tool_use_id="T-hook"),
        ]
    )
    assert hook_id.tool_use_id == "T-hook"
    otel_id = _only([_otel("o1", "alpha", "claude-proactive", tool_use_id="T-otel")])
    assert otel_id.tool_use_id == "T-otel"
    fallback = _only(
        [
            _otel("o1", "alpha", "claude-proactive", tool_use_id="T-otel"),
            _hook("h1", HOOK_CHOSEN, "alpha"),
        ]
    )
    assert fallback.tool_use_id == "T-otel"


def test_plugin_and_source_come_from_the_activation_and_version_from_the_hook() -> None:
    sha = "a" * 64
    found = _only(
        [
            _otel(
                "o1",
                "alpha",
                "user-slash",
                extra={"plugin.name": "plug", "skill.source": "plugin"},
            ),
            _hook("h1", HOOK_TYPED, "alpha", skill_version="1.2.3", skill_sha256=sha),
        ]
    )
    assert (found.plugin_name, found.skill_source) == ("plug", "plugin")
    assert (found.skill_version, found.skill_sha256) == ("1.2.3", sha)


def test_an_unpaired_activation_has_no_version_or_hash() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", extra={"plugin.name": "plug"}),
            _hook("h1", HOOK_TYPED, "alpha", prompt="P2", skill_version="9", skill_sha256="b" * 64),
        ]
    )
    assert found.plugin_name == "plug"
    assert (found.skill_version, found.skill_sha256) == (None, None)


def test_attributes_that_are_not_text_are_ignored() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash", extra={"plugin.name": 5, "skill.source": ""}),
            _hook("h1", HOOK_TYPED, "alpha", skill_version=7),
        ]
    )
    assert (found.plugin_name, found.skill_source, found.skill_version) == (None, None, None)


# -- decision request -------------------------------------------------------------------------


def _agent_events(*extra: EventRow) -> list[EventRow]:
    return [
        _otel("o1", "alpha", "claude-proactive"),
        _hook("h1", HOOK_CHOSEN, "alpha", tool_use_id="T1"),
        *extra,
    ]


def test_the_decision_request_is_found_through_the_skill_tool_result() -> None:
    found = _only(_agent_events(_result("r1", "T1", "R7")), [_request("R6"), _request("R7")])
    assert found.decision_request_key == "R7"
    assert found.quality == "full"


def test_a_request_id_that_names_no_stored_request_is_no_decision() -> None:
    found = _only(_agent_events(_result("r1", "T1", "R7")), [_request("R6")])
    assert found.decision_request_key is None
    assert found.quality == "degraded"


def test_a_tool_result_of_another_tool_is_no_decision() -> None:
    found = _only(_agent_events(_result("r1", "T1", "R7", tool_name="Read")), [_request("R7")])
    assert found.decision_request_key is None


def test_a_tool_result_without_a_request_id_is_no_decision() -> None:
    found = _only(_agent_events(_result("r1", "T1", None)), [_request("R7")])
    assert found.decision_request_key is None
    assert found.quality == "degraded"


def test_a_tool_result_of_another_tool_use_is_no_decision() -> None:
    found = _only(_agent_events(_result("r1", "T2", "R7")), [_request("R7")])
    assert found.decision_request_key is None


def test_without_a_tool_result_there_is_no_decision() -> None:
    found = _only(_agent_events(), [_request("R7")])
    assert found.decision_request_key is None
    assert found.quality == "degraded"


def test_the_first_tool_result_that_names_a_stored_request_wins() -> None:
    found = _only(
        _agent_events(_result("r1", "T1", "R-gone"), _result("r2", "T1", "R7")), [_request("R7")]
    )
    assert found.decision_request_key == "R7"


def test_an_unpaired_activation_finds_its_decision_through_its_own_tool_use_id() -> None:
    found = _only(
        [_otel("o1", "alpha", "claude-proactive", tool_use_id="T1"), _result("r1", "T1", "R7")],
        [_request("R7")],
    )
    assert found.paired is False
    assert found.decision_request_key == "R7"
    assert found.quality == "otel_only"


def test_a_paired_activation_whose_hook_row_has_no_tool_use_id_uses_its_own() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "claude-proactive", tool_use_id="T1"),
            _hook("h1", HOOK_CHOSEN, "alpha"),
            _result("r1", "T1", "R7"),
        ],
        [_request("R7")],
    )
    assert found.decision_request_key == "R7"
    assert found.quality == "full"


def test_a_typed_skill_has_no_decision_request_and_stays_full() -> None:
    found = _only(
        [
            _otel("o1", "alpha", "user-slash"),
            _hook("h1", HOOK_TYPED, "alpha"),
            _result("r1", None, "R7"),
        ],
        [_request("R7")],
    )
    assert found.decision_request_key is None
    assert found.quality == "full"


# -- quality ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("trigger", "paired", "decision", "quality"),
    [
        ("claude-proactive", True, True, "full"),
        ("claude-proactive", True, False, "degraded"),
        ("claude-proactive", False, True, "otel_only"),
        ("claude-proactive", False, False, "otel_only"),
        ("nested-skill", True, True, "full"),
        ("nested-skill", True, False, "degraded"),
        ("nested-skill", False, True, "otel_only"),
        ("nested-skill", False, False, "otel_only"),
        ("user-slash", True, False, "full"),
        ("user-slash", False, False, "otel_only"),
    ],
)
def test_quality_follows_the_precedence_otel_only_then_degraded_then_full(
    trigger: str, paired: bool, decision: bool, quality: str
) -> None:
    hook_event = HOOK_TYPED if trigger == "user-slash" else HOOK_CHOSEN
    events = [_otel("o1", "alpha", trigger, tool_use_id="T1")]
    if paired:
        events.append(_hook("h1", hook_event, "alpha", tool_use_id="T1"))
    requests: list[RequestRow] = []
    if decision:
        events.append(_result("r1", "T1", "R7"))
        requests.append(_request("R7"))
    assert _only(events, requests).quality == quality


# -- order, purity, determinism ---------------------------------------------------------------


def test_step7_key_is_instant_skill_tool_use_id_and_source_key() -> None:
    plain = _only([_otel("o1", "alpha", "claude-proactive", ts="2026-11-26T10:00:03Z")])
    with_id = _only(
        [
            _otel("o1", "alpha", "claude-proactive", tool_use_id="T1"),
            _hook("h1", HOOK_CHOSEN, "alpha", tool_use_id="T1"),
        ]
    )
    assert step7_key(plain) == ("2026-11-26T10:00:03.000Z", "alpha", "", "o1")
    assert step7_key(with_id) == (at(0), "alpha", "T1", "o1")


def test_activations_are_ordered_by_step7_key_with_every_tie_broken_by_content() -> None:
    found = _acts(
        [
            _otel("o5", "beta", "user-slash", ts=at(0), prompt_id="P5"),
            _otel("o4", "alpha", "claude-proactive", ts=at(0), tool_use_id="T2", prompt_id="P4"),
            _otel("o3", "alpha", "claude-proactive", ts=at(0), tool_use_id="T1", prompt_id="P3"),
            _otel("o2", "alpha", "user-slash", ts=at(0), prompt_id="P2"),
            _otel("o1", "alpha", "user-slash", ts=at(0), prompt_id="P1"),
            _otel("o0", "zeta", "user-slash", ts=at(-1), prompt_id="P0"),
        ]
    )
    assert [a.source_dedupe_key for a in found] == ["o0", "o1", "o2", "o3", "o4", "o5"]


def test_the_order_compares_instants_not_the_text_of_the_timestamps() -> None:
    found = _acts(
        [
            _otel("o1", "alpha", "user-slash", ts="2026-11-26T10:00:03.600Z", prompt_id="P1"),
            _otel("o2", "zeta", "user-slash", ts="2026-11-26T10:00:03Z", prompt_id="P2"),
        ]
    )
    assert [a.skill_key for a in found] == ["zeta", "alpha"]


def _rich_events() -> list[EventRow]:
    return [
        _otel("o1", "alpha", "user-slash", ts=at(0), prompt_id="P1"),
        _hook("h1", HOOK_TYPED, "alpha", ts=at(10), prompt="P1", skill_version="v1"),
        _hook("h2", HOOK_TYPED, "alpha", ts=at(10), prompt="P1", skill_version="v2"),
        _otel("o2", "beta", "claude-proactive", ts=at(2000), prompt_id="P1", seq=3),
        _hook("h3", HOOK_CHOSEN, "beta", ts=at(2100), prompt="P1", tool_use_id="T1"),
        _result("r1", "T1", "R1"),
        _otel("o3", "custom_skill", "nested-skill", ts=at(3000), prompt_id="P2", agent_id="A1"),
        _hook("h4", HOOK_CHOSEN, "gamma", ts=at(3000), prompt="P2", tool_use_id="T2"),
        _result("r2", "T2", "R-gone"),
        _otel("o4", "third-party", "user-slash", ts=at(4000), prompt_id=None),
        _otel("o5", "delta", "claude-proactive", ts=at(9000), prompt_id="P3", tool_use_id="T3"),
        _hook("h5", HOOK_CHOSEN, "delta", ts=at(15_000), prompt="P3", tool_use_id="T3"),
        _otel("o6", "alpha", "bogus", ts=at(0), prompt_id="P1"),
    ]


@pytest.mark.parametrize("order", ORDER_NAMES)
def test_the_input_order_of_the_events_never_changes_the_result(order: str) -> None:
    forward = _acts(_rich_events(), [_request("R1")])
    shuffled = _acts(_ordered(_rich_events(), order), [_request("R1")])
    assert shuffled == forward
    assert [(a.skill_key, a.paired, a.quality) for a in forward] == [
        ("alpha", True, "full"),
        ("beta", True, "full"),
        ("gamma", True, "degraded"),
        ("third-party", False, "otel_only"),
        ("delta", False, "otel_only"),
    ]


def test_two_runs_over_the_same_session_return_equal_tuples() -> None:
    session = _session(_rich_events(), [_request("R1")])
    first = find_activations(session)
    second = find_activations(session)
    assert isinstance(first, tuple)
    assert first == second


def test_the_session_is_not_changed_by_the_search() -> None:
    session = _session(_rich_events(), [_request("R1")])
    before = repr(session)
    events = session.events
    rows = tuple(events)
    find_activations(session)
    assert repr(session) == before
    assert session.events is events
    assert all(left is right for left, right in zip(session.events, rows, strict=True))


# -- the spec timelines read back through the store -------------------------------------------


def test_t3_gives_the_typed_alpha_and_the_chosen_beta_with_its_decision_request() -> None:
    found = find_activations(_stored_session(t3_records(), T3_SESSION))
    assert [
        (a.skill_key, a.kind, a.paired, a.tool_use_id, a.decision_request_key, a.quality, a.t0)
        for a in found
    ] == [
        ("alpha", "user", True, None, None, "full", at(0)),
        ("beta", "agent", True, "T1", "R2", "full", at(3600)),
    ]


_T4_EXPECTED: dict[str, list[tuple[str, str, str, str]]] = {
    "shared_decision": [("alpha", "T1", "R0", at(0)), ("beta", "T2", "R0", at(10))],
    "r1_101": [("alpha", "T1", "R0", at(0)), ("beta", "T2", "R0", at(10))],
    "later_decision": [("alpha", "T1", "R0", at(0)), ("beta", "T2", "R9", at(10))],
    "equal_t0": [("alpha", "T1", "R0", at(0)), ("beta", "T2", "R0", at(0))],
    "same_skill_equal_t0": [("alpha", "T1", "R0", at(0)), ("alpha", "T2", "R0", at(0))],
}


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_variants_give_two_paired_agent_activations_with_their_decision_requests(
    variant: str,
) -> None:
    found = find_activations(_stored_session(t4_records(variant), T4_SESSION))
    assert [(a.skill_key, a.tool_use_id, a.decision_request_key, a.t0) for a in found] == (
        _T4_EXPECTED[variant]
    )
    assert all(a.paired and a.kind == "agent" and a.quality == "full" for a in found)


@pytest.mark.parametrize("variant", T4_VARIANTS)
@pytest.mark.parametrize("seed", SEEDS)
def test_the_order_in_which_batches_arrived_never_changes_the_activations(
    variant: str, seed: int
) -> None:
    forward = find_activations(_stored_session(t4_records(variant), T4_SESSION))
    shuffled = find_activations(_stored_session(t4_records(variant), T4_SESSION, seed))
    assert shuffled == forward
