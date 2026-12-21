"""S05 pipeline M2, unit U03a: how OTel and hook rows pair, and what an activation carries.

Covers the hook and OTel event names, the frozen `Activation` type, the kinds, the pairing of an
OTel row with a hook row (base kind, the 5000 ms join tolerance, redacted names), which rows make
an invocation at all, prompt groups and the order in which hook rows are taken, and the t0, lane,
tool use id, plugin, source and version columns. Rows are built by hand (`EventRow`, `RequestRow`,
`SessionRows`) so every expected value is typed from spec S05 section 5.4 steps 2 to 5 and decision
D-S05-10. Nothing is mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

import dataclasses

import pytest

from tests.telemetry.pipeline.inv_pairing_helpers import (
    _acts,
    _event,
    _hook,
    _only,
    _ordered,
    _otel,
    _request,
    _result,
)
from tests.telemetry.pipeline.inv_support import at
from yakiire.telemetry import invocations
from yakiire.telemetry.invocations import (
    HOOK_CHOSEN,
    HOOK_LOAD_FAILED,
    HOOK_LOADED,
    HOOK_TYPED,
    JOIN_TOL_MS,
)


def _overwrite(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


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
