"""S05 pipeline M2, unit U03a: the decision request of an activation and its quality.

Covers how an agent activation finds its decision request through the Skill tool result of its
tool use (and which tool results do not count), and the precedence that sets the quality: otel_only,
then degraded, then full. Rows are built by hand (`EventRow`, `RequestRow`, `SessionRows`) so every
expected value is typed from spec S05 section 5.4 steps 2 to 5 and decision D-S05-10. Nothing is
mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

import pytest

from tests.telemetry.pipeline.inv_pairing_helpers import _hook, _only, _otel, _request, _result
from yakiire.telemetry.invocations import HOOK_CHOSEN, HOOK_TYPED, EventRow, RequestRow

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
