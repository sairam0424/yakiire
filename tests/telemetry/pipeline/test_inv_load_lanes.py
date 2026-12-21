"""S05 pipeline M2, unit U02: `lane_of` and `lane_chains`, the lane helpers over loaded rows.

Every expected value is typed by hand from the spec, never computed by the code under test. Rows are
built in memory as `EventRow` and `RequestRow` values (a local helper per row type), so no database
is opened. No guard module is imported and nothing is mocked.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_load_helpers import T0, _assign
from yakiire.telemetry.invocations import EventRow, RequestRow, lane_chains, lane_of


def _event(key: str, **columns: Any) -> EventRow:
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": T0,
        "source": "otel",
        "agent": "claude-code",
        "event_name": "skill_activated",
        "session_id": "S1",
        "prompt_id": None,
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


def _request(key: str, **columns: Any) -> RequestRow:
    base: dict[str, Any] = {
        "request_key": key,
        "ts": T0,
        "prompt_id": None,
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


# -- lane_of -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("agent_id", "expected"), [("A1", "A1"), (None, "main"), ("", "main"), ("main", "main")]
)
def test_lane_of_is_the_agent_id_or_main(agent_id: str | None, expected: str) -> None:
    assert lane_of(_event("k", agent_id=agent_id)) == expected
    assert lane_of(_request("r", agent_id=agent_id)) == expected


# -- lane_chains ---------------------------------------------------------------------------------


def test_no_rows_give_no_chains() -> None:
    assert lane_chains((), ()) == {}


def test_a_lane_without_a_parent_is_a_chain_of_one() -> None:
    chains = lane_chains([_event("k1"), _event("k2", agent_id="A1")], ())
    assert chains == {"A1": ("A1",), "main": ("main",)}


def test_a_chain_runs_up_to_the_grandparent_and_beyond() -> None:
    events = [
        _event("k1", agent_id="A3", parent_agent_id="A2"),
        _event("k2", agent_id="A2", parent_agent_id="A1"),
        _event("k3", agent_id="A1", parent_agent_id="A0"),
        _event("k4", agent_id="A0"),
    ]
    assert lane_chains(events, ()) == {
        "A0": ("A0",),
        "A1": ("A1", "A0"),
        "A2": ("A2", "A1", "A0"),
        "A3": ("A3", "A2", "A1", "A0"),
    }


def test_a_parent_that_owns_no_row_ends_the_chain() -> None:
    chains = lane_chains([_event("k1", agent_id="A1", parent_agent_id="ghost")], ())
    assert chains == {"A1": ("A1", "ghost")}


def test_a_cycle_stops_at_the_first_repeated_lane() -> None:
    events = [
        _event("k1", agent_id="A", parent_agent_id="B"),
        _event("k2", agent_id="B", parent_agent_id="C"),
        _event("k3", agent_id="C", parent_agent_id="A"),
        _event("k4", agent_id="S", parent_agent_id="S"),
    ]
    assert lane_chains(events, ()) == {
        "A": ("A", "B", "C"),
        "B": ("B", "C", "A"),
        "C": ("C", "A", "B"),
        "S": ("S",),
    }


def test_disagreeing_parents_resolve_to_the_smallest_string_in_any_row_order() -> None:
    rows = [
        _event("k1", agent_id="A1", parent_agent_id="Z"),
        _event("k2", agent_id="A1", parent_agent_id="B"),
        _event("k3", agent_id="A1", parent_agent_id="M"),
        _event("k4", agent_id="A1"),
    ]
    expected = {"A1": ("A1", "B")}
    assert lane_chains(rows, ()) == expected
    assert lane_chains(list(reversed(rows)), ()) == expected


def test_parents_seen_only_on_requests_count_and_lanes_merge_across_both_lists() -> None:
    events = [_event("k1", agent_id="A2")]
    requests = [
        _request("r1", agent_id="A2", parent_agent_id="A1"),
        _request("r2", agent_id="A1", parent_agent_id="main"),
        _request("r3"),
    ]
    assert lane_chains(events, requests) == {
        "A1": ("A1", "main"),
        "A2": ("A2", "A1", "main"),
        "main": ("main",),
    }


def test_an_empty_parent_id_is_no_parent() -> None:
    assert lane_chains([_event("k1", agent_id="A1", parent_agent_id="")], ()) == {"A1": ("A1",)}


def test_chains_are_ordered_by_lane_and_read_only() -> None:
    events = [_event("k1", agent_id="B"), _event("k2", agent_id="A"), _event("k3")]
    chains = lane_chains(events, ())
    assert list(chains) == ["A", "B", "main"]
    assert isinstance(chains, MappingProxyType)
    with pytest.raises(TypeError):
        _assign(chains)
