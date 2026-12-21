"""S05 pipeline M2, unit U03a: order, purity and determinism of the search, and the spec timelines.

Covers `step7_key`, the order of the activations, a result that does not depend on the input order
of the events, equal results on repeated runs, and a session that the search leaves unchanged. A few
tests read the T3 and T4 timelines of spec section 6 back through the shipped store and loader, in
every batch order. Rows are built by hand (`EventRow`, `RequestRow`, `SessionRows`) so every
expected value is typed from spec S05 section 5.4 steps 2 to 5 and decision D-S05-10. Nothing is
mocked, no guard module is imported, no process and no network.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from tests.telemetry.pipeline.inv_pairing_helpers import (
    _acts,
    _hook,
    _only,
    _ordered,
    _otel,
    _request,
    _result,
    _session,
)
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
from yakiire.telemetry.invocations import (
    HOOK_CHOSEN,
    HOOK_TYPED,
    EventRow,
    SessionRows,
    find_activations,
    load_session,
    step7_key,
)
from yakiire.telemetry.pipeline_types import LogRecord

ORDER_NAMES = ("forward", "reversed", "seed1", "seed2", "seed3", "seed4", "seed5", "seed6")
SEEDS = (1, 2, 3)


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
