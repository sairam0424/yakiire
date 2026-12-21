"""S05 pipeline M2, unit U07: `derive_invocations` (spec 5.4 steps 7 to 9) and the T3 oracle.

The T3 and T3e timelines of spec S05 section 6 are read back through the shipped store, loader and
activation finder, and the derived rows are compared with the numbers typed in `inv_support`. The
other tests build `SessionRows` by hand, so every expected number below is written out from the
rules of steps 8 and 9 and never computed by the code under test. Nothing is mocked, no guard
module is imported, no process and no network.

PROPOSALS pinned here (the spec is silent or reads ambiguously): a compaction on the boundary of
`[baseline.ts, first.ts]` blocks `ctx_added`; `error_count` counts a failed Skill `tool_result`
once, through `load_failed` (the spec text reads as a double count); a `tool_result` without a
`tool_name` is counted as `unknown`; a session with OTel and no tool rows has `tools_json` `{}`
and `tool_calls` 0.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import random
from collections.abc import Mapping, Sequence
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
    hook_event,
    ingest,
    make_store,
    shuffled_ingest,
    t3_records,
    t4_records,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.inv_ownership import assign_owners, derive_invocations, sort_activations
from yakiire.telemetry.invocations import (
    Activation,
    DeriveConfig,
    EventRow,
    Invocation,
    RequestRow,
    SessionRows,
    find_activations,
    load_session,
)
from yakiire.telemetry.pipeline_types import LogRecord, Scalar

CFG = DeriveConfig(now=FIXED_NOW)
STICKY = DeriveConfig(now=FIXED_NOW, window_scope="sticky")
SEEDS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10)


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
    key: str,
    offset: int,
    *,
    tool: str | None = "Read",
    tool_use_id: str | None = None,
    success: Scalar = True,
    **attrs: Scalar,
) -> EventRow:
    kept: dict[str, Scalar] = {"success": success, **attrs}
    if tool is not None:
        kept["tool_name"] = tool
    return _event(key, "tool_result", at(offset), tool_use_id=tool_use_id, attrs=kept)


def _skill_result(
    key: str, offset: int, tool_use_id: str = "T1", success: Scalar = True, **attrs: Scalar
) -> EventRow:
    return _tool(key, offset, tool="Skill", tool_use_id=tool_use_id, success=success, **attrs)


def _hook(key: str, name: str, offset: int, tool_use_id: str = "T1", **attrs: Scalar) -> EventRow:
    return _event(key, name, at(offset), source="hook", tool_use_id=tool_use_id, attrs=attrs)


def _req(
    key: str, offset: int, tokens: tuple[int, int, int] = (1, 0, 0), **columns: Any
) -> RequestRow:
    base: dict[str, Any] = {
        "request_key": key,
        "ts": at(offset),
        "prompt_id": "P1",
        "agent_id": None,
        "parent_agent_id": None,
        "model": "m-default",
        "cost_usd_micros": None,
        "input_tokens": tokens[0],
        "output_tokens": 0,
        "cache_read_tokens": tokens[1],
        "cache_creation_tokens": tokens[2],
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


def _session(
    events: Sequence[EventRow] = (),
    requests: Sequence[RequestRow] = (),
    *,
    has_otel: bool = True,
    **columns: Any,
) -> SessionRows:
    base: dict[str, Any] = {
        "session_id": "S1",
        "user_key": "u_1",
        "team_key": None,
        "agent": "claude-code",
        "is_eval": False,
        "has_hook": True,
        "has_otel": has_otel,
        "events": tuple(events),
        "requests": tuple(requests),
    }
    base.update(columns)
    return SessionRows(**base)


def _derive(
    events: Sequence[EventRow],
    requests: Sequence[RequestRow],
    acts: Sequence[Activation],
    *,
    cfg: DeriveConfig = CFG,
    has_otel: bool = True,
) -> list[Invocation]:
    return derive_invocations(_session(events, requests, has_otel=has_otel), acts, cfg)


def _one(
    events: Sequence[EventRow],
    requests: Sequence[RequestRow],
    act: Activation | None = None,
    **kwargs: Any,
) -> Invocation:
    rows = _derive(events, requests, [act or _act("alpha", 1000, tool_use_id="T1")], **kwargs)
    assert len(rows) == 1
    return rows[0]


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


def _stored(
    records: Sequence[LogRecord],
    session_id: str = T3_SESSION,
    seed: int | None = None,
    cfg: DeriveConfig = CFG,
) -> dict[str, Invocation]:
    session = _stored_session(records, session_id, seed)
    rows = derive_invocations(session, find_activations(session), cfg)
    return {row.skill_key: row for row in rows}


def _r1_at_t0(records: Sequence[LogRecord]) -> list[LogRecord]:
    return [
        dataclasses.replace(rec, ts=at(0)) if rec.request_id == "R1" else rec for rec in records
    ]


def _check_oracle(rows: Mapping[str, Invocation]) -> None:
    assert set(rows) == set(T3_EXPECTED)
    for skill, expected in T3_EXPECTED.items():
        row = rows[skill]
        assert row.kind == expected["kind"]
        assert row.cost_decision_micros == expected["cost_decision_micros"]
        assert row.cost_window_micros == expected["cost_window_micros"]
        assert row.cost_inv_micros == expected["cost_inv_micros"]
        assert row.ctx_abs_tokens == expected["ctx_abs_tokens"]
        assert row.ctx_added_tokens == expected["ctx_added_tokens"]
        assert row.latency_ms == expected["latency_ms"]
        assert row.load_ms == expected["load_ms"]
        assert row.error_count == expected["error_count"]
        assert row.tools_json is not None
        assert json.loads(row.tools_json) == expected["tools"]


def _overwrite(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


# The oracle: T3 and T3e of spec S05 section 6, read back through the shipped store.


def test_t3_values_follow_the_spec() -> None:
    _check_oracle(_stored(t3_records()))


def test_t3_alpha_is_typed_with_a_window_and_no_baseline() -> None:
    alpha = _stored(t3_records())["alpha"]
    assert (alpha.cost_decision_micros, alpha.cost_window_micros) == (None, 100)
    assert (alpha.ctx_abs_tokens, alpha.ctx_added_tokens, alpha.window_requests) == (1010, None, 1)
    assert (alpha.t0, alpha.t1, alpha.latency_ms) == (at(0), at(2000), 2000)


def test_t3_beta_has_a_decision_request_and_a_baseline() -> None:
    beta = _stored(t3_records())["beta"]
    assert (beta.cost_decision_micros, beta.cost_window_micros, beta.cost_inv_micros) == (
        200,
        700,
        900,
    )
    assert (beta.ctx_abs_tokens, beta.ctx_added_tokens, beta.window_requests) == (1620, 885, 2)
    assert (beta.owner_model, beta.load_ms, beta.load_failed) == ("claude-sonnet-5-5", 7, False)
    assert (beta.t0, beta.t1, beta.latency_ms) == (at(3600), at(6000), 2400)


def test_t3_r5_is_unowned_and_conservation_holds() -> None:
    session = _stored_session(t3_records(), T3_SESSION)
    ordered = sort_activations(find_activations(session))
    assert assign_owners(session, ordered, CFG).request_owner["R5"] is None
    rows = derive_invocations(session, ordered, CFG)
    assert sum(row.cost_inv_micros or 0 for row in rows) == 1000
    assert sum(row.cost_inv_micros or 0 for row in rows) + 999 == 1999


@pytest.mark.parametrize("seed", SEEDS)
def test_t3e_r1_at_t0_gives_the_same_values_in_any_ingest_order(seed: int) -> None:
    rows = _stored(_r1_at_t0(t3_records()), seed=seed)
    _check_oracle(rows)
    assert rows["alpha"].window_requests == 1
    assert rows["alpha"].ctx_added_tokens is None


def test_t3e_forward_ingest_gives_the_same_values() -> None:
    _check_oracle(_stored(_r1_at_t0(t3_records())))


@pytest.mark.parametrize("seed", SEEDS)
def test_t3_ingest_order_does_not_change_any_column(seed: int) -> None:
    assert _stored(t3_records(), seed=seed) == _stored(t3_records())


def test_t3_row_order_of_the_loaded_session_does_not_change_the_result() -> None:
    session = _stored_session(t3_records(), T3_SESSION)
    reference = derive_invocations(session, find_activations(session), CFG)
    for seed in range(50):
        rng = random.Random(seed)
        events, requests = list(session.events), list(session.requests)
        rng.shuffle(events)
        rng.shuffle(requests)
        shuffled = dataclasses.replace(session, events=tuple(events), requests=tuple(requests))
        assert derive_invocations(shuffled, find_activations(shuffled), CFG) == reference


def test_sticky_scope_owns_r5_for_beta() -> None:
    rows = _stored(t3_records(), cfg=STICKY)
    beta = rows["beta"]
    assert (beta.cost_decision_micros, beta.cost_window_micros, beta.cost_inv_micros) == (
        200,
        1699,
        1899,
    )
    assert (beta.window_requests, beta.t1, beta.latency_ms) == (3, at(300_000), 296_400)
    assert (beta.ctx_abs_tokens, beta.ctx_added_tokens) == (1620, 885)
    assert rows["alpha"] == _stored(t3_records())["alpha"]


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_batch_and_cost_columns_come_from_the_plan(variant: str) -> None:
    session = _stored_session(t4_records(variant), T4_SESSION)
    derived = derive_invocations(session, find_activations(session), CFG)
    by_tool_use = {row.tool_use_id: row for row in derived}
    assert set(by_tool_use) == set(T4_EXPECTED[variant])
    for tool_use_id, expected in T4_EXPECTED[variant].items():
        row = by_tool_use[tool_use_id]
        assert row.skill_key == expected["skill_key"]
        assert row.batch_size == expected["batch_size"]
        assert row.batch_rank == expected["batch_rank"]
        assert row.cost_decision_micros == expected["cost_decision_micros"]
        assert row.cost_window_micros == expected["cost_window_micros"]
        assert row.cost_inv_micros == expected["cost_inv_micros"]


# Context (step 8): ctx_abs, ctx_added, window_requests, owner_model.


def _ctx_timeline() -> list[RequestRow]:
    return [
        _req("D", 0, (20, 1500, 100), model="m-decision"),
        _req("W1", 1500, (5, 2500, 0), model="m-first"),
        _req("W2", 2500, (3, 2700, 0), model="m-second"),
    ]


def _ctx_act() -> Activation:
    return _act("alpha", 1000, tool_use_id="T1", decision_request_key="D")


def test_ctx_abs_is_the_input_side_of_the_decision_request() -> None:
    row = _one([], _ctx_timeline(), _ctx_act())
    assert row.ctx_abs_tokens == 1620


def test_ctx_abs_falls_back_to_the_first_window_request() -> None:
    row = _one([], [_req("W2", 2500, (3, 2700, 0)), _req("W1", 1500, (5, 2500, 0))])
    assert row.ctx_abs_tokens == 2505


def test_ctx_abs_is_none_without_a_decision_and_without_a_window_request() -> None:
    row = _one([], [_req("early", 500, (9, 9, 9))])
    assert (row.ctx_abs_tokens, row.ctx_added_tokens) == (None, None)
    assert (row.window_requests, row.owner_model, row.cost_window_micros) == (0, None, 0)


def test_ctx_added_is_the_first_window_request_minus_the_decision_request() -> None:
    row = _one([], _ctx_timeline(), _ctx_act())
    assert row.ctx_added_tokens == 885


def test_window_requests_excludes_the_decision_request() -> None:
    row = _one([], _ctx_timeline(), _ctx_act())
    assert row.window_requests == 2


def test_owner_model_is_the_model_of_the_first_window_request() -> None:
    row = _one([], _ctx_timeline(), _ctx_act())
    assert row.owner_model == "m-first"


def test_owner_model_is_none_when_the_first_window_request_has_no_model() -> None:
    row = _one([], [_req("W1", 1500, model=None)])
    assert (row.owner_model, row.window_requests) == (None, 1)


def test_the_first_window_request_is_the_earliest_by_instant_then_seq_then_key() -> None:
    requests = [
        _req("b", 1500, (7, 0, 0), seq=2, model="m-b"),
        _req("a", 1500, (9, 0, 0), seq=3, model="m-a"),
        _req("c", 1500, (11, 0, 0), seq=2, model="m-c"),
    ]
    row = _one([], requests)
    assert (row.ctx_abs_tokens, row.owner_model) == (7, "m-b")


def test_baseline_without_a_decision_is_the_last_lane_request_before_t0() -> None:
    requests = [
        _req("old", 100, (1, 0, 0)),
        _req("last", 900, (50, 100, 0)),
        _req("W1", 1500, (60, 200, 0)),
    ]
    row = _one([], requests)
    assert (row.ctx_abs_tokens, row.ctx_added_tokens) == (260, 110)


def test_baseline_ignores_requests_of_other_lanes() -> None:
    requests = [_req("sub", 900, (500, 0, 0), agent_id="sub"), _req("W1", 1500, (60, 200, 0))]
    row = _one([], requests)
    assert row.ctx_added_tokens is None


def test_a_request_at_exactly_t0_is_a_window_request_not_a_baseline() -> None:
    row = _one([], [_req("at-t0", 1000, (40, 0, 0))])
    assert (row.window_requests, row.ctx_abs_tokens, row.ctx_added_tokens) == (1, 40, None)


def test_a_request_at_exactly_t0_does_not_replace_the_earlier_baseline() -> None:
    requests = [_req("before", 999, (10, 0, 0)), _req("at-t0", 1000, (25, 0, 0))]
    row = _one([], requests)
    assert (row.window_requests, row.ctx_added_tokens) == (1, 15)


def test_ctx_added_is_none_without_a_baseline() -> None:
    row = _one([], [_req("W1", 1500, (60, 200, 0))])
    assert (row.ctx_abs_tokens, row.ctx_added_tokens) == (260, None)


def test_ctx_added_is_none_without_a_window_request() -> None:
    row = _one([], [_req("D", 0, (20, 1500, 100))], _ctx_act())
    assert (row.ctx_abs_tokens, row.ctx_added_tokens, row.window_requests) == (1620, None, 0)


def test_ctx_added_is_none_when_the_result_would_be_negative() -> None:
    row = _one([], [_req("D", 0, (500, 0, 0)), _req("W1", 1500, (100, 0, 0))], _ctx_act())
    assert row.ctx_added_tokens is None


def test_ctx_added_of_zero_is_kept() -> None:
    row = _one([], [_req("D", 0, (500, 0, 0)), _req("W1", 1500, (500, 0, 0))], _ctx_act())
    assert row.ctx_added_tokens == 0


@pytest.mark.parametrize("offset", [0, 1, 700, 1499, 1500])
def test_a_compaction_between_baseline_and_first_request_blocks_ctx_added(offset: int) -> None:
    row = _one([_event("c1", "compaction", at(offset))], _ctx_timeline(), _ctx_act())
    assert row.ctx_added_tokens is None
    assert row.ctx_abs_tokens == 1620


@pytest.mark.parametrize("offset", [-1, 1501, 2600])
def test_a_compaction_outside_the_interval_does_not_block_ctx_added(offset: int) -> None:
    row = _one([_event("c1", "compaction", at(offset))], _ctx_timeline(), _ctx_act())
    assert row.ctx_added_tokens == 885


def test_a_compaction_of_another_lane_does_not_block_ctx_added() -> None:
    event = _event("c1", "compaction", at(700), agent_id="sub")
    assert _one([event], _ctx_timeline(), _ctx_act()).ctx_added_tokens == 885


# End of the window (step 9): t1 and latency.


def test_t1_is_the_latest_owned_request() -> None:
    row = _one([], [_req("W1", 1500), _req("W2", 3000), _req("W3", 2000)])
    assert (row.t1, row.latency_ms) == (at(3000), 2000)


def test_t1_follows_a_tool_row_later_than_every_request() -> None:
    row = _one([_tool("t1", 4000)], [_req("W1", 1500), _req("W2", 3000)])
    assert (row.t1, row.latency_ms) == (at(4000), 3000)


@pytest.mark.parametrize("name", ["tool_result", "api_error", "compaction"])
def test_every_owned_event_kind_extends_t1(name: str) -> None:
    event = _event(
        "e1", name, at(5000), attrs={"tool_name": "Read"} if name == "tool_result" else {}
    )
    row = _one([event], [_req("W1", 1500)])
    assert (row.t1, row.latency_ms) == (at(5000), 4000)


def test_t1_ignores_rows_the_activation_does_not_own() -> None:
    acts = [_act("alpha", 1000, tool_use_id="T1"), _act("beta", 2000, tool_use_id="T2")]
    rows = _derive([_tool("t1", 4000)], [_req("W1", 1500)], acts)
    assert [(row.skill_key, row.t1) for row in rows] == [("alpha", at(1500)), ("beta", at(4000))]


def test_t1_is_never_earlier_than_t0() -> None:
    row = _one([], [_req("D", 0, (20, 1500, 100))], _ctx_act())
    assert (row.t1, row.latency_ms) == (at(1000), 0)


def test_an_activation_that_owns_nothing_has_t1_equal_to_t0() -> None:
    row = _one([], [])
    assert (row.t1, row.latency_ms, row.window_requests) == (at(1000), 0, 0)


# Load (step 9): load_ms and load_failed.


def test_load_ms_is_the_duration_of_the_owned_skill_tool_result() -> None:
    row = _one([_skill_result("s1", 1100, duration_ms=7)], [])
    assert (row.load_ms, row.load_failed) == (7, False)


def test_load_ms_falls_back_to_the_hook_loaded_row() -> None:
    row = _one([_skill_result("s1", 1100), _hook("h1", "skill.loaded", 1200, duration_ms=12)], [])
    assert row.load_ms == 12


def test_the_tool_result_duration_wins_over_the_hook_duration() -> None:
    events = [
        _skill_result("s1", 1100, duration_ms=7),
        _hook("h1", "skill.loaded", 1200, duration_ms=12),
    ]
    assert _one(events, []).load_ms == 7


@pytest.mark.parametrize("value", [True, -3, "7"])
def test_an_unusable_duration_gives_no_load_ms(value: Scalar) -> None:
    assert _one([_skill_result("s1", 1100, duration_ms=value)], []).load_ms is None


def test_a_fractional_duration_is_rounded_to_whole_milliseconds() -> None:
    assert _one([_skill_result("s1", 1100, duration_ms=7.4)], []).load_ms == 7


def test_a_skill_result_of_another_tool_use_id_is_not_the_load_of_this_activation() -> None:
    events = [_skill_result("s1", 1100, tool_use_id="T9", duration_ms=7)]
    row = _one(events, [])
    assert (row.load_ms, row.load_failed) == (None, False)


@pytest.mark.parametrize("success", [False, "false", "False"])
def test_load_failed_when_the_skill_tool_result_reports_failure(success: Scalar) -> None:
    assert _one([_skill_result("s1", 1100, success=success)], []).load_failed is True


@pytest.mark.parametrize("success", [True, "true", 0])
def test_load_failed_stays_false_for_other_success_values(success: Scalar) -> None:
    assert _one([_skill_result("s1", 1100, success=success)], []).load_failed is False


def test_load_failed_when_a_hook_load_failed_row_names_the_tool_use_id() -> None:
    row = _one([_hook("h1", "skill.load_failed", 1100)], [])
    assert (row.load_failed, row.error_count) == (True, 1)


def test_a_hook_load_failed_row_of_another_tool_use_id_is_ignored() -> None:
    row = _one([_hook("h1", "skill.load_failed", 1100, tool_use_id="T9")], [])
    assert (row.load_failed, row.error_count) == (False, 0)


def test_an_activation_without_a_tool_use_id_has_no_load_columns() -> None:
    row = _one([_hook("h1", "skill.load_failed", 1100)], [], _act("alpha", 1000, kind="user"))
    assert (row.load_ms, row.load_failed) == (None, False)


# Tools and errors (step 9).


def test_tools_json_is_compact_sorted_json_of_the_owned_tool_results() -> None:
    events = [
        _tool("t1", 1200, tool="Read"),
        _tool("t2", 1300, tool="Bash"),
        _tool("t3", 1400, tool="Bash"),
    ]
    row = _one(events, [])
    assert row.tools_json == '{"Bash":2,"Read":1}'
    assert row.tool_calls == 3


def test_skill_tool_results_are_not_counted_as_tools() -> None:
    events = [_skill_result("s1", 1100), _tool("t1", 1200, tool="Read")]
    row = _one(events, [])
    assert (row.tools_json, row.tool_calls) == ('{"Read":1}', 1)


def test_an_activation_with_otel_and_no_tools_has_an_empty_object_and_zero_calls() -> None:
    row = _one([_skill_result("s1", 1100)], [])
    assert (row.tools_json, row.tool_calls, row.error_count) == ("{}", 0, 0)


def test_a_tool_result_without_a_name_counts_as_unknown() -> None:
    row = _one([_tool("t1", 1200, tool=None)], [])
    assert row.tools_json == '{"unknown":1}'


def test_tool_rows_of_another_activation_are_not_counted() -> None:
    acts = [_act("alpha", 1000, tool_use_id="T1"), _act("beta", 2000, tool_use_id="T2")]
    rows = _derive([_tool("t1", 1500, tool="Read"), _tool("t2", 2500, tool="Bash")], [], acts)
    assert [row.tools_json for row in rows] == ['{"Read":1}', '{"Bash":1}']


def test_error_count_counts_failed_tools_api_errors_and_a_failed_load() -> None:
    events = [
        _tool("t1", 1200, tool="Bash", success=False),
        _tool("t2", 1300, tool="Read", success=True),
        _tool("t3", 1400, tool="Edit", success="false"),
        _event("e1", "api_error", at(1500)),
        _skill_result("s1", 1100, success=False),
    ]
    row = _one(events, [])
    assert (row.error_count, row.load_failed, row.tool_calls) == (4, True, 3)


def test_error_count_omits_nothing_when_only_an_api_error_occurred() -> None:
    row = _one([_event("e1", "api_error", at(1500))], [])
    assert (row.error_count, row.tool_calls) == (1, 0)


def test_a_failed_skill_tool_result_counts_once_not_twice() -> None:
    row = _one([_skill_result("s1", 1100, success=False)], [])
    assert (row.load_failed, row.error_count) == (True, 1)


def test_a_failed_skill_tool_result_and_a_hook_load_failed_row_count_once_together() -> None:
    events = [_skill_result("s1", 1100, success=False), _hook("h1", "skill.load_failed", 1150)]
    assert _one(events, []).error_count == 1


# A session without OTel (decision D6).


def _hook_only_act() -> Activation:
    return _act("alpha", 0, kind="agent", quality="hook_only", tool_use_id="T1", paired=False)


def test_a_session_without_otel_has_only_null_measures() -> None:
    events = [_hook("h1", "skill.loaded", 50, duration_ms=12)]
    row = _one(events, [], _hook_only_act(), has_otel=False)
    for name in (
        "cost_decision_micros",
        "cost_window_micros",
        "cost_inv_micros",
        "cost_tag_micros",
        "ctx_abs_tokens",
        "ctx_added_tokens",
        "window_requests",
        "owner_model",
        "latency_ms",
        "tool_calls",
        "error_count",
        "tools_json",
    ):
        assert getattr(row, name) is None, name
    assert (row.t1, row.quality) == (row.t0, "hook_only")


def test_a_session_without_otel_keeps_load_ms_and_load_failed_from_the_hook_rows() -> None:
    loaded = _one(
        [_hook("h1", "skill.loaded", 50, duration_ms=12)], [], _hook_only_act(), has_otel=False
    )
    failed = _one([_hook("h1", "skill.load_failed", 50)], [], _hook_only_act(), has_otel=False)
    assert (loaded.load_ms, loaded.load_failed) == (12, False)
    assert (failed.load_ms, failed.load_failed) == (None, True)
    assert failed.error_count is None


def test_a_hook_only_session_read_back_through_the_store_keeps_its_load_ms() -> None:
    records = [
        hook_event(
            "skill.agent_chosen",
            session="S-H",
            ts=at(0),
            prompt="P1",
            tool_use_id="T1",
            skill="alpha",
            envelope_id="env-chosen",
        ),
        hook_event(
            "skill.loaded",
            session="S-H",
            ts=at(40),
            prompt="P1",
            tool_use_id="T1",
            skill="alpha",
            envelope_id="env-loaded",
            duration_ms=9,
        ),
    ]
    row = _stored(records, "S-H")["alpha"]
    assert (row.load_ms, row.load_failed, row.quality) == (9, False, "hook_only")
    assert (row.t1, row.cost_inv_micros, row.window_requests) == (row.t0, None, None)


# Columns that are copied, normalised or ordered.


def test_session_and_activation_columns_are_copied() -> None:
    act = _act(
        "alpha",
        1000,
        kind="nested",
        quality="degraded",
        lane="sub",
        prompt_id="P7",
        tool_use_id="T1",
        name_redacted=True,
        plugin_name="plug",
        skill_source="plugin",
        skill_version="1.2.3",
        skill_sha256="ab" * 32,
        decision_request_key="D",
    )
    session = _session(
        [],
        [_req("D", 0)],
        user_key="u_9",
        team_key="t_3",
        agent="codex",
        is_eval=True,
        session_id="S9",
    )
    (row,) = derive_invocations(session, [act], CFG)
    assert (row.session_id, row.user_key, row.team_key, row.agent, row.is_eval) == (
        "S9",
        "u_9",
        "t_3",
        "codex",
        True,
    )
    assert (row.kind, row.quality, row.lane, row.prompt_id, row.tool_use_id) == (
        "nested",
        "degraded",
        "sub",
        "P7",
        "T1",
    )
    assert (row.name_redacted, row.plugin_name, row.skill_source) == (True, "plug", "plugin")
    assert (row.skill_version, row.skill_sha256) == ("1.2.3", "ab" * 32)
    assert (row.skill_key, row.decision_request_key, row.inv_key) == ("alpha", "D", "")


def test_t0_is_written_in_millisecond_form_and_day_is_its_date() -> None:
    act = _act("alpha", 0, t0="2026-11-26T10:00:00Z")
    (row,) = derive_invocations(_session(), [act], CFG)
    assert (row.t0, row.t1, row.day) == (
        "2026-11-26T10:00:00.000Z",
        "2026-11-26T10:00:00.000Z",
        "2026-11-26",
    )


def test_t1_is_in_millisecond_form() -> None:
    row = _one([], [_req("W1", 1500)])
    assert row.t1 == "2026-11-26T10:00:01.500Z"


def test_results_are_in_step7_order_whatever_the_input_order() -> None:
    acts = [_act("beta", 2000, tool_use_id="T2"), _act("alpha", 1000, tool_use_id="T1")]
    forward = _derive([], [], acts)
    backward = _derive([], [], list(reversed(acts)))
    assert [row.skill_key for row in forward] == ["alpha", "beta"]
    assert forward == backward


def test_no_activations_give_an_empty_list() -> None:
    assert _derive([_tool("t1", 100)], [_req("W1", 100)], []) == []


def test_the_inputs_are_not_mutated_and_two_runs_agree() -> None:
    session = _session([_tool("t1", 1200)], _ctx_timeline())
    acts = [_ctx_act()]
    before = copy.deepcopy((session, acts))
    first = derive_invocations(session, acts, CFG)
    assert derive_invocations(session, acts, CFG) == first
    assert (session, acts) == before


def test_a_derived_invocation_is_frozen() -> None:
    row = _one([], [])
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(row, "t1", "x")
