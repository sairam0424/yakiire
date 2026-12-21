"""S05 pipeline M2, unit U01: the shared test support builds the spec timelines and nothing else.

Every expected number is typed by hand from spec S05 section 6 (T3, T4, T4b) and is read back
through the shipped store, so a builder that drifts from the spec fails here before a later unit
trusts it. No guard module is imported, nothing is mocked, no process and no network.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    PSEUDONYM_KEY,
    T3_EXPECTED,
    T3_SESSION,
    T4_EXPECTED,
    T4_SESSION,
    T4_VARIANTS,
    StoreClock,
    at,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
    shuffled_ingest,
    t3_records,
    t4_records,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.clock import parse_utc
from yakiire.telemetry.pipeline_types import LogRecord
from yakiire.telemetry.pseudonym import pseudonymize

LATER = "2026-11-26T10:20:00.000Z"
SEEDS = tuple(range(8))


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = memory_db()
    try:
        yield connection
    finally:
        connection.close()


def _requests(conn: sqlite3.Connection) -> dict[str, tuple[str, int | None, str | None]]:
    rows = conn.execute("SELECT request_key, ts, cost_usd_micros, prompt_id FROM tel_api_request")
    return {row[0]: (row[1], row[2], row[3]) for row in rows}


def _ingest_order(conn: sqlite3.Connection) -> list[str]:
    """The content key of each record, in the order its one-record batch was written."""
    rows = conn.execute(
        "SELECT batch_id, dedupe_key FROM tel_event UNION ALL"
        " SELECT batch_id, request_key FROM tel_api_request"
    ).fetchall()
    by_batch = {row[0]: row[1] for row in rows}
    assert len(by_batch) == len(rows)
    return [by_batch[batch] for batch in sorted(by_batch)]


_CONTENT_QUERIES = {
    "tel_event": "SELECT * FROM tel_event ORDER BY dedupe_key",
    "tel_api_request": "SELECT * FROM tel_api_request ORDER BY request_key",
    "tel_session": "SELECT * FROM tel_session ORDER BY session_id",
    "tel_user_alias": "SELECT * FROM tel_user_alias ORDER BY alias_key",
}


def _content(conn: sqlite3.Connection) -> dict[str, list[tuple[object, ...]]]:
    """Every table the store writes, without the ids and the batch ids, in a content order."""
    snapshot: dict[str, list[tuple[object, ...]]] = {}
    for table, query in _CONTENT_QUERIES.items():
        cursor = conn.execute(query)
        names = [column[0] for column in cursor.description]
        keep = [i for i, name in enumerate(names) if name not in ("id", "batch_id")]
        snapshot[table] = [tuple(tuple(row)[i] for i in keep) for row in cursor.fetchall()]
    return snapshot


def _records(name: str) -> list[LogRecord]:
    return t3_records() if name == "t3" else t4_records(name)


# ---------------------------------------------------------------------------------------- T3


def test_t3_builder_writes_exactly_the_spec_rows(conn: sqlite3.Connection) -> None:
    summary = ingest(make_store(conn), t3_records())

    assert (summary.records_total, summary.accepted, summary.duplicate, summary.rejected) == (
        12,
        12,
        0,
        0,
    )
    names = {
        row[0]: row[1]
        for row in conn.execute("SELECT event_name, COUNT(*) FROM tel_event GROUP BY event_name")
    }
    assert names == {
        "skill_activated": 2,
        "skill.user_typed": 1,
        "skill.agent_chosen": 1,
        "tool_result": 3,
    }
    sources = {
        row[0]: row[1] for row in conn.execute("SELECT source, COUNT(*) FROM tel_event GROUP BY 1")
    }
    assert sources == {"hook": 2, "otel": 5}
    assert conn.execute("SELECT COUNT(*) FROM tel_api_request").fetchone()[0] == 5
    sessions = conn.execute(
        "SELECT session_id, agent, has_otel, has_hook, is_eval FROM tel_session"
    ).fetchall()
    assert [tuple(row) for row in sessions] == [(T3_SESSION, "claude-code", 1, 1, 0)]


def test_t3_requests_carry_the_spec_times_costs_and_prompts(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records())

    assert _requests(conn) == {
        "R1": ("2026-11-26T10:00:01.000Z", 100, "P1"),
        "R2": ("2026-11-26T10:00:03.000Z", 200, "P1"),
        "R3": ("2026-11-26T10:00:04.000Z", 300, "P1"),
        "R4": ("2026-11-26T10:00:06.000Z", 400, "P1"),
        "R5": ("2026-11-26T10:05:00.000Z", 999, "P2"),
    }


def test_t3_event_rows_follow_the_spec_timeline_and_stay_in_prompt_p1(
    conn: sqlite3.Connection,
) -> None:
    ingest(make_store(conn), t3_records())

    rows = conn.execute(
        "SELECT ts, source, event_name, skill_key, tool_use_id, prompt_id FROM tel_event"
        " ORDER BY ts, source, event_name"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        ("2026-11-26T10:00:00.000Z", "hook", "skill.user_typed", "alpha", None, "P1"),
        ("2026-11-26T10:00:00.000Z", "otel", "skill_activated", "alpha", None, "P1"),
        ("2026-11-26T10:00:02.000Z", "otel", "tool_result", None, "T-read", "P1"),
        ("2026-11-26T10:00:03.600Z", "hook", "skill.agent_chosen", "beta", "T1", "P1"),
        ("2026-11-26T10:00:03.600Z", "otel", "skill_activated", "beta", None, "P1"),
        ("2026-11-26T10:00:03.700Z", "otel", "tool_result", None, "T1", "P1"),
        ("2026-11-26T10:00:05.000Z", "otel", "tool_result", None, "T-bash", "P1"),
    ]


def test_t3_only_r5_lies_in_prompt_p2(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records())

    in_p2 = conn.execute("SELECT request_key FROM tel_api_request WHERE prompt_id = 'P2'")
    assert [row[0] for row in in_p2] == ["R5"]
    assert conn.execute("SELECT COUNT(*) FROM tel_event WHERE prompt_id != 'P1'").fetchone()[0] == 0


def test_t3_request_tokens_give_the_input_side_of_the_context_oracle(
    conn: sqlite3.Connection,
) -> None:
    ingest(make_store(conn), t3_records())

    rows = conn.execute(
        "SELECT request_key, input_tokens + cache_read_tokens + cache_creation_tokens"
        " FROM tel_api_request WHERE request_key IN ('R1', 'R2', 'R3')"
    ).fetchall()
    # alpha ctx_abs 1010 (R1); beta ctx_abs 1620 (decision R2) and first window request R3 2505,
    # whose difference is the ctx_added 885 of the spec.
    assert {row[0]: row[1] for row in rows} == {"R1": 1010, "R2": 1620, "R3": 2505}


def test_t3_tool_results_carry_the_spec_outcomes(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records())

    rows = conn.execute(
        "SELECT tool_use_id, request_id, attrs_json FROM tel_event WHERE event_name = 'tool_result'"
    ).fetchall()
    by_id = {row[0]: (row[1], json.loads(row[2])) for row in rows}
    assert by_id == {
        "T-read": (None, {"tool_name": "Read", "success": True}),
        "T1": ("R2", {"tool_name": "Skill", "success": True, "duration_ms": 7}),
        "T-bash": (None, {"tool_name": "Bash", "success": False}),
    }


def test_t3_skill_activations_carry_their_trigger(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records())

    rows = conn.execute(
        "SELECT skill_key, attrs_json FROM tel_event WHERE event_name = 'skill_activated'"
    ).fetchall()
    triggers = {
        row[0]: (json.loads(row[1])["invocation_trigger"], json.loads(row[1])["skill.name"])
        for row in rows
    }
    assert triggers == {
        "alpha": ("user-slash", "alpha"),
        "beta": ("claude-proactive", "beta"),
    }


def test_every_t3_hook_row_keeps_its_envelope_id(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records())

    rows = conn.execute(
        "SELECT dedupe_key, attrs_json FROM tel_event WHERE source = 'hook' ORDER BY dedupe_key"
    ).fetchall()
    # a typed command has no tool use id: it is keyed by its envelope id (`h:`), the agent
    # chosen row by its tool use id (`t:`); both keep `envelope_id` for the (ts, envelope) upsert.
    assert [row[0] for row in rows] == ["h:env-alpha-typed", "t:skill.agent_chosen:T1"]
    assert [json.loads(row[1])["envelope_id"] for row in rows] == [
        "env-alpha-typed",
        "env-beta-chosen",
    ]


# ---------------------------------------------------------------------------------------- T4


@dataclass(frozen=True)
class Shape:
    """What a T4 variant must write: (skill, tool use id, ts) per activation, the decision
    request of each tool use id, and (ts, cost) per request."""

    activations: tuple[tuple[str, str, str], ...]
    decisions: dict[str, str]
    requests: dict[str, tuple[str, int]]


_R0 = ("2026-11-26T09:59:59.000Z", 40)
_R1 = ("2026-11-26T10:00:01.000Z", 100)
_R1_101 = ("2026-11-26T10:00:01.000Z", 101)
_T0 = "2026-11-26T10:00:00.000Z"
_T0_PLUS_10 = "2026-11-26T10:00:00.010Z"

SHAPES = {
    "shared_decision": Shape(
        (("alpha", "T1", _T0), ("beta", "T2", _T0_PLUS_10)),
        {"T1": "R0", "T2": "R0"},
        {"R0": _R0, "R1": _R1},
    ),
    "r1_101": Shape(
        (("alpha", "T1", _T0), ("beta", "T2", _T0_PLUS_10)),
        {"T1": "R0", "T2": "R0"},
        {"R0": _R0, "R1": _R1_101},
    ),
    "later_decision": Shape(
        (("alpha", "T1", _T0), ("beta", "T2", _T0_PLUS_10)),
        {"T1": "R0", "T2": "R9"},
        {"R0": _R0, "R9": ("2026-11-26T10:00:00.005Z", 7), "R1": _R1},
    ),
    "equal_t0": Shape(
        (("alpha", "T1", _T0), ("beta", "T2", _T0)),
        {"T1": "R0", "T2": "R0"},
        {"R0": _R0, "R1": _R1_101},
    ),
    "same_skill_equal_t0": Shape(
        (("alpha", "T1", _T0), ("alpha", "T2", _T0)),
        {"T1": "R0", "T2": "R0"},
        {"R0": _R0, "R1": _R1_101},
    ),
}


def test_the_shapes_cover_every_t4_variant() -> None:
    assert sorted(SHAPES) == sorted(T4_VARIANTS)
    assert sorted(T4_EXPECTED) == sorted(T4_VARIANTS)


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_builder_writes_the_spec_rows_of_each_variant(
    conn: sqlite3.Connection, variant: str
) -> None:
    shape = SHAPES[variant]
    ingest(make_store(conn), t4_records(variant))

    chosen = conn.execute(
        "SELECT skill_key, tool_use_id, ts FROM tel_event WHERE event_name = 'skill.agent_chosen'"
        " ORDER BY tool_use_id"
    ).fetchall()
    assert [tuple(row) for row in chosen] == list(shape.activations)
    activated = conn.execute(
        "SELECT skill_key, ts, seq FROM tel_event WHERE event_name = 'skill_activated' ORDER BY seq"
    ).fetchall()
    assert [tuple(row) for row in activated] == [
        (skill, ts, seq) for seq, (skill, _, ts) in enumerate(shape.activations)
    ]
    results = conn.execute(
        "SELECT tool_use_id, request_id, ts FROM tel_event WHERE event_name = 'tool_result'"
    ).fetchall()
    assert {row[0]: row[1] for row in results} == shape.decisions
    assert {row[0]: row[2] for row in results} == {tid: ts for _, tid, ts in shape.activations}
    assert {key: (ts, cost) for key, (ts, cost, _) in _requests(conn).items()} == shape.requests
    assert {prompt for _, _, prompt in _requests(conn).values()} == {"P1"}
    session_ids = conn.execute("SELECT DISTINCT session_id FROM tel_event").fetchall()
    assert [row[0] for row in session_ids] == [T4_SESSION]


def test_t4_builder_refuses_an_unknown_variant() -> None:
    with pytest.raises(ValueError, match="variant must be one of"):
        t4_records("not_a_variant")


@pytest.mark.parametrize("variant", ["equal_t0", "same_skill_equal_t0"])
@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reversed"])
def test_equal_t0_activations_both_survive_ingest_in_either_order(
    conn: sqlite3.Connection, variant: str, reverse: bool
) -> None:
    records = t4_records(variant)
    ingest(make_store(conn), records[::-1] if reverse else records)

    assert (
        conn.execute(
            "SELECT COUNT(*) FROM tel_event WHERE event_name = 'skill_activated'"
        ).fetchone()[0]
        == 2
    )
    chosen = conn.execute(
        "SELECT tool_use_id FROM tel_event WHERE event_name = 'skill.agent_chosen'"
        " ORDER BY tool_use_id"
    ).fetchall()
    assert [row[0] for row in chosen] == ["T1", "T2"]


@pytest.mark.parametrize("variant", ["equal_t0", "same_skill_equal_t0"])
@pytest.mark.parametrize("seed", SEEDS)
def test_equal_t0_activations_survive_every_shuffled_batch_order(
    conn: sqlite3.Connection, variant: str, seed: int
) -> None:
    shuffled_ingest(make_store(conn), t4_records(variant), seed)

    activated = conn.execute(
        "SELECT skill_key, seq FROM tel_event WHERE event_name = 'skill_activated' ORDER BY seq"
    ).fetchall()
    assert [tuple(row) for row in activated] == [
        ("alpha", 0),
        ("alpha" if variant == "same_skill_equal_t0" else "beta", 1),
    ]


def test_otel_rows_without_a_natural_id_collapse_when_the_five_content_fields_agree(
    conn: sqlite3.Connection,
) -> None:
    store = make_store(conn)
    twins = [
        otel_event("skill_activated", ts=at(0), session="S-collide", prompt="P1", skill=skill)
        for skill in ("alpha", "beta")
    ]
    pinned = [
        otel_event("skill_activated", ts=at(0), session="S-pinned", prompt="P1", seq=n, skill=skill)
        for n, skill in enumerate(("alpha", "beta"))
    ]

    collapsed = ingest(store, twins)
    kept = ingest(store, pinned)

    assert (collapsed.accepted, collapsed.duplicate) == (1, 1)
    assert (kept.accepted, kept.duplicate) == (2, 0)


# ------------------------------------------------------------------------------ expected tables


def test_expected_tables_hold_the_spec_numbers_of_t3() -> None:
    assert dict(T3_EXPECTED["alpha"]) == {
        "kind": "user",
        "cost_decision_micros": None,
        "cost_window_micros": 100,
        "cost_inv_micros": 100,
        "ctx_abs_tokens": 1010,
        "ctx_added_tokens": None,
        "latency_ms": 2000,
        "load_ms": None,
        "tools": {"Read": 1},
        "error_count": 0,
    }
    assert dict(T3_EXPECTED["beta"]) == {
        "kind": "agent",
        "cost_decision_micros": 200,
        "cost_window_micros": 700,
        "cost_inv_micros": 900,
        "ctx_abs_tokens": 1620,
        "ctx_added_tokens": 885,
        "latency_ms": 2400,
        "load_ms": 7,
        "tools": {"Bash": 1},
        "error_count": 1,
    }


def test_expected_tables_hold_the_spec_numbers_of_t4() -> None:
    def costs(variant: str, tool_use_id: str) -> tuple[object, ...]:
        row = T4_EXPECTED[variant][tool_use_id]
        return (
            row["batch_size"],
            row["batch_rank"],
            row["cost_decision_micros"],
            row["cost_window_micros"],
            row["cost_inv_micros"],
        )

    # (batch_size, batch_rank, cost_decision, cost_window, cost_inv)
    assert costs("shared_decision", "T1") == (2, 0, 20, 50, 70)
    assert costs("shared_decision", "T2") == (2, 1, 20, 50, 70)
    assert costs("r1_101", "T1") == (2, 0, 20, 51, 71)
    assert costs("r1_101", "T2") == (2, 1, 20, 50, 70)
    assert costs("later_decision", "T1") == (1, 0, 40, 0, 40)
    assert costs("later_decision", "T2") == (1, 0, 7, 100, 107)
    assert costs("equal_t0", "T1") == (2, 0, 20, 51, 71)
    assert costs("equal_t0", "T2") == (2, 1, 20, 50, 70)
    assert costs("same_skill_equal_t0", "T1") == (2, 0, 20, 51, 71)
    assert costs("same_skill_equal_t0", "T2") == (2, 1, 20, 50, 70)
    assert T4_EXPECTED["same_skill_equal_t0"]["T2"]["skill_key"] == "alpha"
    assert T4_EXPECTED["equal_t0"]["T2"]["skill_key"] == "beta"


def test_t3_expected_costs_are_conserved_against_the_written_requests(
    conn: sqlite3.Connection,
) -> None:
    ingest(make_store(conn), t3_records())

    owned = sum(int(str(row["cost_inv_micros"])) for row in T3_EXPECTED.values())
    total = conn.execute("SELECT SUM(cost_usd_micros) FROM tel_api_request").fetchone()[0]
    unowned = conn.execute(
        "SELECT cost_usd_micros FROM tel_api_request WHERE request_key = 'R5'"
    ).fetchone()[0]
    assert (owned, unowned, total) == (1000, 999, 1999)


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_expected_costs_are_conserved_against_the_written_requests(
    conn: sqlite3.Connection, variant: str
) -> None:
    ingest(make_store(conn), t4_records(variant))

    owned = sum(int(str(row["cost_inv_micros"])) for row in T4_EXPECTED[variant].values())
    total = conn.execute("SELECT SUM(cost_usd_micros) FROM tel_api_request").fetchone()[0]
    assert owned == total


# ------------------------------------------------------------------------------- the drivers


@pytest.mark.parametrize("name", ["t3", "later_decision", "equal_t0"])
def test_two_shuffle_seeds_give_equal_table_contents_apart_from_ids(name: str) -> None:
    snapshots = []
    for seed in (1, 2):
        connection = memory_db()
        try:
            shuffled_ingest(make_store(connection), _records(name), seed)
            snapshots.append(_content(connection))
        finally:
            connection.close()

    assert snapshots[0] == snapshots[1]
    assert len(snapshots[0]["tel_event"]) > 0
    assert len(snapshots[0]["tel_api_request"]) > 0
    assert len(snapshots[0]["tel_session"]) == 1


def test_the_shuffle_order_depends_on_the_seed_and_repeats_for_one_seed() -> None:
    records = t3_records()
    orders = []
    for seed in (*SEEDS, SEEDS[0]):
        connection = memory_db()
        try:
            shuffled_ingest(make_store(connection), records, seed)
            orders.append(_ingest_order(connection))
        finally:
            connection.close()

    assert orders[0] == orders[-1]
    assert len({tuple(order) for order in orders}) > 1
    assert all(sorted(order) == sorted(orders[0]) for order in orders)


def test_shuffled_ingest_writes_one_batch_per_record_and_keeps_its_argument(
    conn: sqlite3.Connection,
) -> None:
    records = t3_records()
    before = list(records)

    shuffled_ingest(make_store(conn), records, 3)

    assert records == before
    assert conn.execute("SELECT COUNT(*) FROM tel_batch").fetchone()[0] == len(records)


def test_shuffled_ingest_refuses_an_empty_list(conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="at least one record"):
        shuffled_ingest(make_store(conn), [], 0)
    assert conn.execute("SELECT COUNT(*) FROM tel_batch").fetchone()[0] == 0


def test_ingest_hands_the_user_over_as_a_candidate_without_touching_the_records(
    conn: sqlite3.Connection,
) -> None:
    records = t3_records()

    ingest(make_store(conn), records, user="ur-7")

    assert all(rec.user_candidates == () for rec in records)
    row = conn.execute("SELECT user_key, user_key_rank FROM tel_session").fetchone()
    assert (row[0], row[1]) == (pseudonymize("ur-7", PSEUDONYM_KEY), 1)


def test_the_raw_user_id_is_stored_only_as_its_pseudonym(conn: sqlite3.Connection) -> None:
    ingest(make_store(conn), t3_records(), user="ur-1")

    pseudonym = pseudonymize("ur-1", PSEUDONYM_KEY)
    assert conn.execute("SELECT user_key FROM tel_session").fetchone()[0] == pseudonym
    dump = "\n".join(conn.iterdump())
    assert pseudonym in dump
    assert "ur-1" not in dump


# ---------------------------------------------------------------------- clock and hook upsert


def _chosen(envelope_id: str, ts: str) -> LogRecord:
    return hook_event(
        "skill.agent_chosen",
        session=T3_SESSION,
        ts=ts,
        prompt="P1",
        tool_use_id="T1",
        skill="beta",
        envelope_id=envelope_id,
    )


@pytest.mark.parametrize(
    ("first", "second", "second_wins"),
    [
        (("env-b", "2026-11-26T10:00:03.600Z"), ("env-a", "2026-11-26T10:00:03.600Z"), True),
        (("env-a", "2026-11-26T10:00:03.600Z"), ("env-b", "2026-11-26T10:00:03.600Z"), False),
        (("env-a", "2026-11-26T10:00:03.700Z"), ("env-z", "2026-11-26T10:00:03.600Z"), True),
        (("env-z", "2026-11-26T10:00:03.600Z"), ("env-a", "2026-11-26T10:00:03.700Z"), False),
    ],
    ids=[
        "same_ts_smaller_envelope_second",
        "same_ts_smaller_envelope_first",
        "earlier_ts_second",
        "earlier_ts_first",
    ],
)
def test_the_duplicate_hook_pair_upserts_to_the_smaller_copy_and_moves_received_at(
    conn: sqlite3.Connection,
    first: tuple[str, str],
    second: tuple[str, str],
    second_wins: bool,
) -> None:
    clock = StoreClock()
    store = make_store(conn, clock=clock)
    one = ingest(store, [_chosen(*first)])
    clock.set(LATER)
    two = ingest(store, [_chosen(*second)])

    assert (two.accepted, two.duplicate) == (0, 1)
    row = conn.execute(
        "SELECT ts, received_at, batch_id, attrs_json FROM tel_event WHERE dedupe_key = ?",
        ("t:skill.agent_chosen:T1",),
    ).fetchone()
    winner, winning_batch, winning_time = (
        (second, two.batch_id, LATER) if second_wins else (first, one.batch_id, FIXED_NOW)
    )
    assert row[0] == winner[1]
    assert json.loads(row[3])["envelope_id"] == winner[0]
    assert row[2] == winning_batch
    assert row[1] == winning_time
    assert conn.execute("SELECT COUNT(*) FROM tel_event").fetchone()[0] == 1


def test_the_store_clock_moves_received_at_of_the_batches(conn: sqlite3.Connection) -> None:
    clock = StoreClock()
    store = make_store(conn, clock=clock)
    records = t3_records()

    first = ingest(store, records[:1])
    clock.set(LATER)
    second = ingest(store, records[1:2])
    clock.advance_ms(1500)
    third = ingest(store, records[2:3])

    stamped = {row[0]: row[1] for row in conn.execute("SELECT id, received_at FROM tel_batch")}
    assert stamped == {
        first.batch_id: FIXED_NOW,
        second.batch_id: LATER,
        third.batch_id: "2026-11-26T10:20:01.500Z",
    }


def test_the_default_store_clock_stands_at_the_fixed_now(conn: sqlite3.Connection) -> None:
    summary = ingest(make_store(conn), t3_records()[:1])

    stamped = conn.execute("SELECT received_at FROM tel_batch WHERE id = ?", (summary.batch_id,))
    assert stamped.fetchone()[0] == FIXED_NOW
    assert StoreClock().now_ms() == parse_utc(FIXED_NOW)


def test_the_store_clock_refuses_bad_input_and_keeps_its_time() -> None:
    clock = StoreClock()

    with pytest.raises(ValueError, match="UTC"):
        clock.set("not a time")
    with pytest.raises(ValueError, match="non-negative"):
        clock.advance_ms(-1)
    assert clock.now_ms() == parse_utc(FIXED_NOW)


# ---------------------------------------------------------------------------- read_invocations


def _insert_invocation(
    conn: sqlite3.Connection,
    *,
    row_id: str,
    inv_key: str,
    session_id: str,
    t0: str,
    skill_key: str,
) -> None:
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, agent, skill_key, kind, t0, t1, day,"
        " quality, built_at) VALUES (?, ?, ?, 'claude-code', ?, 'user', ?, ?, '2026-11-26',"
        " 'full', ?)",
        (row_id, inv_key, session_id, skill_key, t0, t0, FIXED_NOW),
    )
    conn.commit()


def test_read_invocations_orders_by_session_t0_skill_and_key_and_drops_id_and_built_at(
    conn: sqlite3.Connection,
) -> None:
    early, late = at(0), at(1000)
    # ids run against the expected order, so an ORDER BY id or rowid would fail this test
    for row_id, inv_key, session_id, t0, skill in (
        ("id-1", "k-a", "S2", early, "alpha"),
        ("id-2", "k-b", "S1", late, "alpha"),
        ("id-3", "k-c", "S1", early, "beta"),
        ("id-4", "k-d", "S1", early, "alpha"),
        ("id-5", "k-e", "S1", early, "alpha"),
    ):
        _insert_invocation(
            conn, row_id=row_id, inv_key=inv_key, session_id=session_id, t0=t0, skill_key=skill
        )

    rows = read_invocations(conn)

    assert [row["inv_key"] for row in rows] == ["k-d", "k-e", "k-c", "k-b", "k-a"]
    columns = {row[1] for row in conn.execute("PRAGMA table_info(tel_invocation)")}
    assert set(rows[0]) == columns - {"id", "built_at"}
    assert (rows[0]["batch_size"], rows[0]["lane"], rows[0]["quality"]) == (1, "main", "full")


def test_read_invocations_is_empty_for_an_empty_table(conn: sqlite3.Connection) -> None:
    assert read_invocations(conn) == []


def test_read_invocations_without_the_table_raises_the_sqlite_error_unchanged(
    conn: sqlite3.Connection,
) -> None:
    conn.execute("DROP TABLE tel_invocation")

    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        read_invocations(conn)
