"""S05 pipeline M2, unit U10: the pinned regressions of T6(a), T6(b) and T6(c).

Everything runs at database level: records go through the shipped `TelemetryStore`, the rows come
from `build_invocations` and `tel_invocation`. The three invariants are (a) cost conservation,
(b) idempotence of the build and (c) independence from the ingest order; the Hypothesis properties
that draw random timelines for them are in `test_inv_properties.py`, and the model of a timeline
is in `inv_properties_helpers.py`.

Each property has pinned regressions that a failing seed would reproduce, with expected values
typed from the spec tables of `inv_support` or written out here by hand: the unowned request R5 of
T3, every T4 variant, a decision request claimed from two lanes (D1: the first claimant in step-7
order owns it), a request in a sub-agent lane whose parent lane has no row (the chain stops there,
so the main lane owns nothing of it) and the same request once the parent lane has a row, ties that
only a content key tells apart (the lane; two typed hook copies with equal `ts`; two OTel rows with
equal `ts` that differ in `seq`, whose batch split shows which one ranks first), duplicate hook
copies, requests that tie on `ts`, and a build over five sessions in a non-sorted order. No guard
module is imported, nothing is mocked, and no process, socket or paid model is used.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from contextlib import closing
from dataclasses import replace
from types import MappingProxyType
from typing import Final

import pytest

from tests.telemetry.pipeline.inv_properties_helpers import (
    AGENT,
    MAIN,
    SEALED_NOW,
    TYPED,
    Act,
    Ingest,
    Req,
    Timeline,
    ToolRow,
    _chain,
    _each,
    _one_batch,
    _open,
    _owned_micros,
    _present_lanes,
    _request_micros,
    _reversed_each,
    _rows,
    reference_unowned,
    stored_chains,
    timeline_records,
)
from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    T3_SESSION,
    T4_SESSION,
    T4_VARIANTS,
    at,
    read_invocations,
    t3_records,
    t4_records,
)
from yakiire.telemetry.inv_write import build_invocations, inv_key
from yakiire.telemetry.invocations import DeriveConfig

CFG = DeriveConfig(now=FIXED_NOW)  # 2026-11-26T10:10:00.000Z: the rows below are unsealed

T3_UNOWNED_MICROS: Final[int] = 999  # R5 of T3 lies in prompt P2, which no activation owns
T3_REQUEST_MICROS: Final[int] = 1999  # 100 + 200 + 300 + 400 + 999
T3_OWNED_MICROS: Final[int] = 1000  # alpha 100 plus beta 900
#: Cost of every request of each T4 variant (R0 40, R1 100 or 101, R9 7); all of it is owned.
T4_TOTAL_MICROS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "shared_decision": 140,
        "r1_101": 141,
        "later_decision": 147,
        "equal_t0": 141,
        "same_skill_equal_t0": 141,
    }
)


def _act(
    skill: str,
    trigger: str,
    base: int,
    prompt: str | None,
    lane: str,
    *,
    decision: int | None = None,
    shifts: tuple[int, ...] = (0,),
    seq: int | None = None,
    plugin: str | None = None,
) -> Act:
    return Act(skill, trigger, base, prompt, lane, decision, shifts, seq, plugin)


def _req(
    base: int,
    prompt: str | None,
    lane: str,
    cost: int | None,
    *,
    seq: int | None = None,
    tokens: int = 10,
) -> Req:
    return Req(base, prompt, lane, cost, seq, tokens)


INGEST_FNS: Final[tuple[Ingest, ...]] = (_one_batch, _each, _reversed_each)
INGEST_IDS: Final[tuple[str, ...]] = ("one-batch", "each", "reversed")


def _ids(conn: sqlite3.Connection) -> list[str]:
    return [str(row[0]) for row in conn.execute("SELECT id FROM tel_invocation ORDER BY id")]


# Pinned regressions. Each expected value is typed from the spec or worked out by hand.


def test_t3_cost_is_conserved_with_the_unowned_request_of_the_spec() -> None:
    with closing(_open(t3_records(), _one_batch)) as conn:
        build_invocations(conn, [T3_SESSION], CFG)
        owned = _owned_micros(conn, T3_SESSION)
        everything = _request_micros(conn, T3_SESSION)
    assert everything == T3_REQUEST_MICROS
    assert owned == T3_OWNED_MICROS
    assert owned + T3_UNOWNED_MICROS == everything


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_variants_conserve_cost_through_the_batch_split(variant: str) -> None:
    with closing(_open(t4_records(variant), _one_batch)) as conn:
        build_invocations(conn, [T4_SESSION], CFG)
        owned = _owned_micros(conn, T4_SESSION)
        everything = _request_micros(conn, T4_SESSION)
    assert everything == T4_TOTAL_MICROS[variant]
    assert owned == everything  # every request of T4 is owned: nothing is left over


@pytest.mark.parametrize(("now", "ids_stay"), [(FIXED_NOW, False), (SEALED_NOW, True)])
def test_second_build_of_t3_equals_the_first(now: str, ids_stay: bool) -> None:
    cfg = DeriveConfig(now=now)
    with closing(_open(t3_records(), _one_batch)) as conn:
        first = build_invocations(conn, [T3_SESSION], cfg)
        rows_first, ids_first = read_invocations(conn), _ids(conn)
        second = build_invocations(conn, [T3_SESSION], cfg)
        rows_second, ids_second = read_invocations(conn), _ids(conn)
    assert len(first) == 2  # alpha and beta
    assert second == first
    assert rows_second == rows_first
    # An unsealed row is rewritten with a new id, a sealed row is never touched.
    assert (ids_second == ids_first) is ids_stay


def test_sessions_are_built_in_the_order_given() -> None:
    order = ["S-e", "S-b", "S-d", "S-a", "S-c"]  # five ids, none of them in sorted order
    sessions = [
        Timeline(
            session,
            (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
            (_req(1000, "P1", MAIN, 10),),
            (),
        )
        for session in order
    ]
    records = [record for tl in sessions for record in timeline_records(tl)]
    built, rows = _rows(records, order, FIXED_NOW, _one_batch)
    assert [row.session_id for row in built] == order
    assert sorted(str(row["session_id"]) for row in rows) == sorted(order)
    assert all(row["cost_inv_micros"] == 10 for row in rows)


SHARED_DECISION = Timeline(
    "S-D1",
    (
        _act("alpha", AGENT, 0, "P1", MAIN, decision=0, seq=0),
        _act("beta", AGENT, 1000, "P1", "A1", decision=0, seq=1),
    ),
    (
        _req(-1000, "P1", MAIN, 41),
        _req(1000, "P1", MAIN, 100),
        _req(1000, "P1", "A1", 30),
    ),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_shared_decision_request_belongs_to_the_first_claimant(ingest_fn: Ingest) -> None:
    """Both activations name R0; alpha comes first in step-7 order, so alpha owns it (D1)."""
    _, rows = _rows(timeline_records(SHARED_DECISION), ["S-D1"], FIXED_NOW, ingest_fn)
    costs = {
        str(row["skill_key"]): (
            row["cost_decision_micros"],
            row["cost_window_micros"],
            row["cost_inv_micros"],
        )
        for row in rows
    }
    # R0 (41) to alpha; R1 (100) is alpha's window; R2 (30) is beta's window; beta owns no
    # decision request, so its decision cost is None and the 41 of R0 is counted once.
    assert costs == {"alpha": (41, 100, 141), "beta": (None, 30, 30)}
    assert reference_unowned(SHARED_DECISION) == 0


TIE = Timeline(
    "S-TIE",
    (
        _act("alpha", AGENT, 0, "P1", MAIN, shifts=(), seq=0, plugin="pl-a"),
        _act("alpha", AGENT, 0, "P1", "A1", shifts=(), seq=1, plugin="pl-b"),
    ),
    (_req(1000, "P1", MAIN, 7), _req(1000, "P1", "A1", 9)),
    (),
)


def test_tied_activations_do_not_depend_on_ingest_order() -> None:
    """Same skill, same `t0`, no tool use id: only the lane tells the rows apart (step-7 tie)."""
    records = timeline_records(TIE)
    built_each, rows_each = _rows(records, ["S-TIE"], FIXED_NOW, _each)
    built_back, rows_back = _rows(records, ["S-TIE"], FIXED_NOW, _reversed_each)
    assert rows_back == rows_each
    assert built_back == built_each
    assert sorted(str(row["lane"]) for row in rows_each) == ["A1", "main"]
    assert {str(row["inv_key"]) for row in rows_each} == {
        inv_key("S-TIE", "P1", "alpha", "agent", ordinal) for ordinal in (0, 1)
    }
    assert sorted(int(str(row["cost_inv_micros"])) for row in rows_each) == [7, 9]


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
@pytest.mark.parametrize(
    ("shifts", "version", "t0_offset"),
    [
        (
            (4, -5),
            "v1",
            -5,
        ),  # the second copy is earlier: it wins and moves `t0` before the OTel row
        ((2, 2), "v0", 0),  # equal times: the smaller envelope id wins
        ((-3, 6), "v0", -3),  # the first copy is earlier
    ],
)
def test_duplicate_hook_pair_keeps_the_earliest_copy(
    shifts: tuple[int, ...], version: str, t0_offset: int, ingest_fn: Ingest
) -> None:
    tl = Timeline("S-DUP", (_act("alpha", AGENT, 0, "P1", MAIN, shifts=shifts, seq=0),), (), ())
    _, rows = _rows(timeline_records(tl), ["S-DUP"], FIXED_NOW, ingest_fn)
    assert [(row["skill_version"], row["t0"]) for row in rows] == [(version, at(t0_offset))]


SEQ_TIE = Timeline(
    "S-SEQ",
    (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
    (
        _req(1000, "P1", MAIN, 1, seq=None, tokens=1),
        _req(1000, "P1", MAIN, 2, seq=0, tokens=20),
        _req(1000, "P1", MAIN, 4, seq=1, tokens=300),
    ),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_requests_with_one_timestamp_are_ordered_by_seq_not_by_arrival(ingest_fn: Ingest) -> None:
    """A request without `seq` sorts before seq 0 and 1; the first one gives `ctx_abs`."""
    _, rows = _rows(timeline_records(SEQ_TIE), ["S-SEQ"], FIXED_NOW, ingest_fn)
    assert len(rows) == 1
    row = rows[0]
    assert row["ctx_abs_tokens"] == 1  # the request without seq (1 token), not 20 or 300
    assert row["cost_decision_micros"] is None
    assert row["cost_window_micros"] == 7
    assert row["cost_inv_micros"] == 7


ORPHAN_LANE = Timeline(
    "S-ORPH",
    (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
    (_req(1000, "P1", "A2", 5),),
    (),
)
BRIDGED_LANE = replace(
    ORPHAN_LANE,
    session="S-BRIDGE",
    tools=(ToolRow(0, "P2", "A1", "Read", True),),
)


@pytest.mark.parametrize(
    ("tl", "chain", "owned", "unowned"),
    [
        (ORPHAN_LANE, ("A2", "A1"), 0, 5),
        (BRIDGED_LANE, ("A2", "A1", MAIN), 5, 0),
    ],
    ids=["no-row-in-A1", "a-row-in-A1"],
)
def test_a_lane_reaches_main_only_through_lanes_that_have_rows(
    tl: Timeline, chain: tuple[str, ...], owned: int, unowned: int
) -> None:
    """Spec 5.4 step 6 with the `lane_chains` rule: lane A2 reaches `main` only through rows.

    The request of lane A2 (5 micros, prompt P1) belongs to the typed alpha of `main` (prompt P1,
    earlier) only when the walk A2, A1, main is known. The parent of A2 is A1, from the A2 row. The
    parent of A1 needs a row of A1: there is none in the first timeline (the walk stops at A1 and
    the 5 stay unowned) and a tool row in the second (alpha owns the 5).
    """
    with closing(_open(timeline_records(tl), _one_batch)) as conn:
        build_invocations(conn, [tl.session], CFG)
        assert stored_chains(conn, tl.session)["A2"] == chain
        assert _request_micros(conn, tl.session) == 5
        assert _owned_micros(conn, tl.session) == owned
    assert _chain("A2", _present_lanes(tl)) == chain
    assert reference_unowned(tl) == unowned


HOOK_COPY_TIE = Timeline(
    "S-HKT",
    (_act("alpha", TYPED, 0, "P1", MAIN, shifts=(0, 0), seq=0),),
    (),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_typed_hook_copies_at_one_instant_pair_by_row_key_not_by_arrival(ingest_fn: Ingest) -> None:
    """Two typed hook rows without a tool use id are two rows, keyed by their envelope ids.

    Both lie at the instant of the OTel row. The OTel row takes the first of them in content order,
    the one with the smaller key (`...-env-0-0`, version v0), whichever copy arrived first.
    """
    _, rows = _rows(timeline_records(HOOK_COPY_TIE), ["S-HKT"], FIXED_NOW, ingest_fn)
    assert [row["skill_version"] for row in rows] == ["v0"]


SEQ_PAIR = Timeline(
    "S-SQP",
    (
        _act("alpha", TYPED, 0, "P1", MAIN, shifts=(), seq=0, plugin="pl-a"),
        _act("alpha", TYPED, 0, "P1", MAIN, shifts=(), seq=1, plugin="pl-b"),
    ),
    (_req(1000, "P1", MAIN, 9),),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_activations_at_one_instant_rank_by_row_key_not_by_arrival(ingest_fn: Ingest) -> None:
    """Same skill, prompt, lane and instant, no hook row: `seq` and the plugin tell the rows apart.

    Equal `t0` always batch (spec 5.4 step 7), so the window total of 9 splits 5 and 4 and the
    rank of a row decides which of the two plugins gets which share. The rank comes from the row
    key, a content hash, so every arrival order must give the rows the first order gave.
    """
    records = timeline_records(SEQ_PAIR)
    expected_list, expected_rows = _rows(records, ["S-SQP"], FIXED_NOW, _each)
    built, rows = _rows(records, ["S-SQP"], FIXED_NOW, ingest_fn)
    assert sorted(int(str(row["cost_inv_micros"])) for row in expected_rows) == [4, 5]
    assert rows == expected_rows
    assert built == expected_list
