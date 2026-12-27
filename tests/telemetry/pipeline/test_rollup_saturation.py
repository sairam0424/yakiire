"""S05: sums of very large token, cost and latency values stop at the int64 limits.

Ingest keeps every cost and token value inside a signed 64-bit integer, so each stored value is
legal, but a sum of two of them may not be. A rollup stores the limit for such a sum and goes on.
The records go through `TelemetryStore.ingest` into a real in-memory database and the functions
under test are the real ones: nothing is mocked and no guard module is imported.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Final

import pytest

from tests.telemetry.pipeline.inv_support import (
    StoreClock,
    api_request_record,
    at,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
)
from tests.telemetry.pipeline.measure_support import insert_invocation
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.invocations import DeriveConfig
from yakiire.telemetry.measures import compute_measures, get_measures, rebuild_daily
from yakiire.telemetry.pipeline_types import LogRecord
from yakiire.telemetry.rollup import RollupSummary, rollup

HIGH: Final[int] = 2**63 - 1
LOW: Final[int] = -(2**63)
NOW: Final[str] = "2026-11-26T12:00:00Z"
DAY: Final[str] = "2026-11-26"
PART_KEYS: Final[tuple[str, ...]] = (
    "cost_decision_sum_micros",
    "cost_window_sum_micros",
    "cost_tag_sum_micros",
)


@dataclass(frozen=True, slots=True)
class Use:
    """What one API request reports; everything left out is 0."""

    cost: int = 0
    input_tokens: int = 0
    cache_read: int = 0


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = memory_db()
    yield db
    db.close()


def _request(session: str, key: str, offset_ms: int, use: Use, skill: str) -> LogRecord:
    return api_request_record(
        key,
        ts=at(offset_ms),
        cost_micros=use.cost,
        input_tokens=use.input_tokens,
        cache_read=use.cache_read,
        cache_creation=0,
        model="model-a",
        prompt=f"P-{session}",
        tag_skill=skill,
        session=session,
    )


def _session(
    session: str, *, decision: Use, window: Sequence[Use], skill: str = "alpha"
) -> list[LogRecord]:
    """An agent-chosen skill: its decision request, the activation, then its window requests."""
    prompt, tool_use = f"P-{session}", f"T-{session}"
    return [
        _request(session, f"{session}-D", 0, decision, skill),
        otel_event(
            "skill_activated",
            ts=at(1000),
            session=session,
            prompt=prompt,
            skill=skill,
            invocation_trigger="claude-proactive",
        ),
        hook_event(
            "skill.agent_chosen",
            session=session,
            ts=at(1000),
            prompt=prompt,
            tool_use_id=tool_use,
            skill=skill,
            envelope_id=f"env-{session}",
        ),
        otel_event(
            "tool_result",
            ts=at(1100),
            session=session,
            prompt=prompt,
            tool_use_id=tool_use,
            request_id=f"{session}-D",
            tool_name="Skill",
            success=True,
        ),
        *(
            _request(session, f"{session}-W{index}", 2000 + index, use, skill)
            for index, use in enumerate(window)
        ),
    ]


def _roll(conn: sqlite3.Connection, records: Sequence[LogRecord]) -> RollupSummary:
    ingest(make_store(conn), records)
    return rollup(conn, since=None, cfg=DeriveConfig(now=NOW))


def _roll_later(conn: sqlite3.Connection, records: Sequence[LogRecord]) -> RollupSummary:
    """The next incremental run: the batch arrives after the run at `NOW` ended."""
    ingest(make_store(conn, clock=StoreClock("2026-11-26T12:30:00Z")), records)
    return rollup(conn, since=None, cfg=DeriveConfig(now="2026-11-26T13:00:00Z"))


def _row(conn: sqlite3.Connection, session: str) -> dict[str, object]:
    [found] = [row for row in read_invocations(conn) if row["session_id"] == session]
    return found


def _part_sums(conn: sqlite3.Connection, skill: str = "alpha") -> list[object]:
    stored = get_measures(conn, skill)
    assert stored is not None
    return [stored.data[key] for key in PART_KEYS]


def _daily(
    conn: sqlite3.Connection, *columns: str, skill: str = "alpha"
) -> list[tuple[object, ...]]:
    sql = "SELECT * FROM tel_measure_daily WHERE skill_key = ? ORDER BY agent"
    rows = conn.execute(sql, (skill,)).fetchall()
    return [tuple(row[column] for column in columns) for row in rows]


@pytest.mark.parametrize("limit", [HIGH, LOW], ids=["high", "low"])
def test_the_cost_columns_of_one_invocation_stop_at_the_limit(
    conn: sqlite3.Connection, limit: int
) -> None:
    use = Use(cost=limit)

    summary = _roll(conn, _session("S-1", decision=use, window=[use, use]))

    row = _row(conn, "S-1")
    assert summary.status == "ok"
    assert row["decision_request_key"] is not None
    assert row["cost_decision_micros"] == limit
    assert row["cost_window_micros"] == limit
    assert row["cost_inv_micros"] == limit
    assert row["cost_tag_micros"] == limit


def test_the_invocation_cost_is_taken_from_the_window_before_it_stops_at_the_limit(
    conn: sqlite3.Connection,
) -> None:
    most = Use(cost=HIGH)

    summary = _roll(conn, _session("S-1", decision=Use(cost=LOW), window=[most, most]))

    row = _row(conn, "S-1")
    assert summary.status == "ok"
    assert row["cost_decision_micros"] == LOW
    assert row["cost_window_micros"] == HIGH
    assert row["cost_inv_micros"] == HIGH - 1


@pytest.mark.parametrize(
    ("decision", "window", "ctx_abs", "ctx_added"),
    [
        pytest.param(Use(input_tokens=HIGH, cache_read=1), Use(), HIGH, None, id="abs-high"),
        pytest.param(Use(input_tokens=LOW, cache_read=-1), Use(), LOW, HIGH, id="abs-low"),
        pytest.param(Use(), Use(input_tokens=HIGH, cache_read=HIGH), 0, HIGH, id="added"),
        pytest.param(
            Use(input_tokens=HIGH, cache_read=1),
            Use(input_tokens=HIGH, cache_read=3),
            HIGH,
            2,
            id="added-is-taken-before-the-stop",
        ),
    ],
)
def test_the_context_columns_stop_at_the_limit(
    conn: sqlite3.Connection, decision: Use, window: Use, ctx_abs: int, ctx_added: int | None
) -> None:
    summary = _roll(conn, _session("S-1", decision=decision, window=[window]))

    row = _row(conn, "S-1")
    assert summary.status == "ok"
    assert row["ctx_abs_tokens"] == ctx_abs
    assert row["ctx_added_tokens"] == ctx_added


@pytest.mark.parametrize("limit", [HIGH, LOW], ids=["high", "low"])
def test_the_stored_measures_of_two_such_sessions_stop_at_the_limit(
    conn: sqlite3.Connection, limit: int
) -> None:
    use = Use(cost=limit)
    first = _roll(conn, _session("S-1", decision=use, window=[use]))

    second = _roll_later(conn, _session("S-2", decision=use, window=[use]))

    assert (first.status, second.status, second.sessions_built) == ("ok", "ok", 1)
    sums = _part_sums(conn)
    assert sums == [limit, limit, limit]
    assert {type(value) for value in sums} == {int}
    daily = _daily(conn, "cost_sum_micros", "cost_n")
    assert daily == [(limit, 2), (limit, 2)]
    assert {type(total) for total, _ in daily} == {int}


def test_the_daily_latency_sum_stops_at_the_limit_and_a_missing_cost_stays_null(
    conn: sqlite3.Connection,
) -> None:
    for key in ("k1", "k2"):
        insert_invocation(
            conn, key, skill_key="alpha", user_key="u", session_id=key, day=DAY, latency_ms=HIGH
        )

    rebuild_daily(conn, [DAY])
    measures = compute_measures(conn, "alpha", DAY)

    stored = _daily(conn, "latency_sum_ms", "latency_n", "cost_sum_micros")
    assert stored == [(HIGH, 2, None), (HIGH, 2, None)]
    assert [measures.data[key] for key in PART_KEYS] == [None, None, None]


def test_a_store_left_with_failed_runs_rolls_up_again_without_a_manual_step(
    conn: sqlite3.Connection,
) -> None:
    use = Use(cost=HIGH, input_tokens=HIGH, cache_read=HIGH)
    big = 2**52  # an ordinary skill: below 2^53 its sums stay the exact integers
    good = _session(
        "S-GOOD", decision=Use(cost=101), window=[Use(cost=big), Use(cost=3)], skill="beta"
    )
    store = make_store(conn)
    ingest(store, _session("S-BAD-1", decision=use, window=[use, use]))
    ingest(store, _session("S-BAD-2", decision=use, window=[use]))
    ingest(store, good)
    conn.executemany(
        "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts, sessions_built,"
        " status, error) VALUES (?, ?, ?, ?, ?, 0, 'failed', 'OverflowError')",
        [(key, NOW, NOW, "1970-01-01T00:00:00.000Z", NOW) for key in ("run-1", "run-2")],
    )
    conn.commit()

    summary = rollup(conn, since=None, cfg=DeriveConfig(now=NOW))

    assert (summary.status, summary.sessions_built) == ("ok", 3)
    assert _row(conn, "S-GOOD")["cost_inv_micros"] == big + 104
    sums = _part_sums(conn, "beta")
    assert sums == [101, big + 3, big + 104]
    daily = _daily(conn, "cost_sum_micros", "latency_sum_ms", skill="beta")
    assert daily == [(big + 104, 1001), (big + 104, 1001)]
    assert {type(value) for value in (*sums, *daily[0])} == {int}
