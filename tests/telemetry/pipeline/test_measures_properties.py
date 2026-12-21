"""S05 measures, part 5 (M2 unit U14): T6(g) and the properties of the stored tables.

T6(g) pins `nearest_rank`: the result is a member of its input, it never falls when `q` rises and
it is None (never 0) for no values. The table properties build a database from generated rows by
plain SQL and compare what `rebuild_daily` and `store_measures` leave behind with a reference
written here (the daily rows), with the same database without its eval and redacted rows, and with
a second run (upsert idempotence). Every property uses the same constant settings; the database is
in memory, no guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from typing import Final

from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.measure_support import insert_invocation
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.measures import (
    compute_measures,
    get_measures,
    nearest_rank,
    rebuild_daily,
    store_measures,
)

PROPERTY: Final = settings(max_examples=50, derandomize=True, deadline=None)

DAYS: Final[tuple[str, ...]] = ("2026-11-24", "2026-11-25", "2026-11-26")
SKILLS: Final[tuple[str, ...]] = ("alpha", "beta")
WINDOW_END: Final[str] = "2026-11-26"
NOW: Final[str] = "2026-11-26T12:00:00.000Z"
LATER: Final[str] = "2026-11-27T08:30:15.250Z"

DailyRow = tuple[int, int, int | None, int, int, int | None, int]

_numbers = st.one_of(
    st.integers(min_value=-(10**9), max_value=10**9),
    st.floats(min_value=-1e9, max_value=1e9, allow_nan=False),
)
_value_lists = st.lists(_numbers, min_size=1, max_size=40)
_ranks = st.floats(min_value=0.001, max_value=1.0)


@PROPERTY
@given(values=_value_lists, q=_ranks)
def test_t6g_nearest_rank_is_a_member_of_its_input(values: list[int | float], q: float) -> None:
    result = nearest_rank(values, q)
    assert result is not None
    assert result in values


@PROPERTY
@given(values=_value_lists, q1=_ranks, q2=_ranks)
def test_t6g_nearest_rank_is_monotone_in_q(values: list[int | float], q1: float, q2: float) -> None:
    low, high = sorted((q1, q2))
    lower, upper = nearest_rank(values, low), nearest_rank(values, high)
    assert lower is not None
    assert upper is not None
    assert lower <= upper


@PROPERTY
@given(q=_ranks)
def test_t6g_nearest_rank_of_no_values_is_none_never_zero(q: float) -> None:
    assert nearest_rank([], q) is None
    assert nearest_rank((), q) is None


@PROPERTY
@given(values=_value_lists)
def test_t6g_nearest_rank_extremes_are_the_maximum_and_the_minimum(
    values: list[int | float],
) -> None:
    assert nearest_rank(values, 1.0) == max(values)
    assert nearest_rank(values, 1 / len(values)) == min(values)


@dataclass(frozen=True, slots=True)
class Spec:
    """One generated invocation row (the columns the daily rows read)."""

    day: str
    skill: str
    user: str | None
    agent: str
    kind: str
    cost: int | None
    latency: int | None
    errors: int | None
    is_eval: int
    redacted: int


def _spec(
    is_eval: st.SearchStrategy[int], redacted: st.SearchStrategy[int]
) -> st.SearchStrategy[Spec]:
    return st.builds(
        Spec,
        day=st.sampled_from(DAYS),
        skill=st.sampled_from(SKILLS),
        user=st.one_of(st.none(), st.sampled_from(("U1", "U2", "U3"))),
        agent=st.sampled_from(("claude-code", "codex")),
        kind=st.sampled_from(("agent", "user", "nested")),
        cost=st.one_of(st.none(), st.integers(min_value=0, max_value=10_000)),
        latency=st.one_of(st.none(), st.integers(min_value=0, max_value=10_000)),
        errors=st.one_of(st.none(), st.integers(min_value=0, max_value=3)),
        is_eval=is_eval,
        redacted=redacted,
    )


COUNTED = _spec(st.just(0), st.just(0))
# an eval row (any kind, agent and skill) or a redacted one, or both: every tag that keeps a row out
NOISE = _spec(st.integers(min_value=0, max_value=1), st.integers(min_value=0, max_value=1)).filter(
    lambda spec: bool(spec.is_eval or spec.redacted)
)
EVAL_ONLY = _spec(st.just(1), st.integers(min_value=0, max_value=1))


def _fill(conn: sqlite3.Connection, rows: Sequence[Spec]) -> None:
    for index, spec in enumerate(rows):
        insert_invocation(
            conn,
            f"k{index}",
            skill_key=spec.skill,
            user_key=spec.user,
            session_id=f"S{index % 4}",
            day=spec.day,
            kind=spec.kind,
            agent=spec.agent,
            is_eval=spec.is_eval,
            name_redacted=spec.redacted,
            cost_inv_micros=spec.cost,
            latency_ms=spec.latency,
            error_count=spec.errors,
        )


def _store_all(conn: sqlite3.Connection, now: str) -> None:
    for skill in SKILLS:
        store_measures(conn, compute_measures(conn, skill, WINDOW_END), now=now)
    conn.commit()


def _daily(conn: sqlite3.Connection) -> dict[tuple[str, str, str], DailyRow]:
    rows = conn.execute(
        "SELECT day, skill_key, agent, invocations, users, cost_sum_micros, cost_n, error_inv,"
        " latency_sum_ms, latency_n FROM tel_measure_daily"
    ).fetchall()
    return {
        (row[0], row[1], row[2]): (row[3], row[4], row[5], row[6], row[7], row[8], row[9])
        for row in rows
    }


def _daily_ids(conn: sqlite3.Connection) -> dict[tuple[str, str, str], str]:
    rows = conn.execute("SELECT day, skill_key, agent, id FROM tel_measure_daily").fetchall()
    return {(row[0], row[1], row[2]): row[3] for row in rows}


def _window_rows(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    rows = conn.execute(
        "SELECT id, window_end, window_days, skill_key, agent, team, measures_json, quality,"
        " built_at FROM tel_measure_window ORDER BY skill_key, window_end"
    ).fetchall()
    return [tuple(row) for row in rows]


def reference_daily(rows: Sequence[Spec]) -> dict[tuple[str, str, str], DailyRow]:
    """The daily rows of generated rows by the definition in the spec, written without SQL."""
    groups: dict[tuple[str, str, str], list[Spec]] = {}
    for spec in rows:
        if spec.is_eval or spec.redacted:
            continue
        for agent in (spec.agent, "*"):
            groups.setdefault((spec.day, spec.skill, agent), []).append(spec)
    reference: dict[tuple[str, str, str], DailyRow] = {}
    for key, group in groups.items():
        costs = [spec.cost for spec in group if spec.cost is not None]
        latencies = [spec.latency for spec in group if spec.latency is not None]
        reference[key] = (
            len(group),
            len({spec.user for spec in group if spec.user is not None}),
            sum(costs) if costs else None,
            len(costs),
            sum(1 for spec in group if spec.errors is not None and spec.errors >= 1),
            sum(latencies) if latencies else None,
            len(latencies),
        )
    return reference


def _tables(rows: Sequence[Spec]) -> tuple[dict[tuple[str, str, str], DailyRow], dict[str, str]]:
    """The daily rows and the stored `measures_json` per skill of a database built from `rows`."""
    with closing(memory_db()) as conn:
        _fill(conn, rows)
        rebuild_daily(conn, DAYS)
        _store_all(conn, NOW)
        windows = {str(row[3]): str(row[6]) for row in _window_rows(conn)}
        return _daily(conn), windows


@PROPERTY
@given(rows=st.lists(st.one_of(COUNTED, NOISE), max_size=14))
def test_daily_rows_equal_the_reference_definition(rows: list[Spec]) -> None:
    assert _tables(rows)[0] == reference_daily(rows)


@PROPERTY
@given(counted=st.lists(COUNTED, max_size=10), noise=st.lists(NOISE, min_size=1, max_size=6))
def test_eval_and_redacted_rows_change_neither_stored_table(
    counted: list[Spec], noise: list[Spec]
) -> None:
    assert _tables([*counted, *noise]) == _tables(counted)


@PROPERTY
@given(rows=st.lists(EVAL_ONLY, min_size=1, max_size=10))
def test_a_database_of_eval_rows_has_no_daily_row_and_only_empty_windows(
    rows: list[Spec],
) -> None:
    daily, windows = _tables(rows)
    assert daily == {}
    assert set(windows) == set(SKILLS)
    for text in windows.values():
        stored = json.loads(text)
        assert (stored["invocations"], stored["users"], stored["sessions"]) == (0, 0, 0)
        assert stored["cost_mean_micros"] is None
        assert stored["agents"] == {}


@PROPERTY
@given(rows=st.lists(st.one_of(COUNTED, NOISE), max_size=12))
def test_both_writers_are_idempotent_and_keep_their_ids(rows: list[Spec]) -> None:
    with closing(memory_db()) as conn:
        _fill(conn, rows)
        written = rebuild_daily(conn, DAYS)
        _store_all(conn, NOW)
        daily, ids, windows = _daily(conn), _daily_ids(conn), _window_rows(conn)
        assert written == len(daily)
        assert rebuild_daily(conn, DAYS) == written
        _store_all(conn, NOW)
        assert (_daily(conn), _daily_ids(conn), _window_rows(conn)) == (daily, ids, windows)
        _store_all(conn, LATER)
        later = _window_rows(conn)
        assert [row[:-1] for row in later] == [row[:-1] for row in windows]
        assert {row[-1] for row in later} == {LATER}
        assert _daily_ids(conn) == ids


@PROPERTY
@given(rows=st.lists(st.one_of(COUNTED, NOISE), max_size=12))
def test_a_stored_window_reads_back_as_the_computed_one(rows: list[Spec]) -> None:
    with closing(memory_db()) as conn:
        _fill(conn, rows)
        _store_all(conn, NOW)
        for skill in SKILLS:
            assert get_measures(conn, skill) == compute_measures(conn, skill, WINDOW_END)
