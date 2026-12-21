"""S05 pipeline M2, unit U18: `refresh_measures`, which skills, agents and days get recomputed.

Rows are written by plain SQL that commits (`measure_support.insert_invocation`), so no connection
is inside a transaction when `refresh_measures` is called. Every expected number is typed next to
its case from the rule of the unit: a window of 28 and one of 7 days end on the date of `now`, a
skill is refreshed when it has a counted row in the 28 days or already has a stored window, an
agent is `*` plus every agent seen in the window plus every agent already stored (so a stale row is
overwritten), only the touched days are rebuilt, team rows are never stored. The T5 case checks the
stored windows against the hand-typed T5 oracle of spec section 6 and against `compute_measures`.
The only fakes are a real second connection that holds the write lock (the busy case) and a
trigger that refuses a write (the rollback case). Files live under `tmp_path`. No guard module is
imported and nothing is mocked.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline.measure_support import (
    ALPHA_EXPECTED,
    BETA_EXPECTED,
    T5_AGENT,
    build_t5,
    insert_invocation,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.telemetry.measures import compute_measures, get_measures
from yakiire.telemetry.pipeline_types import StoreBusy
from yakiire.telemetry.rollup import RefreshSummary, refresh_measures

NOW: Final[str] = "2026-11-26T12:00:00Z"
NOW_MS: Final[str] = "2026-11-26T12:00:00.000Z"
WINDOW_END: Final[str] = "2026-11-26"
LONG_AFTER: Final[str] = "2026-12-15T09:00:00Z"
LONG_AFTER_DAY: Final[str] = "2026-12-15"
T5_DAYS: Final[tuple[str, ...]] = ("2026-11-20", "2026-11-22", "2026-11-24", "2026-11-25")

WindowKey = tuple[str, int, str, str, str]


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


def _add(
    conn: sqlite3.Connection,
    key: str,
    skill: str,
    day: str,
    *,
    user: str | None = "U1",
    agent: str = T5_AGENT,
    is_eval: int = 0,
    name_redacted: int = 0,
) -> None:
    insert_invocation(
        conn,
        key,
        skill_key=skill,
        user_key=user,
        session_id=f"S-{key}",
        day=day,
        agent=agent,
        is_eval=is_eval,
        name_redacted=name_redacted,
    )


def _keys(conn: sqlite3.Connection) -> list[WindowKey]:
    rows = conn.execute(
        "SELECT window_end, window_days, skill_key, agent, team FROM tel_measure_window"
        " ORDER BY 1, 2, 3, 4, 5"
    ).fetchall()
    return [(row[0], row[1], row[2], row[3], row[4]) for row in rows]


def _snapshot(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    rows = conn.execute(
        "SELECT id, window_end, window_days, skill_key, agent, team, measures_json, quality,"
        " built_at FROM tel_measure_window ORDER BY 2, 3, 4, 5, 6"
    ).fetchall()
    return [tuple(row) for row in rows]


def _daily_snapshot(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    rows = conn.execute(
        "SELECT id, day, skill_key, agent, invocations, users, cost_sum_micros, cost_n, error_inv,"
        " latency_sum_ms, latency_n FROM tel_measure_daily ORDER BY 2, 3, 4"
    ).fetchall()
    return [tuple(row) for row in rows]


def _daily_days(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute("SELECT DISTINCT day FROM tel_measure_daily ORDER BY day").fetchall()
    return [row[0] for row in rows]


def _measures(
    conn: sqlite3.Connection, window_end: str, window_days: int, skill: str, agent: str = "*"
) -> Mapping[str, object]:
    row = conn.execute(
        "SELECT measures_json FROM tel_measure_window WHERE window_end = ? AND window_days = ?"
        " AND skill_key = ? AND agent = ? AND team = '*'",
        (window_end, window_days, skill, agent),
    ).fetchone()
    assert row is not None, "no stored window for that key"
    loaded = json.loads(row[0])
    assert isinstance(loaded, dict)
    return loaded


def _invocations(
    conn: sqlite3.Connection, window_end: str, days: int, skill: str
) -> dict[str, int]:
    """The `invocations` measure of every stored agent row of one skill and window."""
    result: dict[str, int] = {}
    for end, length, name, agent, _team in _keys(conn):
        if (end, length, name) == (window_end, days, skill):
            value = _measures(conn, end, length, name, agent)["invocations"]
            assert isinstance(value, int)
            result[agent] = value
    return result


# --- the window end and the two lengths ----------------------------------------------------------


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        ("2026-11-26T12:00:00Z", "2026-11-26"),
        ("2026-11-26T00:00:00.000Z", "2026-11-26"),
        ("2026-11-26T23:59:59.999Z", "2026-11-26"),
        ("2026-11-27T00:00:00Z", "2026-11-27"),
    ],
)
def test_the_windows_end_on_the_date_of_now(
    db: sqlite3.Connection, now: str, expected: str
) -> None:
    _add(db, "a1", "alpha", "2026-11-26")
    refresh_measures(db, touched_days=(), now=now)
    assert {key[0] for key in _keys(db)} == {expected}


def test_a_window_of_28_and_one_of_7_days_are_stored_with_inclusive_edges(
    db: sqlite3.Connection,
) -> None:
    # 2026-10-29 is the day before the 28 day window, 2026-11-19 the day before the 7 day window.
    _add(db, "a1", "alpha", "2026-10-29", user="U3")
    _add(db, "a2", "alpha", "2026-10-30", user="U2")
    _add(db, "a3", "alpha", "2026-11-19", user="U1")
    _add(db, "a4", "alpha", "2026-11-20", user="U1")
    _add(db, "a5", "alpha", "2026-11-26", user="U1")
    refresh_measures(db, touched_days=(), now=NOW)
    assert {(key[1], key[2]) for key in _keys(db)} == {(28, "alpha"), (7, "alpha")}
    wide = _measures(db, WINDOW_END, 28, "alpha")
    narrow = _measures(db, WINDOW_END, 7, "alpha")
    assert (wide["invocations"], wide["users"]) == (4, 2)
    assert (narrow["invocations"], narrow["users"]) == (2, 1)


def test_a_skill_with_no_counted_row_in_the_window_and_no_stored_window_gets_no_row(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-11-26")
    _add(db, "g1", "gamma", "2026-10-29")  # the day before the 28 day window
    _add(db, "f1", "future", "2026-12-30")  # after the window end
    refresh_measures(db, touched_days=(), now=NOW)
    assert {key[2] for key in _keys(db)} == {"alpha"}


# --- agents --------------------------------------------------------------------------------------


def test_every_agent_seen_in_the_window_gets_a_row_next_to_the_any_row(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-11-25", agent="claude-code")
    _add(db, "a2", "alpha", "2026-11-26", agent="claude-code")
    _add(db, "a3", "alpha", "2026-11-10", agent="codex")  # in the 28 days, not in the 7
    _add(db, "a4", "alpha", "2026-10-20", agent="gemini")  # before the 28 day window
    refresh_measures(db, touched_days=(), now=NOW)
    assert {key[3] for key in _keys(db)} == {"*", "claude-code", "codex"}
    assert _invocations(db, WINDOW_END, 28, "alpha") == {"*": 3, "claude-code": 2, "codex": 1}
    assert _invocations(db, WINDOW_END, 7, "alpha") == {"*": 2, "claude-code": 2, "codex": 0}


def test_the_any_row_exists_when_the_skill_has_one_agent_only(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-26", agent="codex")
    refresh_measures(db, touched_days=(), now=NOW)
    assert _invocations(db, WINDOW_END, 28, "alpha") == {"*": 1, "codex": 1}


def test_only_the_any_team_is_stored(db: sqlite3.Connection) -> None:
    # a team never splits a stored window (decision D11): team windows are computed live later
    insert_invocation(
        db, "a1", skill_key="alpha", user_key="U1", session_id="S1", day="2026-11-26", team_key="T1"
    )
    refresh_measures(db, touched_days=(), now=NOW)
    assert {key[4] for key in _keys(db)} == {"*"}
    assert _invocations(db, WINDOW_END, 28, "alpha") == {"*": 1, T5_AGENT: 1}


# --- skills and agents that left the window ------------------------------------------------------


def test_a_skill_whose_invocations_all_left_the_window_gets_zero_rows_for_every_agent(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-10-01", user="U1", agent="claude-code")
    _add(db, "a2", "alpha", "2026-10-01", user="U2", agent="codex")
    first = refresh_measures(db, touched_days=(), now="2026-10-02T09:00:00Z")
    assert first.windows == 6
    second = refresh_measures(db, touched_days=(), now=LONG_AFTER)
    assert second == RefreshSummary(windows=6, daily=0)
    for days in (28, 7):
        assert _invocations(db, LONG_AFTER_DAY, days, "alpha") == {
            "*": 0,
            "claude-code": 0,
            "codex": 0,
        }
    zeroed = _measures(db, LONG_AFTER_DAY, 28, "alpha")
    assert (zeroed["invocations"], zeroed["users"]) == (0, 0)
    assert zeroed["cost_p50_micros"] is None  # no data is None, never 0
    # the first refresh keeps its own rows (a window end is part of the key)
    assert _invocations(db, "2026-10-02", 28, "alpha") == {"*": 2, "claude-code": 1, "codex": 1}
    latest = get_measures(db, "alpha", 28)
    assert latest is not None
    assert (latest.window_end, latest.data["invocations"]) == (LONG_AFTER_DAY, 0)


def test_a_stale_agent_row_of_a_live_skill_is_overwritten_with_zeros(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-10-01", agent="claude-code")
    _add(db, "a2", "alpha", "2026-10-01", agent="codex")
    refresh_measures(db, touched_days=(), now="2026-10-02T09:00:00Z")
    _add(db, "a3", "alpha", "2026-12-14", agent="claude-code")
    refresh_measures(db, touched_days=(), now=LONG_AFTER)
    for days in (28, 7):
        assert _invocations(db, LONG_AFTER_DAY, days, "alpha") == {
            "*": 1,
            "claude-code": 1,
            "codex": 0,
        }


def test_a_skill_with_a_stored_window_and_no_rows_left_at_all_is_zeroed(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    refresh_measures(db, touched_days=(), now=NOW)
    db.execute("DELETE FROM tel_invocation")
    db.commit()
    refresh_measures(db, touched_days=(), now="2026-11-27T08:00:00Z")
    assert _invocations(db, "2026-11-27", 28, "alpha") == {"*": 0, T5_AGENT: 0}


# --- eval and redacted rows ----------------------------------------------------------------------

# (is_eval, name_redacted) of a row that no measure counts
HIDDEN: Final[tuple[tuple[int, int], ...]] = ((1, 0), (0, 1))


@pytest.mark.parametrize("hidden", HIDDEN, ids=("eval", "redacted"))
def test_a_skill_with_only_hidden_rows_gets_no_window(
    db: sqlite3.Connection, hidden: tuple[int, int]
) -> None:
    _add(db, "h1", "hidden", "2026-11-26", is_eval=hidden[0], name_redacted=hidden[1])
    _add(db, "h2", "hidden", "2026-11-25", is_eval=hidden[0], name_redacted=hidden[1])
    summary = refresh_measures(db, touched_days=("2026-11-26",), now=NOW)
    assert summary == RefreshSummary(windows=0, daily=0)
    assert _keys(db) == []


@pytest.mark.parametrize("hidden", HIDDEN, ids=("eval", "redacted"))
def test_a_hidden_row_adds_neither_a_count_nor_an_agent_to_a_visible_skill(
    db: sqlite3.Connection, hidden: tuple[int, int]
) -> None:
    _add(db, "m1", "mixed", "2026-11-26", agent="claude-code")
    _add(db, "m2", "mixed", "2026-11-26", agent="codex", is_eval=hidden[0], name_redacted=hidden[1])
    refresh_measures(db, touched_days=(), now=NOW)
    assert _invocations(db, WINDOW_END, 28, "mixed") == {"*": 1, "claude-code": 1}


# --- the daily rows ------------------------------------------------------------------------------


def test_only_the_touched_days_are_rebuilt(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-20", user="U1")
    _add(db, "a2", "alpha", "2026-11-22", user="U2")
    _add(db, "a3", "alpha", "2026-11-25", user="U1")
    first = refresh_measures(db, touched_days=["2026-11-22"], now=NOW)
    assert (first.daily, _daily_days(db)) == (2, ["2026-11-22"])  # the `*` row and the agent row
    second = refresh_measures(db, touched_days=("2026-11-20", "2026-11-25"), now=NOW)
    assert (second.daily, _daily_days(db)) == (4, ["2026-11-20", "2026-11-22", "2026-11-25"])


def test_a_touched_day_without_an_invocation_writes_no_daily_row(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    summary = refresh_measures(db, touched_days={"2026-11-23"}, now=NOW)
    assert summary == RefreshSummary(windows=4, daily=0)
    assert _daily_days(db) == []


def test_no_touched_days_still_refreshes_the_windows(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    summary = refresh_measures(db, touched_days=[], now=NOW)
    assert summary == RefreshSummary(windows=4, daily=0)
    assert _daily_days(db) == []


def test_the_summary_counts_windows_and_daily_rows(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25", agent="claude-code")
    _add(db, "b1", "beta", "2026-11-25", agent="codex")
    summary = refresh_measures(db, touched_days=("2026-11-25",), now=NOW)
    # 2 skills x 2 agent rows x 2 window lengths; 2 skills x 2 daily rows on the one touched day
    assert summary == RefreshSummary(windows=8, daily=4)
    assert len(_keys(db)) == 8


# --- idempotence and time form -------------------------------------------------------------------


def test_a_second_call_with_the_same_arguments_changes_nothing(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25", agent="claude-code")
    _add(db, "a2", "alpha", "2026-11-26", agent="codex")
    first = refresh_measures(db, touched_days=("2026-11-25",), now=NOW)
    windows, daily = _snapshot(db), _daily_snapshot(db)
    assert first.windows == 6
    assert refresh_measures(db, touched_days=("2026-11-25",), now=NOW) == first
    assert _snapshot(db) == windows
    assert _daily_snapshot(db) == daily


def test_a_later_call_on_the_same_day_changes_only_built_at(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25", agent="claude-code")
    refresh_measures(db, touched_days=("2026-11-25",), now=NOW)
    before = _snapshot(db)
    refresh_measures(db, touched_days=("2026-11-25",), now="2026-11-26T18:30:00.500Z")
    after = _snapshot(db)
    assert len(before) == len(after) == 4
    assert {row[8] for row in before} == {NOW_MS}
    assert {row[8] for row in after} == {"2026-11-26T18:30:00.500Z"}
    assert [row[:8] for row in after] == [row[:8] for row in before]  # ids and measures kept


# --- failures ------------------------------------------------------------------------------------


def test_a_refused_daily_write_rolls_back_the_windows_and_a_rerun_finishes(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    db.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_measure_daily"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="refused"):
        refresh_measures(db, touched_days=("2026-11-25",), now=NOW)
    assert not db.in_transaction
    assert _keys(db) == []  # the window rows written first are undone
    db.execute("DROP TRIGGER refuse")
    assert refresh_measures(db, touched_days=("2026-11-25",), now=NOW) == RefreshSummary(4, 2)


def test_a_bad_touched_day_is_a_value_error_and_writes_nothing(db: sqlite3.Connection) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    with pytest.raises(ValueError):
        refresh_measures(db, touched_days=("2026-11-25", "not-a-day"), now=NOW)
    assert not db.in_transaction
    assert (_keys(db), _daily_days(db)) == ([], [])


@pytest.mark.parametrize("now", ["yesterday", "", "2026-13-45T00:00:00Z"])
def test_a_bad_now_is_a_value_error_and_writes_nothing(db: sqlite3.Connection, now: str) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    with pytest.raises(ValueError):
        refresh_measures(db, touched_days=("2026-11-25",), now=now)
    assert (_keys(db), _daily_days(db)) == ([], [])


def test_a_connection_that_is_already_in_a_transaction_is_a_value_error(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", "alpha", "2026-11-25")
    db.execute("BEGIN")
    with pytest.raises(ValueError, match="already in a transaction"):
        refresh_measures(db, touched_days=("2026-11-25",), now=NOW)
    db.rollback()
    assert (_keys(db), _daily_days(db)) == ([], [])


def test_a_database_that_is_busy_is_a_store_busy_and_nothing_is_written(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    conn = open_db(path)
    _add(conn, "a1", "alpha", "2026-11-25")
    conn.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(StoreBusy):
            refresh_measures(conn, touched_days=("2026-11-25",), now=NOW)
        holder.execute("ROLLBACK")
    assert (_keys(conn), _daily_days(conn)) == ([], [])
    assert refresh_measures(conn, touched_days=("2026-11-25",), now=NOW).windows == 4
    conn.close()


def test_a_row_with_an_empty_skill_key_does_not_stop_the_refresh(db: sqlite3.Connection) -> None:
    _add(db, "e1", "", "2026-11-26")
    _add(db, "a1", "alpha", "2026-11-26")
    summary = refresh_measures(db, touched_days=(), now=NOW)
    assert summary.windows == 4
    assert {key[2] for key in _keys(db)} == {"alpha"}


# --- the T5 data through the refresh -------------------------------------------------------------


def test_t5_through_the_refresh_equals_the_oracle_and_compute_measures(
    db: sqlite3.Connection,
) -> None:
    build_t5(db)
    summary = refresh_measures(db, touched_days=T5_DAYS, now=NOW)
    # alpha and beta x the `*` row and claude-code x 2 lengths; 7 (day, skill) pairs x 2 rows
    assert summary == RefreshSummary(windows=8, daily=14)
    for skill, oracle in (("alpha", ALPHA_EXPECTED), ("beta", BETA_EXPECTED)):
        stored = get_measures(db, skill, 28)
        assert stored is not None
        assert (stored.window_end, stored.agent, stored.team) == (WINDOW_END, "*", "*")
        for name, value in oracle.items():
            assert stored.data[name] == value, (skill, name)
        for agent in ("*", T5_AGENT):
            computed = compute_measures(db, skill, WINDOW_END, 28, agent=agent)
            expected = json.loads(json.dumps(computed.as_dict(), allow_nan=False))
            assert _measures(db, WINDOW_END, 28, skill, agent) == expected, (skill, agent)
    seven_alpha = get_measures(db, "alpha", 7)
    seven_beta = get_measures(db, "beta", 7)
    assert seven_alpha is not None and seven_beta is not None
    assert (seven_alpha.data["invocations"], seven_alpha.data["users"]) == (5, 2)
    assert (seven_beta.data["invocations"], seven_beta.data["users"]) == (4, 2)
