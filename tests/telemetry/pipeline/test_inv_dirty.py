"""S05 pipeline M2, unit U04: `dirty_sessions`, the sessions a rollup has to rebuild.

Every expected list is typed by hand from the rule (a batch received at or after `since`,
`last_event_at`, an unsealed invocation that disagrees with its session row). Rows are written
with plain SQL so a test states exactly the data the query reads; only the moved-hook-copy case
goes through the real store, because the upsert that moves the row is the point of that case. No
guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_support import StoreClock, at, hook_event, ingest, make_store
from tests.telemetry.pipeline.store_support import (
    add_batch,
    insert_api_request_sql,
    insert_event_sql,
    memory_db,
)
from yakiire.telemetry.invocations import DeriveConfig, dirty_sessions

NOW = "2026-11-26T10:00:00.000Z"
HORIZON = "2026-11-12T10:00:00.000Z"  # NOW minus the 14 days of the seal
BEFORE_HORIZON = "2026-11-12T09:59:59.999Z"
SINCE = "2026-11-26T09:00:00.000Z"
BEFORE_SINCE = "2026-11-26T08:59:59.999Z"
EARLY = "2026-11-25T00:00:00.000Z"
LATE = "2026-11-26T09:30:00.000Z"
OLD = "2026-11-20T08:00:00.000Z"  # an old row time that is still unsealed (after HORIZON)
SEALED = "2026-11-01T08:00:00.000Z"
DAY_MS = 86_400_000
CFG = DeriveConfig(now=NOW)


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    add_batch(conn, "b-early", received_at=EARLY)
    add_batch(conn, "b-before", received_at=BEFORE_SINCE)
    add_batch(conn, "b-edge", received_at=SINCE)
    add_batch(conn, "b-late", received_at=LATE)
    conn.commit()
    try:
        yield conn
    finally:
        conn.close()


def _session(
    conn: sqlite3.Connection,
    session_id: str = "S1",
    *,
    started: str = OLD,
    last: str = OLD,
    user_key: str | None = "u_1",
    team_key: str | None = None,
    agent: str = "claude-code",
    is_eval: int = 0,
) -> None:
    conn.execute(
        "INSERT INTO tel_session (id, session_id, user_key, team_key, agent, started_at,"
        " last_event_at, is_eval, has_hook, has_otel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0)",
        (f"ses-{session_id}", session_id, user_key, team_key, agent, started, last, is_eval),
    )


def _event(conn: sqlite3.Connection, session_id: str, batch: str) -> None:
    insert_event_sql(
        conn, dedupe_key=f"k-{session_id}-{batch}", ts=OLD, session_id=session_id, batch_id=batch
    )


def _request(conn: sqlite3.Connection, session_id: str, batch: str) -> None:
    insert_api_request_sql(
        conn, request_key=f"r-{session_id}-{batch}", ts=OLD, session_id=session_id, batch_id=batch
    )


def _invocation(
    conn: sqlite3.Connection,
    session_id: str = "S1",
    *,
    key: str = "inv-1",
    t0: str = OLD,
    user_key: str | None = "u_1",
    team_key: str | None = None,
    agent: str = "claude-code",
    is_eval: int = 0,
) -> None:
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, user_key, team_key, agent, skill_key,"
        " kind, t0, t1, day, is_eval, quality, built_at)"
        " VALUES (?, ?, ?, ?, ?, ?, 'alpha', 'user', ?, ?, ?, ?, 'hook_only', ?)",
        (f"id-{key}", key, session_id, user_key, team_key, agent, t0, t0, t0[:10], is_eval, NOW),
    )


# --- (a) rows that came in a batch received at or after `since` -----------------------------------


def test_none_returns_every_session_ordered_by_start_then_id(db: sqlite3.Connection) -> None:
    _session(db, "S2", started="2026-11-20T08:00:00.000Z")
    _session(db, "S9", started="2026-11-19T08:00:00.000Z")
    _session(db, "S1", started="2026-11-20T08:00:00.000Z")
    db.commit()
    assert dirty_sessions(db, None, CFG) == ["S9", "S1", "S2"]


def test_batch_received_exactly_at_since_is_dirty(db: sqlite3.Connection) -> None:
    _session(db)
    _event(db, "S1", "b-edge")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_batch_received_one_millisecond_before_since_is_not_dirty(db: sqlite3.Connection) -> None:
    _session(db)
    _event(db, "S1", "b-before")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == []


def test_late_batch_of_an_old_session_is_dirty(db: sqlite3.Connection) -> None:
    _session(db, "S1")
    _session(db, "S2")
    _event(db, "S1", "b-late")
    _event(db, "S2", "b-early")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_batch_with_api_requests_only_is_dirty(db: sqlite3.Connection) -> None:
    _session(db)
    _request(db, "S1", "b-late")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_hook_copy_moved_to_a_later_batch_by_the_upsert_is_dirty(db: sqlite3.Connection) -> None:
    clock = StoreClock("2026-11-26T08:00:00.000Z")
    store = make_store(db, clock=clock)
    first = hook_event(
        "skill.loaded",
        session="S9",
        ts=at(5000 - DAY_MS),
        prompt="P1",
        tool_use_id="T1",
        skill="alpha",
        envelope_id="env-b",
    )
    ingest(store, [first])
    clock.set(LATE)
    winner = hook_event(
        "skill.loaded",
        session="S9",
        ts=at(-DAY_MS),
        prompt="P1",
        tool_use_id="T1",
        skill="alpha",
        envelope_id="env-a",
    )
    ingest(store, [winner])
    moved = db.execute(
        "SELECT b.received_at FROM tel_event e JOIN tel_batch b ON b.id = e.batch_id"
        " WHERE e.session_id = 'S9'"
    ).fetchall()
    assert [row[0] for row in moved] == [LATE]
    assert dirty_sessions(db, SINCE, CFG) == ["S9"]
    assert dirty_sessions(db, "2026-11-26T09:30:00.001Z", CFG) == []


# --- (a2) `last_event_at` ------------------------------------------------------------------------


def test_last_event_at_exactly_at_since_is_dirty_one_millisecond_earlier_is_not(
    db: sqlite3.Connection,
) -> None:
    _session(db, "S1", last=SINCE)
    _session(db, "S2", last=BEFORE_SINCE)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_since_without_milliseconds_behaves_like_the_same_value_with_dot_000(
    db: sqlite3.Connection,
) -> None:
    _session(db, "S1", last="2026-11-26T09:00:00.500Z")
    _session(db, "S2")
    _session(db, "S3")
    _event(db, "S3", "b-late")
    db.commit()
    plain = dirty_sessions(db, "2026-11-26T09:00:00Z", CFG)
    assert plain == ["S1", "S3"]
    assert plain == dirty_sessions(db, "2026-11-26T09:00:00.000Z", CFG)


def test_batch_received_inside_the_second_of_a_millisecond_free_since_is_dirty(
    db: sqlite3.Connection,
) -> None:
    add_batch(db, "b-half", received_at="2026-11-26T09:00:00.250Z")
    _session(db)
    _event(db, "S1", "b-half")
    db.commit()
    assert dirty_sessions(db, "2026-11-26T09:00:00Z", CFG) == ["S1"]


def test_since_that_is_not_a_timestamp_is_a_value_error(db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError):
        dirty_sessions(db, "yesterday", CFG)


# --- (b) an unsealed invocation that differs from its session row ---------------------------------


@pytest.mark.parametrize(
    "changes",
    [{"user_key": "u_2"}, {"team_key": "t_9"}, {"agent": "other-agent"}, {"is_eval": 1}],
    ids=["user_key", "team_key", "agent", "is_eval"],
)
def test_unsealed_invocation_that_differs_from_its_session_row_is_dirty(
    db: sqlite3.Connection, changes: dict[str, Any]
) -> None:
    _session(db)
    _invocation(db, **changes)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_session_row_raised_to_eval_after_the_build_is_dirty(db: sqlite3.Connection) -> None:
    _session(db)
    _invocation(db)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == []
    db.execute("UPDATE tel_session SET is_eval = 1 WHERE session_id = 'S1'")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_null_on_one_side_only_is_a_difference_and_null_on_both_is_not(
    db: sqlite3.Connection,
) -> None:
    _session(db, "S1", team_key="t_9")
    _invocation(db, "S1", key="inv-1")
    _session(db, "S2", team_key=None, user_key=None)
    _invocation(db, "S2", key="inv-2", user_key=None, team_key=None)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_matching_unsealed_invocation_does_not_make_a_session_dirty(db: sqlite3.Connection) -> None:
    _session(db, team_key="t_1", is_eval=1)
    _invocation(db, team_key="t_1", is_eval=1)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == []


def test_sealed_invocation_that_differs_never_makes_a_session_dirty(db: sqlite3.Connection) -> None:
    _session(db)
    _invocation(db, t0=SEALED, user_key="u_2", is_eval=1)
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == []


@pytest.mark.parametrize(("t0", "expected"), [(HORIZON, ["S1"]), (BEFORE_HORIZON, [])])
def test_row_starting_exactly_at_the_horizon_is_unsealed(
    db: sqlite3.Connection, t0: str, expected: list[str]
) -> None:
    assert CFG.horizon == HORIZON
    _session(db)
    _invocation(db, t0=t0, user_key="u_2")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == expected


# --- the result as a whole -----------------------------------------------------------------------


def test_session_that_meets_every_condition_is_listed_once(db: sqlite3.Connection) -> None:
    _session(db, last=LATE)
    _event(db, "S1", "b-late")
    _request(db, "S1", "b-edge")
    _invocation(db, key="inv-1", user_key="u_2")
    _invocation(db, key="inv-2", agent="other-agent")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


def test_rows_of_a_session_without_a_session_row_are_dropped(db: sqlite3.Connection) -> None:
    _session(db, "S1")
    _event(db, "GHOST", "b-late")
    _request(db, "GHOST", "b-late")
    _event(db, "S1", "b-late")
    db.commit()
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]


@pytest.mark.parametrize("order", [("S1", "S2", "S3"), ("S3", "S2", "S1"), ("S2", "S3", "S1")])
def test_equal_start_times_are_ordered_by_session_id_whatever_the_insertion_order(
    db: sqlite3.Connection, order: tuple[str, ...]
) -> None:
    for session_id in order:
        _session(db, session_id)
    db.commit()
    assert dirty_sessions(db, None, CFG) == ["S1", "S2", "S3"]


def test_selection_writes_nothing_and_opens_no_transaction(db: sqlite3.Connection) -> None:
    _session(db)
    _event(db, "S1", "b-late")
    _invocation(db, user_key="u_2")
    db.commit()
    changes = db.total_changes
    assert dirty_sessions(db, SINCE, CFG) == ["S1"]
    assert dirty_sessions(db, None, CFG) == ["S1"]
    assert db.total_changes == changes
    assert not db.in_transaction


# --- the selection scales with the rows, not with sessions times invocations ----------------------

SCALE_SESSIONS = 2000
PROGRESS_EVERY = 1000  # SQLite VM instructions between two progress callbacks
INSTRUCTIONS_PER_ROW = 500  # a linear scan stays well below this; a rescan per session does not
ODD_SESSION = "S00007"


def _bulk(conn: sqlite3.Connection, sessions: int) -> int:
    """`sessions` sessions with two matching unsealed invocations each; returns the row count.

    Nothing here is dirty, which is the case every arm of the selection has to rule out.
    """
    ids = [f"S{number:05d}" for number in range(sessions)]
    conn.executemany(
        "INSERT INTO tel_session (id, session_id, user_key, team_key, agent, started_at,"
        " last_event_at, is_eval, has_hook, has_otel)"
        " VALUES (?, ?, 'u_1', NULL, 'claude-code', ?, ?, 0, 1, 0)",
        [(f"ses-{sid}", sid, OLD, OLD) for sid in ids],
    )
    conn.executemany(
        "INSERT INTO tel_invocation (id, inv_key, session_id, user_key, team_key, agent, skill_key,"
        " kind, t0, t1, day, is_eval, quality, built_at)"
        " VALUES (?, ?, ?, 'u_1', NULL, 'claude-code', 'alpha', 'user', ?, ?, ?, 0,"
        " 'hook_only', ?)",
        [
            (f"id-{sid}-{k}", f"inv-{sid}-{k}", sid, OLD, OLD, OLD[:10], NOW)
            for sid in ids
            for k in (1, 2)
        ],
    )
    conn.commit()
    return len(ids) * 3


def test_selection_work_grows_with_the_rows_not_with_their_product(db: sqlite3.Connection) -> None:
    rows = _bulk(db, SCALE_SESSIONS)
    db.execute("UPDATE tel_invocation SET is_eval = 1 WHERE inv_key = ?", (f"inv-{ODD_SESSION}-1",))
    db.commit()
    cap = rows * INSTRUCTIONS_PER_ROW // PROGRESS_EVERY
    steps = 0

    def tick() -> int:
        nonlocal steps
        steps += 1
        return 1 if steps > cap else 0  # a nonzero answer interrupts the statement

    found: list[str] = []
    db.set_progress_handler(tick, PROGRESS_EVERY)
    try:
        found = dirty_sessions(db, SINCE, CFG)
    except sqlite3.OperationalError:
        if steps <= cap:
            raise
    finally:
        db.set_progress_handler(None, 0)
    assert steps <= cap, f"{rows} rows needed over {cap} steps of {PROGRESS_EVERY} instructions"
    assert found == [ODD_SESSION]


def test_no_arm_of_the_selection_is_a_correlated_sub_select(db: sqlite3.Connection) -> None:
    _session(db)
    _invocation(db)
    db.commit()
    executed: list[str] = []
    db.set_trace_callback(executed.append)
    try:
        dirty_sessions(db, SINCE, CFG)
    finally:
        db.set_trace_callback(None)
    statements = [text for text in executed if "tel_invocation" in text]
    assert len(statements) == 1
    plan = [str(row[3]) for row in db.execute("EXPLAIN QUERY PLAN " + statements[0])]
    assert plan
    assert [line for line in plan if "CORRELATED" in line] == []
