"""S05 pipeline M2, unit U20: an incremental rollup equals one full rebuild (late data).

The binding requirement of the rollup is that running it again and again as data trickles in ends
in the same `tel_invocation` table as ONE full rebuild of the same database. Every case here ends
with that comparison: the rows (all columns but `id` and `built_at`) of the incremental database
against the rows of `rollup(full=True)` on a byte copy of it (the sqlite3 backup API), run at the
same configured now.

Late data is written through the real store with a settable store clock, because the selection
reads `tel_batch.received_at`, which is the STORE clock. Every late batch is ingested at a time at
or after the `to_ts` of the previous run, and every case asserts `RollupSummary.sessions_built`, so
the selection is observable: a rollup that rebuilt every session on every run would pass the row
comparison and fail the counts. Expected times and counts are typed next to their case from the
rule (a batch received at or after `from_ts`, `last_event_at`, an unsealed row that differs from
its session row, the 14 day seal). The facts the cases lean on:

* a hook copy that wins the dedupe upsert (smaller `(ts, envelope_id)`) moves its `ts`,
  `batch_id` and `received_at` to the LATER batch, so only the received time shows the change;
* the store runs `upsert_session` for a duplicate record too, so a duplicate-only batch can raise
  `is_eval`, lower the team or agent name, or bring a better ranked user. It writes no event row,
  so only the mismatch arm of the selection (an unsealed invocation that differs from its session
  row) can see it, and a changed user key is carried by the alias the store writes (merge step);
* a sealed row (started before the horizon) is never rebuilt: `is_eval`, team and agent of a
  sealed row stay as built (the documented residual of decision D7), and only its user key moves,
  through the alias merge (decision D14).

No guard module is imported, nothing is mocked, and no file is written.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass, replace
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.inv_support import (
    PSEUDONYM_KEY,
    StoreClock,
    at,
    hook_event,
    ingest,
    make_store,
    read_invocations,
    t3_records,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry.invocations import HOOK_CHOSEN, HOOK_LOADED, HOOK_TYPED, DeriveConfig
from yakiire.telemetry.pipeline_types import DecodeResult, LogRecord
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.rollup import rollup
from yakiire.telemetry.store import TelemetryStore

SETTINGS = settings(max_examples=50, derandomize=True, deadline=None)
DAY_MS: Final[int] = 86_400_000
STEP_MS: Final[int] = 20 * 60 * 1000  # longer than the 15 minute slack of the selection
FIRST_STEP: Final[str] = "2026-11-26T12:00:00.000Z"
USER_1: Final[str] = "ur-1"
USER_2: Final[str] = "ur-2"


@dataclass(frozen=True, slots=True)
class _Era:
    """Three times: the first run, the late batch (store clock), the second run."""

    first: str
    batch: str
    second: str


# Rows at 2026-11-26T10:00 are inside the 14 day window of these runs (unsealed) ...
_UNSEALED: Final[_Era] = _Era(
    "2026-11-26T12:00:00Z", "2026-11-26T12:30:00.000Z", "2026-11-26T13:00:00Z"
)
# ... and 24 days before these (sealed: the horizon is 2026-12-06).
_SEALED: Final[_Era] = _Era(
    "2026-12-20T00:10:00Z", "2026-12-20T00:30:00.000Z", "2026-12-20T01:00:00Z"
)
ERAS = [pytest.param(_UNSEALED, id="unsealed"), pytest.param(_SEALED, id="sealed")]


def _raise_is_eval(record: LogRecord) -> LogRecord:
    return replace(record, is_eval=True)


def _set_team(record: LogRecord) -> LogRecord:
    return replace(record, team_key="team-a")


def _lower_agent(record: LogRecord) -> LogRecord:
    return replace(record, agent="aaa-agent")


COLUMN_CASES = [
    ("is_eval", _raise_is_eval),
    ("team_key", _set_team),
    ("agent", _lower_agent),
]


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = memory_db()
    yield db
    db.close()


def _cfg(now: str) -> DeriveConfig:
    return DeriveConfig(now=now)


def _store(conn: sqlite3.Connection) -> tuple[StoreClock, TelemetryStore]:
    clock = StoreClock()
    return clock, make_store(conn, clock=clock)


def _typed(
    session: str, prompt: str, offset_ms: int, envelope: str, skill: str = "alpha"
) -> LogRecord:
    return hook_event(
        HOOK_TYPED,
        session=session,
        ts=at(offset_ms),
        prompt=prompt,
        skill=skill,
        envelope_id=envelope,
    )


def _chosen(session: str, offset_ms: int, envelope: str) -> LogRecord:
    return hook_event(
        HOOK_CHOSEN,
        session=session,
        ts=at(offset_ms),
        prompt="P3",
        tool_use_id="T1",
        skill="alpha",
        envelope_id=envelope,
    )


def _loaded(session: str) -> LogRecord:
    return hook_event(
        HOOK_LOADED,
        session=session,
        ts=at(1500),
        prompt="P3",
        tool_use_id="T1",
        skill="alpha",
        envelope_id="env-loaded",
    )


def _ingest_candidates(
    store: TelemetryStore, records: list[LogRecord], candidates: tuple[tuple[int, str], ...]
) -> None:
    """Write `records` as one batch with the given `(rank, raw user)` candidates."""
    stamped = [replace(rec, user_candidates=candidates) for rec in records]
    result = DecodeResult(
        records=stamped,
        rejected={},
        ignored=0,
        attrs_dropped=0,
        unknown_events={},
        bytes_in=0,
    )
    store.ingest(result, channel="replay")


def _rows_of(conn: sqlite3.Connection, session_id: str) -> list[dict[str, object]]:
    return [row for row in read_invocations(conn) if row["session_id"] == session_id]


def _built_at(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT session_id, built_at FROM tel_invocation").fetchall()
    return {str(row[0]): str(row[1]) for row in rows}


def _session_columns(conn: sqlite3.Connection, session_id: str) -> dict[str, object]:
    row = conn.execute(
        "SELECT is_eval, team_key, agent FROM tel_session WHERE session_id = ?", (session_id,)
    ).fetchone()
    return {"is_eval": row[0], "team_key": row[1], "agent": row[2]}


def _events_in_batches_received_at(conn: sqlite3.Connection, received_at: str) -> int:
    row = conn.execute(
        "SELECT count(*) FROM tel_event e JOIN tel_batch b ON b.id = e.batch_id"
        " WHERE b.received_at = ?",
        (received_at,),
    ).fetchone()
    return int(row[0])


def _full_rebuild_rows(conn: sqlite3.Connection, now: str) -> list[dict[str, object]]:
    """The rows a full rebuild gives on a byte copy of `conn` (the backup API), run at `now`."""
    with closing(memory_db()) as copy:
        conn.backup(copy)
        summary = rollup(copy, since=None, cfg=_cfg(now), full=True)
        assert summary.status == "ok"
        return read_invocations(copy)


def _assert_converged(conn: sqlite3.Connection, now: str) -> None:
    assert read_invocations(conn) == _full_rebuild_rows(conn, now)


# --- (i) a replayed spool -----------------------------------------------------------------------


def test_a_day_old_spool_replayed_after_the_build_is_rebuilt(conn: sqlite3.Connection) -> None:
    clock, store = _store(conn)
    ingest(store, [_typed("S-main", "P1", 0, "env-main")])
    ingest(store, [_typed("S-other", "P1", 0, "env-other")])
    ingest(store, [_typed("S-quiet", "P1", 0, "env-quiet")])
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.first)).sessions_built == 3
    clock.set(_UNSEALED.batch)
    spool = [
        _typed("S-main", "P0", -DAY_MS, "env-spool-1", "beta"),
        _typed("S-main", "P0", -DAY_MS + 1000, "env-spool-2", "gamma"),
        _typed("S-other", "P0", -DAY_MS, "env-spool-3", "beta"),
    ]
    ingest(store, spool, channel="replay")
    second = rollup(conn, since=None, cfg=_cfg(_UNSEALED.second))
    assert second.from_ts == "2026-11-26T11:45:00.000Z"
    last_event = conn.execute("SELECT max(last_event_at) FROM tel_session").fetchone()[0]
    assert last_event < second.from_ts  # the replay is old by event time: only the batch is late
    assert second.sessions_built == 2
    assert {(row["session_id"], row["skill_key"]) for row in read_invocations(conn)} == {
        ("S-main", "alpha"),
        ("S-main", "beta"),
        ("S-main", "gamma"),
        ("S-other", "alpha"),
        ("S-other", "beta"),
        ("S-quiet", "alpha"),
    }
    assert _built_at(conn) == {
        "S-main": "2026-11-26T13:00:00.000Z",
        "S-other": "2026-11-26T13:00:00.000Z",
        "S-quiet": "2026-11-26T12:00:00.000Z",
    }
    _assert_converged(conn, _UNSEALED.second)


def test_a_rollup_with_nothing_new_builds_no_session_and_changes_no_row(
    conn: sqlite3.Connection,
) -> None:
    _, store = _store(conn)
    ingest(store, [_typed("S-1", "P1", 0, "env-1")])
    ingest(store, [_typed("S-2", "P1", 0, "env-2")])
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.first)).sessions_built == 2
    rows = read_invocations(conn)
    built = _built_at(conn)
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.second)).sessions_built == 0
    assert read_invocations(conn) == rows
    assert _built_at(conn) == built
    _assert_converged(conn, _UNSEALED.second)


# --- (ii) a hook copy that wins the upsert in a later batch -------------------------------------


def test_a_hook_copy_with_a_smaller_ts_in_a_later_batch_is_rebuilt(
    conn: sqlite3.Connection,
) -> None:
    clock, store = _store(conn)
    ingest(store, [_chosen("S-1", 600, "env-b"), _loaded("S-1")])
    ingest(store, [_typed("S-quiet", "P1", 0, "env-quiet")])
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.first)).sessions_built == 2
    [before] = _rows_of(conn, "S-1")
    assert (before["kind"], before["t0"]) == ("agent", at(600))
    clock.set(_UNSEALED.batch)
    ingest(store, [_chosen("S-1", 590, "env-a")])  # wins: smaller ts; moves ts and the batch
    moved = conn.execute(
        "SELECT e.ts, b.received_at FROM tel_event e JOIN tel_batch b ON b.id = e.batch_id"
        " WHERE e.dedupe_key = 't:skill.agent_chosen:T1'"
    ).fetchall()
    assert [(row[0], row[1]) for row in moved] == [(at(590), _UNSEALED.batch)]
    second = rollup(conn, since=None, cfg=_cfg(_UNSEALED.second))
    last_event = conn.execute(
        "SELECT last_event_at FROM tel_session WHERE session_id = 'S-1'"
    ).fetchone()[0]
    assert last_event == at(1500) < second.from_ts  # the time of the session did not move
    assert second.sessions_built == 1
    [after] = _rows_of(conn, "S-1")
    assert (after["kind"], after["t0"]) == ("agent", at(590))
    assert _built_at(conn) == {
        "S-1": "2026-11-26T13:00:00.000Z",
        "S-quiet": "2026-11-26T12:00:00.000Z",
    }
    _assert_converged(conn, _UNSEALED.second)


def test_a_hook_copy_that_loses_the_upsert_in_a_later_batch_changes_nothing(
    conn: sqlite3.Connection,
) -> None:
    clock, store = _store(conn)
    ingest(store, [_chosen("S-1", 590, "env-a"), _loaded("S-1")])
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.first)).sessions_built == 1
    rows = read_invocations(conn)
    clock.set(_UNSEALED.batch)
    ingest(store, [_chosen("S-1", 600, "env-b")])  # loses: larger ts; nothing moves
    assert _events_in_batches_received_at(conn, _UNSEALED.batch) == 0
    second = rollup(conn, since=None, cfg=_cfg(_UNSEALED.second))
    assert second.sessions_built == 0
    assert read_invocations(conn) == rows
    _assert_converged(conn, _UNSEALED.second)


# --- (iii) random interleavings -----------------------------------------------------------------

# Hook only sessions (a typed pair from two scopes, a hook copy pair that moves, a duplicate that
# raises is_eval for a second user) and the OTel timeline T3 of the shared support module; every
# record is one batch. The time of the Nth step is FIRST_STEP plus N steps of 20 minutes, so a
# batch is never inside the slack of an earlier run and the selection is exactly the late sessions.
_HOOK_POOL: Final[tuple[tuple[LogRecord, str], ...]] = (
    (_typed("S-H1", "P1", 0, "env-h1"), USER_1),
    (_typed("S-H1", "P1", 100, "env-h2"), USER_1),
    (_typed("S-H1", "P2", 60_000, "env-h3", "beta"), USER_1),
    (_chosen("S-H1", 600, "env-b"), USER_1),
    (_chosen("S-H1", 590, "env-a"), USER_1),
    (_loaded("S-H1"), USER_1),
    (_typed("S-H2", "P1", 30_000, "env-u1", "gamma"), USER_1),
    (replace(_typed("S-H2", "P1", 30_000, "env-u1", "gamma"), is_eval=True), USER_2),
)
POOL: Final[tuple[tuple[LogRecord, str], ...]] = _HOOK_POOL + tuple(
    (rec, USER_1) for rec in t3_records()
)


@SETTINGS
@given(steps=st.lists(st.one_of(st.none(), st.integers(0, len(POOL) - 1)), min_size=1, max_size=14))
def test_random_interleavings_of_ingests_and_rollups_equal_one_full_rebuild(
    steps: list[int | None],
) -> None:
    with closing(memory_db()) as conn:
        clock = StoreClock(FIRST_STEP)
        store = make_store(conn, clock=clock)
        moment = parse_utc(FIRST_STEP)
        known: set[str] = set()
        late: set[str] = set()
        has_run = False
        for step in steps:
            moment += STEP_MS
            now = format_utc_ms(moment)
            if step is None:
                summary = rollup(conn, since=None, cfg=_cfg(now))
                assert summary.sessions_built <= len(late if has_run else known)
                has_run = True
                late = set()
                continue
            clock.set(now)
            record, user = POOL[step]
            ingest(store, [record], user=user)
            known.add(record.session_id)
            late.add(record.session_id)
        moment += STEP_MS
        final = format_utc_ms(moment)
        rollup(conn, since=None, cfg=_cfg(final))
        assert read_invocations(conn) == _full_rebuild_rows(conn, final)


# --- (iv) a duplicate-only batch that changes the session row -----------------------------------


@pytest.mark.parametrize(("column", "change"), COLUMN_CASES)
def test_a_duplicate_only_batch_that_changes_the_session_rebuilds_an_unsealed_session(
    conn: sqlite3.Connection, column: str, change: Callable[[LogRecord], LogRecord]
) -> None:
    clock, store = _store(conn)
    original = _typed("S-1", "P1", 0, "env-1")
    ingest(store, [original])
    ingest(store, [_typed("S-2", "P1", 0, "env-2")])
    assert rollup(conn, since=None, cfg=_cfg(_UNSEALED.first)).sessions_built == 2
    before = _session_columns(conn, "S-1")
    clock.set(_UNSEALED.batch)
    ingest(store, [change(original)])
    assert _events_in_batches_received_at(conn, _UNSEALED.batch) == 0  # duplicate only
    after = _session_columns(conn, "S-1")
    assert after[column] != before[column]
    second = rollup(conn, since=None, cfg=_cfg(_UNSEALED.second))
    assert second.sessions_built == 1
    [row] = _rows_of(conn, "S-1")
    assert row[column] == after[column]
    assert _built_at(conn) == {
        "S-1": "2026-11-26T13:00:00.000Z",
        "S-2": "2026-11-26T12:00:00.000Z",
    }
    _assert_converged(conn, _UNSEALED.second)


@pytest.mark.parametrize(("column", "change"), COLUMN_CASES)
def test_a_duplicate_only_batch_that_changes_the_session_leaves_a_sealed_row_untouched(
    conn: sqlite3.Connection, column: str, change: Callable[[LogRecord], LogRecord]
) -> None:
    clock, store = _store(conn)
    original = _typed("S-1", "P1", 0, "env-1")
    ingest(store, [original])
    ingest(store, [_typed("S-2", "P1", 0, "env-2")])
    assert rollup(conn, since=None, cfg=_cfg(_SEALED.first)).sessions_built == 2
    [sealed] = _rows_of(conn, "S-1")
    built = _built_at(conn)
    clock.set(_SEALED.batch)
    ingest(store, [change(original)])
    assert _events_in_batches_received_at(conn, _SEALED.batch) == 0  # duplicate only
    after = _session_columns(conn, "S-1")
    assert after[column] != sealed[column]  # the session moved, the sealed row did not (D7)
    second = rollup(conn, since=None, cfg=_cfg(_SEALED.second))
    assert second.sessions_built == 0
    assert _rows_of(conn, "S-1") == [sealed]
    assert _built_at(conn) == built
    _assert_converged(conn, _SEALED.second)


@pytest.mark.parametrize("era", ERAS)
def test_a_duplicate_only_batch_with_a_better_ranked_user_is_carried_by_the_alias_merge(
    conn: sqlite3.Connection, era: _Era
) -> None:
    clock, store = _store(conn)
    low = pseudonymize(USER_1, PSEUDONYM_KEY)
    high = pseudonymize(USER_2, PSEUDONYM_KEY)
    original = _typed("S-1", "P1", 0, "env-1")
    _ingest_candidates(store, [original], ((3, USER_1),))
    _ingest_candidates(store, [_typed("S-2", "P1", 0, "env-2")], ((3, USER_1),))
    assert rollup(conn, since=None, cfg=_cfg(era.first)).sessions_built == 2
    assert {row["user_key"] for row in read_invocations(conn)} == {low}
    built = _built_at(conn)
    clock.set(era.batch)
    _ingest_candidates(store, [original], ((1, USER_2),))  # rank 1 beats rank 3
    assert _events_in_batches_received_at(conn, era.batch) == 0  # duplicate only
    second = rollup(conn, since=None, cfg=_cfg(era.second))
    # the alias the store wrote moves every row of the old key; no session needs a rebuild
    assert second.aliases_merged > 0
    assert second.sessions_built == 0
    assert {row["session_id"]: row["user_key"] for row in read_invocations(conn)} == {
        "S-1": high,
        "S-2": high,
    }
    assert _built_at(conn) == built
    _assert_converged(conn, era.second)


# --- (v) an alias between two rollups -----------------------------------------------------------


@pytest.mark.parametrize("era", ERAS)
def test_an_alias_that_arrives_between_two_rollups_converges(
    conn: sqlite3.Connection, era: _Era
) -> None:
    clock, store = _store(conn)
    old = pseudonymize(USER_1, PSEUDONYM_KEY)
    new = pseudonymize(USER_2, PSEUDONYM_KEY)
    ingest(store, [_typed("S-1", "P1", 0, "env-1")], user=USER_1)
    ingest(store, [_typed("S-3", "P1", 0, "env-3")], user=USER_1)
    assert rollup(conn, since=None, cfg=_cfg(era.first)).sessions_built == 2
    assert {row["user_key"] for row in read_invocations(conn)} == {old}
    built = _built_at(conn)
    clock.set(era.batch)
    # a new session that knows the person under both names: the better ranked name wins
    _ingest_candidates(store, [_typed("S-X", "P1", 0, "env-x")], ((1, USER_2), (2, USER_1)))
    aliases = conn.execute("SELECT alias_key, user_key FROM tel_user_alias").fetchall()
    assert [(row[0], row[1]) for row in aliases] == [(old, new)]
    second = rollup(conn, since=None, cfg=_cfg(era.second))
    assert second.aliases_merged > 0
    assert second.sessions_built == 1  # only S-X is late; S-1 and S-3 follow through the merge
    assert {row["session_id"]: row["user_key"] for row in read_invocations(conn)} == {
        "S-1": new,
        "S-3": new,
        "S-X": new,
    }
    assert _built_at(conn)["S-1"] == built["S-1"]
    assert _built_at(conn)["S-3"] == built["S-3"]
    _assert_converged(conn, era.second)
