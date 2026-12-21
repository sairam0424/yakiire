"""S05 pipeline M2, unit U21b: T9 (the seal and the retention) end to end with the real functions.

Every step goes through `rollup` and `prune`, the two public entries, on a store that is driven by
a settable store clock (`received_at` is the STORE clock, so the incremental selection is
observable). Nothing here removes a raw row by hand except the two controls, which prove that the
removal of a tool row really changes an unsealed row; every other raw row goes through `prune`.

The story (T3, then a late `gamma` of the same session), with the times typed from the rule:

* run 1 at 2026-11-26T10:10: T3 is built, `alpha` and `beta` are unsealed, windows are stored;
* part 1 at 2026-12-20 (24 days later): `prune` removes the Read, Skill and Bash tool rows and
  `rollup(full=True)` leaves `alpha` and `beta` identical to the snapshot of run 1, because their
  `t0` is before the horizon (now minus 14 days);
* part 2: `gamma` (2026-12-18T09:00, one Read row) is received at 2026-12-20T00:05 and the
  incremental rollup of 00:10 inserts it; its run starts 15 minutes before the end of the last ok
  run, and only the received time selects the session (its events are older);
* part 3 at 2027-03-10: `prune` removes the T3 rows (104 days, past the 90) and the Read row of
  `gamma` (82 days, past the 14), keeps the other two rows of `gamma` (past neither the 90),
  and `rollup(full=True)` keeps all three rows identical;
* part 4: a spool-replayed skill 40 days old is inserted once and no later full rollup, with or
  without its raw rows, changes it.

The prune-before-build case checks that the 3 day rule of the API requests waits for an ok run
that covered the batch. No guard module is imported, nothing is mocked, no process or socket is
used, and files live under `tmp_path`.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.telemetry.pipeline.inv_support import (
    MODEL,
    T3_EXPECTED,
    T3_SESSION,
    StoreClock,
    api_request_record,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
    t3_records,
)
from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.core.db import open_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry.inv_write import prune
from yakiire.telemetry.invocations import DeriveConfig
from yakiire.telemetry.measures import get_measures
from yakiire.telemetry.pipeline_types import LogRecord
from yakiire.telemetry.rollup import RollupSummary, rollup
from yakiire.telemetry.store import TelemetryStore

FIRST_NOW: Final[str] = "2026-11-26T10:10:00Z"  # the store clock of the T3 batch is FIXED_NOW
PART1_NOW: Final[str] = "2026-12-20T00:00:00Z"  # alpha and beta are 24 days old: sealed
GAMMA_TS: Final[str] = "2026-12-18T09:00:00.000Z"  # 2 days before part 1: unsealed
GAMMA_STORE_NOW: Final[str] = "2026-12-20T00:05:00.000Z"
PART2_NOW: Final[str] = "2026-12-20T00:10:00Z"
PART2_BUILT: Final[str] = "2026-12-20T00:10:00.000Z"
PART2_FROM: Final[str] = "2026-12-19T23:45:00.000Z"  # the end of the part 1 run minus 15 minutes
PART3_NOW: Final[str] = "2027-03-10T00:00:00Z"  # T3 is 104 days old, gamma 82
UNCOVERED_NOW: Final[str] = "2026-11-30T10:10:00Z"  # 4 days after the T3 batch, past the 3 day rule
OLD_SESSION: Final[str] = "S-OLD"
OLD_TS: Final[str] = "2026-10-17T10:00:00.000Z"  # 40 days before FIXED_NOW
DB_FILES: Final[tuple[str, ...]] = ("t.db", "t.db-wal", "t.db-shm")
ORACLE_COLUMNS: Final[tuple[str, ...]] = (
    "kind",
    "cost_decision_micros",
    "cost_window_micros",
    "cost_inv_micros",
    "ctx_abs_tokens",
    "ctx_added_tokens",
    "latency_ms",
    "load_ms",
    "error_count",
)
SKILL_ROWS = "SELECT * FROM tel_invocation WHERE session_id = ?"


@dataclass(frozen=True, slots=True)
class _Rig:
    """A database with a store over it and the store clock that stamps `received_at`."""

    conn: sqlite3.Connection
    store: TelemetryStore
    clock: StoreClock

    def add(self, records: Sequence[LogRecord], *, store_now: str | None = None) -> None:
        if store_now is not None:
            self.clock.set(store_now)
        ingest(self.store, records)

    def close(self) -> None:
        self.conn.close()


def _rig(*batches: Sequence[LogRecord], database: Path | str = ":memory:") -> _Rig:
    conn = open_db(database)
    clock = StoreClock()
    rig = _Rig(conn, make_store(conn, clock=clock), clock)
    for batch in batches:
        rig.add(batch)
    return rig


def _file_rig(path: Path, *batches: Sequence[LogRecord]) -> _Rig:
    """A rig over a real file, created under umask 0 so that the files start loose."""
    previous = os.umask(0)
    try:
        return _rig(*batches, database=path)
    finally:
        os.umask(previous)


def _rollup(conn: sqlite3.Connection, now: str, *, full: bool = False) -> RollupSummary:
    return rollup(conn, since=None, cfg=DeriveConfig(now=now), full=full)


def _sql(conn: sqlite3.Connection, sql: str) -> None:
    conn.execute(sql)
    conn.commit()
    assert not conn.in_transaction


def _by_skill(conn: sqlite3.Connection, session: str = T3_SESSION) -> dict[str, tuple[object, ...]]:
    rows = conn.execute(SKILL_ROWS, (session,)).fetchall()
    return {str(row["skill_key"]): tuple(row) for row in rows}


def _row(conn: sqlite3.Connection, skill: str, session: str = T3_SESSION) -> sqlite3.Row:
    found = conn.execute(SKILL_ROWS + " AND skill_key = ?", (session, skill)).fetchone()
    assert isinstance(found, sqlite3.Row)
    return found


def _tools(row: sqlite3.Row) -> object:
    text = row["tools_json"]
    assert isinstance(text, str)
    return json.loads(text)


def _count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])


def _check_oracle(conn: sqlite3.Connection) -> None:
    """The stored `alpha` and `beta` rows equal the T3 oracle (spec S05 section 6)."""
    stored = {str(row["skill_key"]): row for row in read_invocations(conn)}
    for skill, expected in T3_EXPECTED.items():
        for column in ORACLE_COLUMNS:
            assert stored[skill][column] == expected[column], (skill, column)
        tools = stored[skill]["tools_json"]
        assert isinstance(tools, str)
        assert json.loads(tools) == expected["tools"], skill


def _windows(conn: sqlite3.Connection, window_end: str) -> set[tuple[str, int]]:
    rows = conn.execute(
        "SELECT skill_key, window_days FROM tel_measure_window"
        " WHERE window_end = ? AND agent = '*' AND team = '*'",
        (window_end,),
    ).fetchall()
    return {(str(row[0]), int(row[1])) for row in rows}


def _gamma_records() -> list[LogRecord]:
    """`gamma`, typed in the session of T3, with one Read row two seconds later (prompt P3)."""
    read_ts = format_utc_ms(parse_utc(GAMMA_TS) + 2000)
    return [
        otel_event(
            "skill_activated",
            ts=GAMMA_TS,
            session=T3_SESSION,
            prompt="P3",
            skill="gamma",
            invocation_trigger="user-slash",
        ),
        hook_event(
            "skill.user_typed",
            session=T3_SESSION,
            ts=GAMMA_TS,
            prompt="P3",
            skill="gamma",
            envelope_id="env-gamma-typed",
            expansion_type="slash_command",
        ),
        otel_event(
            "tool_result",
            ts=read_ts,
            session=T3_SESSION,
            prompt="P3",
            tool_use_id="T-gamma-read",
            tool_name="Read",
            success=True,
        ),
    ]


def _typed_pair(session: str, prompt: str, skill: str, ts: str, envelope: str) -> list[LogRecord]:
    return [
        otel_event(
            "skill_activated",
            ts=ts,
            session=session,
            prompt=prompt,
            skill=skill,
            invocation_trigger="user-slash",
        ),
        hook_event(
            "skill.user_typed",
            session=session,
            ts=ts,
            prompt=prompt,
            skill=skill,
            envelope_id=envelope,
            expansion_type="slash_command",
        ),
    ]


def _old_records() -> list[LogRecord]:
    """A spool-replayed session: one typed skill, one request and one Read, 40 days old."""
    return [
        *_typed_pair(OLD_SESSION, "P-OLD", "old-skill", OLD_TS, "env-old-typed"),
        api_request_record(
            "R-OLD",
            ts="2026-10-17T10:00:01.000Z",
            cost_micros=10,
            input_tokens=5,
            cache_read=100,
            cache_creation=0,
            model=MODEL,
            prompt="P-OLD",
            session=OLD_SESSION,
        ),
        otel_event(
            "tool_result",
            ts="2026-10-17T10:00:02.000Z",
            session=OLD_SESSION,
            prompt="P-OLD",
            tool_use_id="T-old-read",
            tool_name="Read",
            success=True,
        ),
    ]


def _part_1(rig: _Rig) -> None:
    """Run 1 of T3, then the prune and the full rollup of part 1."""
    _rollup(rig.conn, FIRST_NOW)
    prune(rig.conn, now=PART1_NOW)
    _rollup(rig.conn, PART1_NOW, full=True)


def _tightens(directory: Path, action: Callable[[], object]) -> None:
    """The three files are loosened (and seen loose), then `action` runs and leaves them 0600."""
    for name in DB_FILES:
        assert (directory / name).exists(), name
        os.chmod(directory / name, 0o666)
        assert stat.S_IMODE((directory / name).stat().st_mode) & 0o077, name  # test has teeth
    action()
    for name in DB_FILES:
        assert stat.S_IMODE((directory / name).stat().st_mode) == 0o600, name


# Run 1: the build and the windows.


def test_run_1_builds_the_t3_oracle_and_stores_the_measure_windows() -> None:
    with closing(_rig(t3_records())) as rig:
        summary = _rollup(rig.conn, FIRST_NOW)
        _check_oracle(rig.conn)
        assert summary.sessions_built == 1
        assert _windows(rig.conn, "2026-11-26") == {
            ("alpha", 28),
            ("alpha", 7),
            ("beta", 28),
            ("beta", 7),
        }
        stored = get_measures(rig.conn, "alpha")
    assert stored is not None
    assert (stored.skill_key, stored.window_end, stored.window_days) == ("alpha", "2026-11-26", 28)


def test_control_removing_the_tool_rows_changes_unsealed_rows_on_a_full_rollup() -> None:
    with closing(_rig(t3_records())) as rig:
        _rollup(rig.conn, FIRST_NOW)
        assert _tools(_row(rig.conn, "alpha")) == {"Read": 1}
        assert _row(rig.conn, "beta")["error_count"] == 1
        _sql(rig.conn, "DELETE FROM tel_event WHERE event_name = 'tool_result'")
        _rollup(rig.conn, FIRST_NOW, full=True)  # same now: nothing is sealed
        assert _tools(_row(rig.conn, "alpha")) == {}
        assert _row(rig.conn, "beta")["error_count"] == 0
        assert _row(rig.conn, "beta")["load_ms"] is None


# Part 1.


def test_part_1_prune_removes_the_tool_rows_and_a_full_rollup_keeps_alpha_and_beta() -> None:
    with closing(_rig(t3_records())) as rig:
        _rollup(rig.conn, FIRST_NOW)
        before = _by_skill(rig.conn)
        summary = prune(rig.conn, now=PART1_NOW)
        assert (summary.events_tool, summary.events_other, summary.api_requests) == (3, 0, 0)
        assert (summary.batches, summary.invocations) == (0, 0)
        assert _count(rig.conn, "tel_event") == 4  # the four skill events of T3 stay
        remaining = rig.conn.execute("SELECT 1 FROM tel_event WHERE event_name = 'tool_result'")
        assert remaining.fetchall() == []
        rebuilt = _rollup(rig.conn, PART1_NOW, full=True)
        assert rebuilt.sessions_built == 1
        assert _by_skill(rig.conn) == before  # id, built_at and every column
        _check_oracle(rig.conn)  # tools, errors, load time and costs as in run 1


def test_part_1_the_windows_follow_the_run_date_and_the_old_windows_stay() -> None:
    with closing(_rig(t3_records())) as rig:
        _part_1(rig)
        assert _windows(rig.conn, "2026-11-26") != set()
        assert _windows(rig.conn, "2026-12-20") == {
            ("alpha", 28),
            ("alpha", 7),
            ("beta", 28),
            ("beta", 7),
        }
        latest = get_measures(rig.conn, "alpha")
    assert latest is not None
    assert latest.window_end == "2026-12-20"


# Part 2.


def test_part_2_the_incremental_rollup_inserts_gamma_and_alpha_and_beta_stay() -> None:
    with closing(_rig(t3_records())) as rig:
        _part_1(rig)
        before = _by_skill(rig.conn)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        summary = _rollup(rig.conn, PART2_NOW)
        after = _by_skill(rig.conn)
        gamma = _row(rig.conn, "gamma")
        assert (gamma["t0"], gamma["kind"], gamma["built_at"]) == (GAMMA_TS, "user", PART2_BUILT)
        assert is_ulid(gamma["id"])
        assert _tools(gamma) == {"Read": 1}
        assert gamma["error_count"] == 0
    assert summary.from_ts == PART2_FROM  # gamma's events are older: only received_at selects it
    assert summary.sessions_built == 1
    assert set(after) == {"alpha", "beta", "gamma"}
    assert after["alpha"] == before["alpha"]
    assert after["beta"] == before["beta"]


def test_control_gamma_is_unsealed_at_part_2_and_follows_its_tool_rows() -> None:
    with closing(_rig(t3_records())) as rig:
        _part_1(rig)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        _rollup(rig.conn, PART2_NOW)
        before = _by_skill(rig.conn)
        _sql(rig.conn, "DELETE FROM tel_event WHERE event_name = 'tool_result'")
        _rollup(rig.conn, PART2_NOW, full=True)  # gamma is 2 days old: rebuilt from what is left
        after = _by_skill(rig.conn)
        assert _tools(_row(rig.conn, "gamma")) == {}
    assert after["alpha"] == before["alpha"]
    assert after["beta"] == before["beta"]


# Part 3.


def test_part_3_prune_removes_the_raw_rows_and_a_full_rollup_keeps_three_rows() -> None:
    with closing(_rig(t3_records())) as rig:
        _part_1(rig)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        _rollup(rig.conn, PART2_NOW)
        before = _by_skill(rig.conn)
        assert set(before) == {"alpha", "beta", "gamma"}
        summary = prune(rig.conn, now=PART3_NOW)
        assert summary.events_tool == 1  # gamma's Read row, 82 days old: past the 14
        assert summary.events_other == 4  # the four skill events of T3, 104 days old
        assert summary.api_requests == 5  # R1 to R5, past the 90
        assert summary.batches == 1  # the T3 batch; the batch of gamma still holds two events
        assert summary.invocations == 0  # every row is far inside the 400 days
        kept = rig.conn.execute("SELECT event_name, ts FROM tel_event").fetchall()
        assert {tuple(row) for row in kept} == {
            ("skill_activated", GAMMA_TS),
            ("skill.user_typed", GAMMA_TS),
        }
        assert _count(rig.conn, "tel_api_request") == 0
        assert _count(rig.conn, "tel_batch") == 1
        rebuilt = _rollup(rig.conn, PART3_NOW, full=True)
        assert rebuilt.sessions_built == 1
        assert _by_skill(rig.conn) == before  # three rows, every column unchanged
        assert _tools(_row(rig.conn, "gamma")) == {"Read": 1}  # sealed: the Read row is not needed
        latest = get_measures(rig.conn, "alpha")
    assert latest is not None
    assert latest.window_end == "2027-03-10"  # alpha has a stored window, so it is refreshed


# Part 4.


def test_part_4_a_spool_replayed_invocation_is_inserted_once_and_never_changed() -> None:
    with closing(_rig(_old_records())) as rig:
        summary = _rollup(rig.conn, FIRST_NOW)
        assert summary.sessions_built == 1
        first = _by_skill(rig.conn, OLD_SESSION)
        assert set(first) == {"old-skill"}
        old = _row(rig.conn, "old-skill", OLD_SESSION)
        assert old["t0"] == OLD_TS
        assert _tools(old) == {"Read": 1}
        assert prune(rig.conn, now=FIRST_NOW).events_tool == 1  # the Read row is 40 days old
        _rollup(rig.conn, FIRST_NOW, full=True)
        assert _by_skill(rig.conn, OLD_SESSION) == first  # same id, same tools: never rewritten
        pruned = prune(rig.conn, now=PART3_NOW)
        assert (pruned.events_other, pruned.api_requests, pruned.batches) == (2, 1, 1)
        _rollup(rig.conn, PART3_NOW, full=True)
        assert _by_skill(rig.conn, OLD_SESSION) == first
        assert _count(rig.conn, "tel_invocation") == 1


# The 3 day rule of the API requests waits for a run that covered the batch.


def test_prune_before_the_first_rollup_keeps_the_requests_that_the_build_needs() -> None:
    with closing(_rig(t3_records())) as rig:
        summary = prune(rig.conn, now=UNCOVERED_NOW)  # the batch is 4 days old, no run saw it
        assert (summary.api_requests, summary.events_tool, summary.batches) == (0, 0, 0)
        assert _count(rig.conn, "tel_api_request") == 5
        _rollup(rig.conn, UNCOVERED_NOW)
        _check_oracle(rig.conn)  # the costs and the context come from those five requests


# Real files.


def test_the_whole_story_on_a_real_file_keeps_db_wal_and_shm_at_0600(tmp_path: Path) -> None:
    with closing(_file_rig(tmp_path / "t.db", t3_records())) as rig:
        _tightens(tmp_path, lambda: _rollup(rig.conn, FIRST_NOW))
        before = _by_skill(rig.conn)
        _tightens(tmp_path, lambda: prune(rig.conn, now=PART1_NOW))
        _tightens(tmp_path, lambda: _rollup(rig.conn, PART1_NOW, full=True))
        assert _by_skill(rig.conn) == before
        _tightens(tmp_path, lambda: rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW))
        _tightens(tmp_path, lambda: _rollup(rig.conn, PART2_NOW))
        assert set(_by_skill(rig.conn)) == {"alpha", "beta", "gamma"}
        three = _by_skill(rig.conn)
        _tightens(tmp_path, lambda: prune(rig.conn, now=PART3_NOW))
        _tightens(tmp_path, lambda: _rollup(rig.conn, PART3_NOW, full=True))
        assert _by_skill(rig.conn) == three
        assert not rig.conn.in_transaction
        with closing(sqlite3.connect(tmp_path / "t.db")) as reader:
            found = reader.execute("SELECT skill_key FROM tel_invocation ORDER BY t0").fetchall()
        assert [row[0] for row in found] == ["alpha", "beta", "gamma"]  # committed, not pending
