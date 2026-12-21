"""S05 pipeline M2, unit U09b: `build_invocations` (stages A to C) and sealing at build level (T9).

Every expected value is typed from the rule of the unit (spec 5.4 steps 10 to 12, T3, T6(i), T9) or
taken from the oracle `T3_EXPECTED`; none is read back from the code under test. The raw rows that
the real prune would delete (M2-U21a) are removed here with plain SQL that commits, so a pipeline
function always starts outside a transaction. The fault injections wrap the real writer: they call
it, so the delete and the inserts really happen, and then raise, which proves the rollback; they
never replace what the code under test does. No guard module is imported, nothing is mocked, and
no process, socket or paid model is used.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import pytest

from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    MODEL,
    T3_EXPECTED,
    T3_SESSION,
    StoreClock,
    api_request_record,
    at,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
    t3_records,
)
from yakiire.core.db import open_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry import inv_write
from yakiire.telemetry.inv_write import (
    WriteSummary,
    assign_keys,
    build_invocations,
    inv_key,
    transaction,
    write_invocations,
)
from yakiire.telemetry.invocations import SKILLS_PER_USER_DAY, DeriveConfig, Invocation
from yakiire.telemetry.pipeline_types import LogRecord, StoreBusy
from yakiire.telemetry.store import TelemetryStore

CFG = DeriveConfig(now=FIXED_NOW)  # 2026-11-26T10:10:00.000Z: the T3 rows are unsealed
HORIZON = "2026-11-12T10:10:00.000Z"  # FIXED_NOW minus the 14 days of the seal
NOW_23_DAYS = "2026-12-20T00:00:00Z"  # without milliseconds on purpose: alpha and beta are 23 d old
BUILT_23_DAYS = "2026-12-20T00:00:00.000Z"
NOW_MARCH = "2027-03-10T00:00:00Z"
NOW_30_DAYS_LATER = "2026-12-26T10:10:00Z"
GAMMA_TS = "2026-12-18T09:00:00.000Z"  # unsealed at NOW_23_DAYS, sealed at NOW_MARCH
GAMMA_STORE_NOW = "2026-12-18T09:05:00.000Z"
OLD_SESSION = "S-OLD"
OLD_TS = "2026-10-17T10:00:00.000Z"  # 40 days before FIXED_NOW
EDGE_SESSION = "S-EDGE"
TWO_SESSION = "S-TWO"
BEFORE_HORIZON = "2026-11-12T10:09:59.999Z"
MANY_SESSION = "S-MANY"
MANY_COUNT = SKILLS_PER_USER_DAY + 2
TOOL_COLUMNS = ("tools_json", "error_count", "load_ms")
COST_COLUMNS = (
    "cost_decision_micros",
    "cost_window_micros",
    "cost_inv_micros",
)
ORACLE_COLUMNS = ("kind", *COST_COLUMNS, "ctx_abs_tokens", "ctx_added_tokens", "latency_ms")


def _cfg(now: str) -> DeriveConfig:
    return DeriveConfig(now=now)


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


def _sql(conn: sqlite3.Connection, sql: str, params: Sequence[object] = ()) -> None:
    """Plain SQL that commits at once, so the next pipeline call starts outside a transaction."""
    conn.execute(sql, params)
    conn.commit()
    assert not conn.in_transaction


def _delete_tool_rows(conn: sqlite3.Connection) -> None:
    _sql(conn, "DELETE FROM tel_event WHERE event_name = 'tool_result'")


def _delete_raw_rows(conn: sqlite3.Connection) -> None:
    _sql(conn, "DELETE FROM tel_event")
    _sql(conn, "DELETE FROM tel_api_request")


def _snapshot(
    conn: sqlite3.Connection, session: str | None = None
) -> dict[str, tuple[object, ...]]:
    """Every stored row of the session (all rows when None), id and built_at included."""
    rows = conn.execute(
        "SELECT * FROM tel_invocation WHERE ?1 IS NULL OR session_id = ?1"
        " ORDER BY session_id, skill_key, inv_key",
        (session,),
    ).fetchall()
    return {f"{row['session_id']}/{row['skill_key']}/{row['inv_key']}": tuple(row) for row in rows}


def _by_skill(conn: sqlite3.Connection, session: str = T3_SESSION) -> dict[str, tuple[object, ...]]:
    rows = conn.execute("SELECT * FROM tel_invocation WHERE session_id = ?", (session,)).fetchall()
    return {str(row["skill_key"]): tuple(row) for row in rows}


def _row(conn: sqlite3.Connection, skill: str, session: str = T3_SESSION) -> sqlite3.Row:
    found = conn.execute(
        "SELECT * FROM tel_invocation WHERE session_id = ? AND skill_key = ?", (session, skill)
    ).fetchone()
    assert isinstance(found, sqlite3.Row)
    return found


def _tools(row: sqlite3.Row) -> object:
    text = row["tools_json"]
    assert isinstance(text, str)
    return json.loads(text)


def _count(conn: sqlite3.Connection, session: str | None = None) -> int:
    row = conn.execute(
        "SELECT count(*) FROM tel_invocation WHERE ?1 IS NULL OR session_id = ?1", (session,)
    ).fetchone()
    return int(row[0])


def _check_oracle(rows: Sequence[dict[str, object]]) -> None:
    by_skill = {str(row["skill_key"]): row for row in rows}
    assert set(by_skill) == set(T3_EXPECTED)
    for skill, expected in T3_EXPECTED.items():
        stored = by_skill[skill]
        for column in (*ORACLE_COLUMNS, "load_ms", "error_count"):
            assert stored[column] == expected[column], (skill, column)
        tools = stored["tools_json"]
        assert isinstance(tools, str)
        assert json.loads(tools) == expected["tools"], skill


def _gamma_records() -> list[LogRecord]:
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
    ]


def _typed_pair(session: str, prompt: str, skill: str, ts: str, envelope: str) -> list[LogRecord]:
    """An OTel `skill_activated` row and its hook `skill.user_typed` row at the same instant."""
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


def _edge_records() -> list[LogRecord]:
    return [
        *_typed_pair(EDGE_SESSION, "P-AT", "at-horizon", HORIZON, "env-at"),
        *_typed_pair(EDGE_SESSION, "P-BEFORE", "before-horizon", BEFORE_HORIZON, "env-before"),
    ]


def _two_records() -> list[LogRecord]:
    """A second session of two typed skills; it has no tool use ids, which are global store keys."""
    return [
        *_typed_pair(TWO_SESSION, "P-TWO-1", "delta", at(0), "env-delta"),
        *_typed_pair(TWO_SESSION, "P-TWO-2", "epsilon", at(5000), "env-epsilon"),
    ]


def _many_records() -> list[LogRecord]:
    records: list[LogRecord] = []
    for index in range(MANY_COUNT):
        records.extend(
            _typed_pair(
                MANY_SESSION, "P-MANY", f"s{index:04d}", at(index * 1000), f"env-many-{index}"
            )
        )
    return records


def _writer_failing_for(session: str, error: Exception) -> Callable[..., WriteSummary]:
    """The real writer, then `error` for `session`: the write really happens before the failure."""
    real = inv_write.write_invocations

    def write(
        conn: sqlite3.Connection,
        session_id: str,
        rows: Sequence[Invocation],
        cfg: DeriveConfig,
        *,
        built_at: str,
    ) -> WriteSummary:
        summary = real(conn, session_id, rows, cfg, built_at=built_at)
        if session_id == session:
            raise error
        return summary

    return write


def _writer_spy(seen: list[tuple[str, bool, str]]) -> Callable[..., WriteSummary]:
    """The real writer, noting the session, `in_transaction` at the call and the `built_at`."""
    real = inv_write.write_invocations

    def write(
        conn: sqlite3.Connection,
        session_id: str,
        rows: Sequence[Invocation],
        cfg: DeriveConfig,
        *,
        built_at: str,
    ) -> WriteSummary:
        seen.append((session_id, conn.in_transaction, built_at))
        return real(conn, session_id, rows, cfg, built_at=built_at)

    return write


# The oracle: T3 end to end through the public entry.


def test_t3_end_to_end_through_build_and_read_equals_the_oracle() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        _check_oracle(read_invocations(rig.conn))


def test_the_returned_rows_are_the_rows_that_were_written_in_step_7_order() -> None:
    with closing(_rig(t3_records())) as rig:
        built = build_invocations(rig.conn, [T3_SESSION], CFG)
        stored = read_invocations(rig.conn)
    assert [row.skill_key for row in built] == ["alpha", "beta"]  # t0 0 s, then 3.6 s
    assert len(stored) == 2
    for row in built:
        assert len(row.inv_key) == 32
        matches = [item for item in stored if item["inv_key"] == row.inv_key]
        assert len(matches) == 1
        for column, value in asdict(row).items():
            expected = int(value) if isinstance(value, bool) else value
            assert matches[0][column] == expected, column


def test_two_builds_return_equal_lists_and_leave_equal_rows() -> None:
    with closing(_rig(t3_records(), _two_records())) as rig:
        sessions = [T3_SESSION, TWO_SESSION]
        first = build_invocations(rig.conn, sessions, CFG)
        first_stored = read_invocations(rig.conn)
        second = build_invocations(rig.conn, sessions, CFG)
        assert first == second
        assert len(first) == 4
        assert read_invocations(rig.conn) == first_stored


def test_built_at_is_the_config_clock_in_millisecond_form_and_ids_are_ulids() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], _cfg("2026-11-26T10:10:00Z"))
        rows = rig.conn.execute("SELECT id, built_at FROM tel_invocation").fetchall()
    assert len(rows) == 2
    for row in rows:
        assert row["built_at"] == "2026-11-26T10:10:00.000Z"  # never the wall clock
        assert is_ulid(row["id"])


@pytest.mark.parametrize("order", [(T3_SESSION, TWO_SESSION), (TWO_SESSION, T3_SESSION)])
def test_sessions_are_built_in_the_order_given(order: tuple[str, str]) -> None:
    with closing(_rig(t3_records(), _two_records())) as rig:
        built = build_invocations(rig.conn, list(order), CFG)
    # each session gives two rows (alpha and beta, delta and epsilon); the result keeps the id order
    assert [row.session_id for row in built] == [order[0], order[0], order[1], order[1]]


def test_the_writer_runs_inside_the_open_transaction_of_its_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, bool, str]] = []
    with closing(_rig(t3_records(), _two_records())) as rig:
        monkeypatch.setattr(inv_write, "write_invocations", _writer_spy(seen))
        build_invocations(rig.conn, [TWO_SESSION, T3_SESSION], _cfg("2026-11-26T10:10:00Z"))
        assert not rig.conn.in_transaction
    assert seen == [
        (TWO_SESSION, True, "2026-11-26T10:10:00.000Z"),
        (T3_SESSION, True, "2026-11-26T10:10:00.000Z"),
    ]


# Failures: that session rolls back, the sessions built before it stay committed.


def test_a_failure_in_one_session_rolls_back_that_session_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with closing(_rig(t3_records(), _two_records())) as rig:
        sessions = [T3_SESSION, TWO_SESSION]
        build_invocations(rig.conn, sessions, CFG)
        t3_before = _snapshot(rig.conn, T3_SESSION)
        two_before = _snapshot(rig.conn, TWO_SESSION)
        assert _tools(_row(rig.conn, "alpha")) == {"Read": 1}
        _delete_tool_rows(rig.conn)
        failing = _writer_failing_for(TWO_SESSION, RuntimeError("injected failure"))
        monkeypatch.setattr(inv_write, "write_invocations", failing)
        with pytest.raises(RuntimeError, match="injected failure"):
            build_invocations(rig.conn, sessions, CFG)
        assert _snapshot(rig.conn, TWO_SESSION) == two_before  # ids too: the real write was undone
        assert _snapshot(rig.conn, T3_SESSION) != t3_before  # the earlier session committed
        assert _tools(_row(rig.conn, "alpha")) == {}
        assert not rig.conn.in_transaction


def test_after_a_failure_the_connection_is_free_and_builds_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with closing(_rig(_two_records())) as rig:
        failing = _writer_failing_for(TWO_SESSION, RuntimeError("injected failure"))
        monkeypatch.setattr(inv_write, "write_invocations", failing)
        with pytest.raises(RuntimeError, match="injected failure"):
            build_invocations(rig.conn, [TWO_SESSION], CFG)
        assert _count(rig.conn) == 0  # a first build that fails leaves nothing behind
        assert not rig.conn.in_transaction
        monkeypatch.undo()
        assert len(build_invocations(rig.conn, [TWO_SESSION], CFG)) == 2
        assert _count(rig.conn) == 2


def test_a_locked_database_during_the_write_becomes_store_busy_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with closing(_rig(_two_records())) as rig:
        build_invocations(rig.conn, [TWO_SESSION], CFG)
        before = _snapshot(rig.conn)
        locked = sqlite3.OperationalError("database is locked")
        monkeypatch.setattr(
            inv_write, "write_invocations", _writer_failing_for(TWO_SESSION, locked)
        )
        with pytest.raises(StoreBusy):
            build_invocations(rig.conn, [TWO_SESSION], CFG)
        assert _snapshot(rig.conn) == before
        assert not rig.conn.in_transaction


def test_an_empty_session_id_fails_after_the_sessions_before_it_were_committed() -> None:
    with closing(_rig(t3_records())) as rig:
        with pytest.raises(ValueError, match="session_id must not be empty"):
            build_invocations(rig.conn, [T3_SESSION, ""], CFG)
        assert _count(rig.conn, T3_SESSION) == 2
        assert not rig.conn.in_transaction


def test_a_connection_that_is_already_in_a_transaction_is_refused_before_any_statement() -> None:
    with closing(_rig(t3_records())) as rig:
        rig.conn.execute("BEGIN")
        try:
            with pytest.raises(ValueError, match="connection is already in a transaction"):
                build_invocations(rig.conn, [T3_SESSION], CFG)
            assert rig.conn.in_transaction  # the transaction of the caller is left alone
            assert _count(rig.conn) == 0
        finally:
            rig.conn.rollback()


def test_a_single_string_is_not_read_as_a_list_of_one_character_ids() -> None:
    with closing(_rig(t3_records())) as rig:
        with pytest.raises(ValueError, match="not one string"):
            build_invocations(rig.conn, T3_SESSION, CFG)
        assert _count(rig.conn) == 0


def test_no_session_ids_build_nothing() -> None:
    with closing(_rig(t3_records())) as rig:
        assert build_invocations(rig.conn, [], CFG) == []
        assert _count(rig.conn) == 0


# Unknown and empty sessions.


def test_an_unknown_session_is_skipped_and_nothing_is_deleted() -> None:
    with closing(_rig(t3_records())) as rig:
        built = build_invocations(rig.conn, [T3_SESSION], CFG)
        orphans = assign_keys([replace(built[0], session_id="S-GONE", inv_key="")])
        with transaction(rig.conn):  # unsealed rows of a session that has no `tel_session` row
            write_invocations(rig.conn, "S-GONE", orphans, CFG, built_at=FIXED_NOW)
        before = _snapshot(rig.conn)
        assert len(before) == 3
        assert build_invocations(rig.conn, ["S-GONE", "S-NEVER"], CFG) == []
        assert _snapshot(rig.conn) == before


def test_a_known_session_without_events_keeps_sealed_rows_and_drops_unsealed_ones() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        built = build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_23_DAYS))
        assert [row.skill_key for row in built] == ["alpha", "beta", "gamma"]
        sealed = {name: row for name, row in _by_skill(rig.conn).items() if name != "gamma"}
        _delete_raw_rows(rig.conn)
        assert build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_23_DAYS)) == []
        assert _by_skill(rig.conn) == sealed  # alpha and beta stay, gamma (unsealed) is gone


# T9 at build level.


def test_t9_part_1_a_sealed_row_survives_the_removal_of_its_tool_rows() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        before = _by_skill(rig.conn)
        _delete_tool_rows(rig.conn)
        rebuilt = build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_23_DAYS))
        assert _by_skill(rig.conn) == before  # id, built_at and every column
        _check_oracle(read_invocations(rig.conn))  # tools, errors, load and costs as before
        assert _row(rig.conn, "beta")["built_at"] == "2026-11-26T10:10:00.000Z"
    # the rows that were built but not written are still returned, with the thinner data
    assert [row.skill_key for row in rebuilt] == ["alpha", "beta"]
    assert [row.tools_json for row in rebuilt] == ["{}", "{}"]
    assert [row.error_count for row in rebuilt] == [0, 0]


def test_t9_control_the_same_removal_does_change_unsealed_rows() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        assert _tools(_row(rig.conn, "alpha")) == {"Read": 1}
        assert _row(rig.conn, "beta")["error_count"] == 1
        _delete_tool_rows(rig.conn)
        build_invocations(rig.conn, [T3_SESSION], CFG)  # same now: nothing is sealed
        assert _tools(_row(rig.conn, "alpha")) == {}
        assert _row(rig.conn, "beta")["error_count"] == 0
        assert _row(rig.conn, "beta")["load_ms"] is None


def test_t9_part_2_a_new_invocation_is_inserted_while_alpha_and_beta_stay() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        before = _by_skill(rig.conn)
        _delete_tool_rows(rig.conn)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        built = build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_23_DAYS))
        after = _by_skill(rig.conn)
        assert set(after) == {"alpha", "beta", "gamma"}
        assert after["alpha"] == before["alpha"]
        assert after["beta"] == before["beta"]
        gamma = _row(rig.conn, "gamma")
        assert gamma["t0"] == GAMMA_TS
        assert gamma["kind"] == "user"
        assert gamma["built_at"] == BUILT_23_DAYS
        assert is_ulid(gamma["id"])
    assert [row.skill_key for row in built] == ["alpha", "beta", "gamma"]


def test_t9_part_3_with_every_raw_row_gone_a_rebuild_keeps_all_three_rows() -> None:
    with closing(_rig(t3_records())) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        rig.add(_gamma_records(), store_now=GAMMA_STORE_NOW)
        build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_23_DAYS))
        before = _by_skill(rig.conn)
        assert set(before) == {"alpha", "beta", "gamma"}
        _delete_raw_rows(rig.conn)
        assert build_invocations(rig.conn, [T3_SESSION], _cfg(NOW_MARCH)) == []
        assert _by_skill(rig.conn) == before  # gamma is sealed by now, so it stays too


def test_t9_part_4_a_spool_replayed_invocation_is_inserted_once_and_never_rewritten() -> None:
    with closing(_rig(_old_records())) as rig:
        built = build_invocations(rig.conn, [OLD_SESSION], CFG)
        assert [row.skill_key for row in built] == ["old-skill"]
        first = _snapshot(rig.conn, OLD_SESSION)
        assert len(first) == 1
        assert _tools(_row(rig.conn, "old-skill", OLD_SESSION)) == {"Read": 1}
        assert _row(rig.conn, "old-skill", OLD_SESSION)["t0"] == OLD_TS
        _delete_tool_rows(rig.conn)
        again = build_invocations(rig.conn, [OLD_SESSION], CFG)
        assert _snapshot(rig.conn, OLD_SESSION) == first  # same id: it was never rewritten
        assert [row.tools_json for row in again] == ["{}"]  # the rebuild had thinner data
        _delete_raw_rows(rig.conn)
        assert build_invocations(rig.conn, [OLD_SESSION], _cfg(NOW_MARCH)) == []
        assert _snapshot(rig.conn, OLD_SESSION) == first


def test_t6_i_a_rebuild_30_days_later_after_the_raw_rows_are_gone_changes_no_old_row() -> None:
    with closing(_rig(t3_records(), _two_records())) as rig:
        sessions = [T3_SESSION, TWO_SESSION]
        build_invocations(rig.conn, sessions, CFG)
        before = _snapshot(rig.conn)
        assert len(before) == 4
        _delete_raw_rows(rig.conn)  # what a prune 30 days later leaves of the raw rows
        assert build_invocations(rig.conn, sessions, _cfg(NOW_30_DAYS_LATER)) == []
        assert _snapshot(rig.conn) == before


def test_a_row_at_exactly_14_days_is_rewritten_and_one_ms_older_is_sealed() -> None:
    with closing(_rig(_edge_records())) as rig:
        build_invocations(rig.conn, [EDGE_SESSION], CFG)
        first = _by_skill(rig.conn, EDGE_SESSION)
        assert _row(rig.conn, "at-horizon", EDGE_SESSION)["t0"] == HORIZON
        assert _row(rig.conn, "before-horizon", EDGE_SESSION)["t0"] == BEFORE_HORIZON
        build_invocations(rig.conn, [EDGE_SESSION], CFG)
        second = _by_skill(rig.conn, EDGE_SESSION)
    assert second["before-horizon"] == first["before-horizon"]  # sealed: the very same row
    assert second["at-horizon"] != first["at-horizon"]  # unsealed: deleted and written again
    assert second["at-horizon"][0] != first["at-horizon"][0]  # a new id ...
    assert second["at-horizon"][1:] == first["at-horizon"][1:]  # ... and nothing else differs


# The guard comes before the keys.


def test_rows_past_the_per_user_day_cap_become_other_and_are_keyed_as_other() -> None:
    with closing(_rig(_many_records())) as rig:
        built = build_invocations(rig.conn, [MANY_SESSION], CFG)
        stored = _snapshot(rig.conn, MANY_SESSION)
        again = build_invocations(rig.conn, [MANY_SESSION], CFG)
        assert again == built
        assert _snapshot(rig.conn, MANY_SESSION).keys() == stored.keys()
        # the TABLE holds the guarded and keyed rows, not only the returned list
        table_others = rig.conn.execute(
            "SELECT count(*) FROM tel_invocation WHERE session_id = ? AND skill_key = 'other'",
            (MANY_SESSION,),
        ).fetchone()[0]
        table_distinct_kept = rig.conn.execute(
            "SELECT count(DISTINCT skill_key) FROM tel_invocation"
            " WHERE session_id = ? AND skill_key <> 'other'",
            (MANY_SESSION,),
        ).fetchone()[0]
        table_keys = {
            str(row[0])
            for row in rig.conn.execute(
                "SELECT inv_key FROM tel_invocation WHERE session_id = ?", (MANY_SESSION,)
            )
        }
    assert table_others == 2
    assert table_distinct_kept == SKILLS_PER_USER_DAY
    assert table_keys == {row.inv_key for row in built}
    kept = {row.skill_key for row in built if row.skill_key != "other"}
    assert kept == {f"s{index:04d}" for index in range(SKILLS_PER_USER_DAY)}  # the earliest 512
    others = [row for row in built if row.skill_key == "other"]
    assert [row.inv_key for row in others] == [
        inv_key(MANY_SESSION, "P-MANY", "other", "user", ordinal) for ordinal in (0, 1)
    ]
    assert len(built) == MANY_COUNT
    assert len({row.inv_key for row in built}) == MANY_COUNT
    assert len(stored) == MANY_COUNT


# The files of a file database.


def test_the_database_files_are_mode_0600_after_a_build(tmp_path: Path) -> None:
    previous = os.umask(0)
    try:
        rig = _rig(t3_records(), database=tmp_path / "t.db")
    finally:
        os.umask(previous)
    with closing(rig):
        names = ("t.db", "t.db-wal", "t.db-shm")
        for name in names:
            assert (tmp_path / name).exists(), name
            os.chmod(tmp_path / name, 0o666)
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077, name  # test has teeth
        build_invocations(rig.conn, [T3_SESSION], CFG)
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name


def test_the_rows_are_committed_when_build_returns(tmp_path: Path) -> None:
    with closing(_rig(t3_records(), database=tmp_path / "t.db")) as rig:
        build_invocations(rig.conn, [T3_SESSION], CFG)
        assert not rig.conn.in_transaction
        with closing(sqlite3.connect(tmp_path / "t.db")) as reader:
            found = reader.execute("SELECT skill_key FROM tel_invocation ORDER BY t0").fetchall()
    assert [row[0] for row in found] == ["alpha", "beta"]
