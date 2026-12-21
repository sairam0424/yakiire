"""S05 pipeline M2, unit U09a: `database_path`, `transaction` and `write_invocations`.

Every expected value is typed from the rule of the unit (spec 5.4 step 12 and the transaction
convention of the frozen contract) or taken from the row the test passed in, never read back from
the code under test. Stored rows are written with plain SQL and committed, so a pipeline function
always starts outside a transaction. The busy and locked cases use a real `sqlite3.Connection`
subclass that raises at BEGIN or at COMMIT, so no test waits for a real lock. No guard module is
imported and nothing in the code under test is mocked.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline.store_support import add_batch, memory_db
from yakiire.core.db import open_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry.inv_write import WriteSummary, database_path, transaction, write_invocations
from yakiire.telemetry.invocations import DeriveConfig, Invocation
from yakiire.telemetry.pipeline_types import StoreBusy

NOW = "2026-11-26T10:10:00.000Z"
HORIZON = "2026-11-12T10:10:00.000Z"  # NOW minus the 14 days of the seal
T_NEW = "2026-11-26T10:00:00.000Z"  # unsealed
T_SEALED = "2026-11-12T10:09:59.999Z"  # one millisecond before the horizon: sealed
T_OLD = "2026-10-01T08:00:00.000Z"  # long sealed
BUILT = "2026-11-26T10:10:00.500Z"
OLD_BUILT = "2026-11-20T00:00:00.000Z"
CFG = DeriveConfig(now=NOW)
BUSY_TEXT = "the telemetry database is busy, retry after 2 seconds"


class _FaultyConnection(sqlite3.Connection):
    """A real connection that raises the configured error at BEGIN or at COMMIT."""

    begin_error: sqlite3.OperationalError | None = None
    commit_error: sqlite3.OperationalError | None = None

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        if self.begin_error is not None and sql.lstrip().upper().startswith("BEGIN"):
            raise self.begin_error
        return super().execute(sql, parameters)

    def commit(self) -> None:
        if self.commit_error is not None:
            raise self.commit_error
        super().commit()


def _faulty() -> _FaultyConnection:
    conn = sqlite3.connect(":memory:", factory=_FaultyConnection)
    conn.execute("CREATE TABLE t (n INTEGER)")
    conn.commit()
    return conn


def _busy_error(code: int | None, text: str) -> sqlite3.OperationalError:
    error = sqlite3.OperationalError(text)
    if code is not None:
        error.sqlite_errorcode = code
    return error


@contextmanager
def _umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def _file_db(directory: Path) -> sqlite3.Connection:
    """A WAL database file under umask 000, so that its files start group and world readable."""
    with _umask(0):
        conn = open_db(directory / "t.db")
        conn.execute("PRAGMA journal_mode=WAL").fetchone()
    return conn


def _count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])


def _inv(key: str, *, session: str = "S1", t0: str = T_NEW, **changes: Any) -> Invocation:
    base = Invocation(
        inv_key=key,
        session_id=session,
        prompt_id="P1",
        lane="main",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        skill_key="alpha",
        plugin_name=None,
        skill_source=None,
        name_redacted=False,
        kind="agent",
        tool_use_id=None,
        skill_version=None,
        skill_sha256=None,
        t0=t0,
        t1=t0,
        day=t0[:10],
        batch_size=1,
        batch_rank=0,
        decision_request_key=None,
        cost_decision_micros=None,
        cost_window_micros=None,
        cost_inv_micros=None,
        cost_tag_micros=None,
        ctx_abs_tokens=None,
        ctx_added_tokens=None,
        window_requests=None,
        owner_model=None,
        latency_ms=None,
        load_ms=None,
        load_failed=False,
        tool_calls=None,
        error_count=None,
        tools_json=None,
        is_eval=False,
        quality="hook_only",
    )
    return replace(base, **changes)


FULL = _inv(
    "k-full",
    prompt_id="P9",
    lane="agent-7",
    user_key="u_9",
    team_key="t_9",
    skill_key="plug:alpha",
    plugin_name="plug",
    skill_source="plugin",
    name_redacted=True,
    kind="nested",
    tool_use_id="tu_1",
    skill_version="1.2.3",
    skill_sha256="ab" * 32,
    t1="2026-11-26T10:00:05.250Z",
    batch_size=3,
    batch_rank=2,
    decision_request_key="req_1",
    cost_decision_micros=101,
    cost_window_micros=202,
    cost_inv_micros=303,
    cost_tag_micros=404,
    ctx_abs_tokens=505,
    ctx_added_tokens=606,
    window_requests=7,
    owner_model="claude-sonnet-5-5",
    latency_ms=808,
    load_ms=909,
    load_failed=True,
    tool_calls=11,
    error_count=12,
    tools_json='["Read"]',
    is_eval=True,
    quality="degraded",
)


def _put(conn: sqlite3.Connection, row: Invocation, *, row_id: str) -> None:
    """Store `row` as an earlier build did, by plain SQL, and commit."""
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, agent, skill_key, kind, t0, t1, day,"
        " quality, built_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            row_id,
            row.inv_key,
            row.session_id,
            row.agent,
            row.skill_key,
            row.kind,
            row.t0,
            row.t1,
            row.day,
            row.quality,
            OLD_BUILT,
        ),
    )
    conn.commit()


def _table(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Every stored row by `inv_key`, with all columns."""
    cursor = conn.execute("SELECT * FROM tel_invocation")
    names = [column[0] for column in cursor.description]
    stored = [dict(zip(names, tuple(row), strict=True)) for row in cursor.fetchall()]
    return {str(row["inv_key"]): row for row in stored}


def _write(conn: sqlite3.Connection, rows: list[Invocation], session: str = "S1") -> WriteSummary:
    with transaction(conn):
        return write_invocations(conn, session, rows, CFG, built_at=BUILT)


def _fail_after_write(conn: sqlite3.Connection, error: Exception) -> None:
    with transaction(conn):
        add_batch(conn, "b-doomed")
        raise error


def _select_missing(conn: sqlite3.Connection) -> None:
    with transaction(conn):
        conn.execute("SELECT * FROM no_such_table")


def _enter(conn: sqlite3.Connection, ran: list[bool]) -> None:
    with transaction(conn):
        ran.append(True)


# --- database_path -----------------------------------------------------------------------------


def test_database_path_is_none_for_an_in_memory_database() -> None:
    conn = memory_db()
    try:
        assert database_path(conn) is None
    finally:
        conn.close()


def test_database_path_is_the_file_of_the_main_database(tmp_path: Path) -> None:
    conn = _file_db(tmp_path)
    try:
        found = database_path(conn)
        assert found is not None
        assert found.resolve() == (tmp_path / "t.db").resolve()
    finally:
        conn.close()


# --- transaction -------------------------------------------------------------------------------


def test_transaction_commits_after_the_body_and_other_connections_see_it(tmp_path: Path) -> None:
    conn = _file_db(tmp_path)
    try:
        with closing(sqlite3.connect(tmp_path / "t.db")) as reader:
            with transaction(conn):
                assert conn.in_transaction
                add_batch(conn, "b1")
                assert _count(reader, "tel_batch") == 0  # not committed while the body runs
            assert not conn.in_transaction
            assert _count(reader, "tel_batch") == 1
    finally:
        conn.close()


def test_a_failing_body_rolls_back_and_the_error_is_raised_unchanged() -> None:
    conn = memory_db()
    error = RuntimeError("boom")
    try:
        with pytest.raises(RuntimeError, match="^boom$") as caught:
            _fail_after_write(conn, error)
        assert caught.value is error
        assert not conn.in_transaction
        assert _count(conn, "tel_batch") == 0
    finally:
        conn.close()


def test_a_non_busy_sqlite_error_is_raised_unchanged_after_a_rollback() -> None:
    conn = memory_db()
    try:
        with pytest.raises(sqlite3.OperationalError, match="no such table: no_such_table"):
            _select_missing(conn)
        assert not conn.in_transaction
    finally:
        conn.close()


def test_a_transaction_already_open_is_a_value_error_before_any_statement() -> None:
    conn = memory_db()
    try:
        conn.execute("BEGIN")
        statements: list[str] = []
        conn.set_trace_callback(statements.append)
        ran: list[bool] = []
        with pytest.raises(ValueError, match="^connection is already in a transaction$"):
            _enter(conn, ran)
        assert statements == []
        assert ran == []
        assert conn.in_transaction  # the caller's transaction is left alone
        conn.set_trace_callback(None)
        conn.rollback()
    finally:
        conn.close()


def test_transactions_can_follow_each_other_on_one_connection() -> None:
    conn = memory_db()
    try:
        with transaction(conn):
            add_batch(conn, "b1")
        with transaction(conn):
            add_batch(conn, "b2")
        assert _count(conn, "tel_batch") == 2
    finally:
        conn.close()


@pytest.mark.parametrize("text", ["database is locked", "database is busy"])
def test_a_busy_begin_becomes_store_busy_and_the_body_never_runs(text: str) -> None:
    conn = _faulty()
    error = _busy_error(None, text)
    conn.begin_error = error
    ran: list[bool] = []
    try:
        with pytest.raises(StoreBusy) as caught:
            _enter(conn, ran)
        assert str(caught.value) == BUSY_TEXT
        assert caught.value.__cause__ is error
        assert ran == []
        assert not conn.in_transaction
    finally:
        conn.close()


@pytest.mark.parametrize(
    "code",
    [
        sqlite3.SQLITE_BUSY,
        sqlite3.SQLITE_LOCKED,
        sqlite3.SQLITE_BUSY_SNAPSHOT,
        sqlite3.SQLITE_LOCKED_SHAREDCACHE,
    ],
)
def test_busy_and_locked_result_codes_become_store_busy(code: int) -> None:
    conn = _faulty()
    conn.begin_error = _busy_error(code, "any other text")
    try:
        with pytest.raises(StoreBusy, match=f"^{BUSY_TEXT}$"):
            _enter(conn, [])
    finally:
        conn.close()


def test_a_busy_commit_becomes_store_busy_and_rolls_back() -> None:
    conn = _faulty()
    conn.commit_error = _busy_error(sqlite3.SQLITE_BUSY, "database is locked")
    try:
        with pytest.raises(StoreBusy, match=f"^{BUSY_TEXT}$"), transaction(conn):
            conn.execute("INSERT INTO t (n) VALUES (1)")
        assert not conn.in_transaction
        conn.commit_error = None
        assert _count(conn, "t") == 0
    finally:
        conn.close()


def test_a_non_busy_error_code_is_not_mapped() -> None:
    conn = _faulty()
    error = _busy_error(sqlite3.SQLITE_CONSTRAINT, "UNIQUE constraint failed: t.n")
    conn.begin_error = error
    try:
        with pytest.raises(sqlite3.OperationalError) as caught:
            _enter(conn, [])
        assert caught.value is error
    finally:
        conn.close()


def test_the_database_files_are_mode_0600_after_a_commit(tmp_path: Path) -> None:
    conn = _file_db(tmp_path)
    db = tmp_path / "t.db"
    names = [db.name, f"{db.name}-wal", f"{db.name}-shm"]
    try:
        for name in names:
            assert (tmp_path / name).exists(), name
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077, name  # test has teeth
        with _umask(0), transaction(conn):
            add_batch(conn, "b1")
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
    finally:
        conn.close()


def test_an_in_memory_database_skips_the_mode_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    conn = memory_db()
    try:
        with transaction(conn):
            add_batch(conn, "b1")
        assert _count(conn, "tel_batch") == 1
        assert list(tmp_path.iterdir()) == []
    finally:
        conn.close()


# --- write_invocations -------------------------------------------------------------------------


def test_a_first_write_inserts_every_row_with_fresh_ids_and_the_built_at() -> None:
    conn = memory_db()
    try:
        summary = _write(conn, [_inv("k1"), _inv("k2", skill_key="beta"), _inv("k3", t0=T_OLD)])
        assert summary == WriteSummary(deleted=0, inserted=3, kept_sealed=0)
        stored = _table(conn)
        assert set(stored) == {"k1", "k2", "k3"}
        ids = [row["id"] for row in stored.values()]
        assert all(is_ulid(value) for value in ids)
        assert len(set(ids)) == 3
        assert {row["built_at"] for row in stored.values()} == {BUILT}
    finally:
        conn.close()


def test_every_column_is_written_to_its_own_column() -> None:
    conn = memory_db()
    try:
        _write(conn, [FULL])
        stored = {
            name: value
            for name, value in _table(conn)["k-full"].items()
            if name not in {"id", "built_at"}
        }
        expected = {**asdict(FULL), "name_redacted": 1, "load_failed": 1, "is_eval": 1}
        assert stored == expected
    finally:
        conn.close()


FLAG_COLUMNS = ("name_redacted", "load_failed", "is_eval")


@pytest.mark.parametrize("flag", FLAG_COLUMNS)
def test_each_boolean_flag_lands_in_its_own_column_and_in_no_other(flag: str) -> None:
    # FULL sets all three flags, so only a row with exactly one flag set can tell the columns
    # apart: a swap of two flags in the bound values would store the 1 under the wrong name.
    conn = memory_db()
    try:
        changes: dict[str, Any] = {flag: True}
        _write(conn, [_inv("k-flag", **changes)])
        stored = _table(conn)["k-flag"]
        for column in FLAG_COLUMNS:
            assert stored[column] == (1 if column == flag else 0), column
    finally:
        conn.close()


def test_unsealed_rows_are_deleted_and_written_again_with_new_ids() -> None:
    conn = memory_db()
    try:
        _write(conn, [_inv("k1"), _inv("k2", skill_key="beta")])
        first = _table(conn)
        summary = _write(conn, [_inv("k1", quality="full", cost_inv_micros=9)])
        assert summary == WriteSummary(deleted=2, inserted=1, kept_sealed=0)
        stored = _table(conn)
        assert set(stored) == {"k1"}  # k2 is no longer derived, so it is gone
        assert stored["k1"]["quality"] == "full"
        assert stored["k1"]["cost_inv_micros"] == 9
        assert stored["k1"]["id"] != first["k1"]["id"]
    finally:
        conn.close()


def test_a_sealed_row_is_never_deleted_and_an_empty_write_removes_only_unsealed_rows() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("k-old", t0=T_OLD), row_id="id-old")
        _put(conn, _inv("k-edge", t0=T_SEALED), row_id="id-edge")
        _put(conn, _inv("k-new"), row_id="id-new")
        summary = _write(conn, [])
        assert summary == WriteSummary(deleted=1, inserted=0, kept_sealed=0)
        assert set(_table(conn)) == {"k-old", "k-edge"}
    finally:
        conn.close()


def test_a_row_exactly_at_the_horizon_is_unsealed_and_rewritten() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("k-at", t0=HORIZON), row_id="id-at")
        summary = _write(conn, [_inv("k-at", t0=HORIZON, quality="full")])
        assert summary == WriteSummary(deleted=1, inserted=1, kept_sealed=0)
        stored = _table(conn)["k-at"]
        assert stored["quality"] == "full"
        assert stored["id"] != "id-at"
    finally:
        conn.close()


def test_a_sealed_row_is_never_rewritten_even_when_the_new_row_differs() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("k-old", t0=T_OLD), row_id="id-old")
        changed = _inv("k-old", t0=T_OLD, quality="full", cost_inv_micros=77, skill_key="gamma")
        summary = _write(conn, [changed])
        assert summary == WriteSummary(deleted=0, inserted=0, kept_sealed=1)
        stored = _table(conn)["k-old"]
        assert stored["id"] == "id-old"
        assert stored["built_at"] == OLD_BUILT
        assert stored["quality"] == "hook_only"
        assert stored["skill_key"] == "alpha"
        assert stored["cost_inv_micros"] is None
    finally:
        conn.close()


def test_an_old_invocation_seen_for_the_first_time_is_inserted_once_and_then_sealed() -> None:
    conn = memory_db()
    try:
        old = _inv("k-old", t0=T_OLD)
        assert _write(conn, [old]) == WriteSummary(deleted=0, inserted=1, kept_sealed=0)
        first_id = _table(conn)["k-old"]["id"]
        again = _write(conn, [replace(old, quality="full")])
        assert again == WriteSummary(deleted=0, inserted=0, kept_sealed=1)
        stored = _table(conn)["k-old"]
        assert stored["id"] == first_id
        assert stored["quality"] == "hook_only"
    finally:
        conn.close()


def test_counts_of_a_mixed_write_are_exact() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("s1", t0=T_OLD), row_id="id-s1")
        _put(conn, _inv("u1"), row_id="id-u1")
        _put(conn, _inv("u2", skill_key="beta"), row_id="id-u2")
        rows = [
            _inv("s1", t0=T_OLD),  # sealed, already stored: ignored
            _inv("s2", t0=T_SEALED),  # sealed, new: inserted
            _inv("u1"),  # unsealed: deleted and inserted again
            _inv("u3", skill_key="gamma"),  # unsealed, new: inserted
        ]
        summary = _write(conn, rows)
        assert summary == WriteSummary(deleted=2, inserted=3, kept_sealed=1)
        assert set(_table(conn)) == {"s1", "s2", "u1", "u3"}
    finally:
        conn.close()


def test_rows_of_other_sessions_are_untouched() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("o1", session="S2"), row_id="id-o1")
        _put(conn, _inv("m1"), row_id="id-m1")
        summary = _write(conn, [_inv("m2", skill_key="beta")])
        assert summary == WriteSummary(deleted=1, inserted=1, kept_sealed=0)
        stored = _table(conn)
        assert set(stored) == {"o1", "m2"}
        assert stored["o1"]["id"] == "id-o1"
    finally:
        conn.close()


def test_a_row_of_another_session_is_a_value_error_before_any_statement() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("m1"), row_id="id-m1")
        statements: list[str] = []
        conn.set_trace_callback(statements.append)
        rows = [_inv("k1"), _inv("k2", session="S2")]
        with pytest.raises(ValueError, match="rows must belong to the session"):
            _write(conn, rows)
        assert [text for text in statements if "tel_invocation" in text] == []
        conn.set_trace_callback(None)
        assert set(_table(conn)) == {"m1"}
    finally:
        conn.close()


def test_a_bad_built_at_is_a_value_error_and_a_loose_one_is_stored_in_millisecond_form() -> None:
    conn = memory_db()
    try:
        with pytest.raises(ValueError), transaction(conn):
            write_invocations(conn, "S1", [_inv("k1")], CFG, built_at="yesterday")
        assert _table(conn) == {}
        with transaction(conn):
            write_invocations(conn, "S1", [_inv("k1")], CFG, built_at="2026-11-26T10:10:00Z")
        assert _table(conn)["k1"]["built_at"] == "2026-11-26T10:10:00.000Z"
    finally:
        conn.close()


def test_the_writer_neither_begins_nor_commits_so_the_caller_can_roll_back() -> None:
    conn = memory_db()
    try:
        _put(conn, _inv("u1"), row_id="id-u1")
        with pytest.raises(RuntimeError, match="^stop$"), transaction(conn):
            write_invocations(conn, "S1", [_inv("u2")], CFG, built_at=BUILT)
            assert conn.in_transaction
            raise RuntimeError("stop")
        stored = _table(conn)
        assert set(stored) == {"u1"}
        assert stored["u1"]["id"] == "id-u1"
    finally:
        conn.close()


def test_the_seal_follows_the_configured_number_of_days() -> None:
    conn = memory_db()
    try:
        ten_days_old = "2026-11-16T10:00:00.000Z"
        _put(conn, _inv("k10", t0=ten_days_old), row_id="id-k10")
        short = DeriveConfig(now=NOW, seal_days=3)
        with transaction(conn):
            kept = write_invocations(conn, "S1", [], short, built_at=BUILT)
        assert kept == WriteSummary(deleted=0, inserted=0, kept_sealed=0)  # sealed after 3 days
        assert set(_table(conn)) == {"k10"}
        assert _write(conn, []) == WriteSummary(deleted=1, inserted=0, kept_sealed=0)  # 14 days
        assert _table(conn) == {}
    finally:
        conn.close()
