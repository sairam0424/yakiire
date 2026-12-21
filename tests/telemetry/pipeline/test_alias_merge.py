"""S05 pipeline M2, unit U17a: `merge_aliases`, the alias merge of the rollup (decision D14).

Every expected value is typed next to its case from the rule of the unit: an alias chain ends at
the key no alias row names as an alias key, a cycle (or a chain of more than 64 hops) leaves its
rows alone, only the `user_key` column changes, and a rerun changes nothing. The T2 scenario is
built with the public pseudonym function and the public alias writer of milestone M1, never with
the code under test. Rows are written with plain SQL and committed, so the merge always starts
outside a transaction unless a test opens one on purpose. The only fake is a real second
connection that holds the write lock (the busy case) and a trigger that refuses a write (the
rollback case). The property test checks the merge against a step-bounded walk that shares no
code with it. Files live under `tmp_path`. No guard module is imported.
"""

from __future__ import annotations

import dataclasses
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.telemetry import store_session
from yakiire.telemetry.pipeline_types import StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.rollup import AliasMerge, merge_aliases

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
PSEUDONYM_KEY = bytes(range(32))
DAY_1 = "2026-12-01"
DAY_2 = "2026-12-02"
DAY_3 = "2026-12-03"
DAY_4 = "2026-12-04"
NOTHING = AliasMerge(rows=0, invocation_days=frozenset())
CHAIN_CAP = 64  # the longest chain, in hops, that the merge follows (decision D14)
USER_KEY_SQL = {
    "tel_session": "SELECT session_id, user_key FROM tel_session",
    "tel_invocation": "SELECT inv_key, user_key FROM tel_invocation",
    "tel_install_event": "SELECT event_key, user_key FROM tel_install_event",
}
TABLES = tuple(USER_KEY_SQL)


def add_session(conn: sqlite3.Connection, session_id: str, user_key: str | None) -> None:
    conn.execute(
        "INSERT INTO tel_session (id, session_id, user_key, user_key_rank, agent, started_at,"
        " last_event_at) VALUES (?, ?, ?, 3, 'claude-code', ?, ?)",
        (
            f"id-{session_id}",
            session_id,
            user_key,
            "2026-12-01T10:00:00.000Z",
            "2026-12-01T10:05:00.000Z",
        ),
    )
    conn.commit()


def add_invocation(
    conn: sqlite3.Connection, inv_key: str, user_key: str | None, day: str = DAY_1
) -> None:
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, user_key, agent, skill_key, kind,"
        " t0, t1, day, quality, built_at) VALUES (?, ?, 'S-inv', ?, 'claude-code', 'plug:skill-a',"
        " 'agent', ?, ?, ?, 'full', ?)",
        (
            f"id-{inv_key}",
            inv_key,
            user_key,
            f"{day}T10:00:00.000Z",
            f"{day}T10:00:05.000Z",
            day,
            f"{day}T23:00:00.000Z",
        ),
    )
    conn.commit()


def add_install(conn: sqlite3.Connection, event_key: str, user_key: str) -> None:
    conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, agent, skill_key, action)"
        " VALUES (?, ?, ?, ?, 'claude-code', 'plug:skill-a', 'install')",
        (f"id-{event_key}", event_key, "2026-12-01T09:00:00.000Z", user_key),
    )
    conn.commit()


def add_trio(conn: sqlite3.Connection, name: str, user_key: str, day: str = DAY_1) -> None:
    """One row of each of the three tables, named `s-`, `i-` and `e-` plus `name`."""
    add_session(conn, f"s-{name}", user_key)
    add_invocation(conn, f"i-{name}", user_key, day)
    add_install(conn, f"e-{name}", user_key)


def add_alias_row(conn: sqlite3.Connection, alias_key: str, user_key: str) -> None:
    """One alias row by plain SQL (the M1 writer would flatten a chain; some tests need it long)."""
    conn.execute(
        "INSERT INTO tel_user_alias (id, alias_key, user_key) VALUES (?, ?, ?)",
        (f"al-{alias_key}", alias_key, user_key),
    )
    conn.commit()


def keys_of(conn: sqlite3.Connection, table: str) -> dict[str, str | None]:
    """The user key of every row of one table, by the natural key of the row."""
    return {str(row[0]): row[1] for row in conn.execute(USER_KEY_SQL[table])}


def trio_keys(conn: sqlite3.Connection, name: str) -> tuple[str | None, str | None, str | None]:
    return (
        keys_of(conn, "tel_session")[f"s-{name}"],
        keys_of(conn, "tel_invocation")[f"i-{name}"],
        keys_of(conn, "tel_install_event")[f"e-{name}"],
    )


def full_rows(conn: sqlite3.Connection, table: str) -> list[dict[str, object]]:
    cursor = conn.execute(f"SELECT * FROM {table} ORDER BY id")
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, tuple(row), strict=True)) for row in cursor.fetchall()]


def assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


@contextmanager
def umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


# --- the T2 scenario ----------------------------------------------------------------------------


def test_t2_alias_scenario_leaves_no_row_with_the_alias_key_in_any_of_the_three_tables() -> None:
    conn = memory_db()
    k_ur1 = pseudonymize("ur-1", PSEUDONYM_KEY)
    k_u9 = pseudonymize("u-9", PSEUDONYM_KEY)
    add_session(conn, "S1", k_ur1)  # S1 keeps its rank 1 user after the body of the scenario
    add_trio(conn, "old", k_u9, DAY_2)  # rows that were written before the alias was known
    assert store_session.add_alias(conn, new_id="al-t2", alias_key=k_u9, user_key=k_ur1) is True
    conn.commit()
    assert merge_aliases(conn) == AliasMerge(rows=3, invocation_days=frozenset({DAY_2}))
    assert keys_of(conn, "tel_session") == {"S1": k_ur1, "s-old": k_ur1}
    assert keys_of(conn, "tel_invocation") == {"i-old": k_ur1}
    assert keys_of(conn, "tel_install_event") == {"e-old": k_ur1}
    for table in TABLES:
        assert k_u9 not in keys_of(conn, table).values(), table
    assert not conn.in_transaction


# --- chains -------------------------------------------------------------------------------------


def test_a_chain_a_to_b_to_c_is_resolved_to_its_end_in_every_table() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")
    add_alias_row(conn, "k-b", "k-c")
    for name in ("a", "b", "c", "d"):
        add_trio(conn, name, f"k-{name}")
    assert merge_aliases(conn) == AliasMerge(rows=6, invocation_days=frozenset({DAY_1}))
    assert trio_keys(conn, "a") == ("k-c", "k-c", "k-c")
    assert trio_keys(conn, "b") == ("k-c", "k-c", "k-c")
    assert trio_keys(conn, "c") == ("k-c", "k-c", "k-c")
    assert trio_keys(conn, "d") == ("k-d", "k-d", "k-d")


def test_the_order_of_the_alias_rows_does_not_change_the_result() -> None:
    forward = memory_db()
    backward = memory_db()
    for conn, order in ((forward, ("k-a", "k-b", "k-c")), (backward, ("k-c", "k-b", "k-a"))):
        for alias_key in order:
            target = {"k-a": "k-b", "k-b": "k-c", "k-c": "k-d"}[alias_key]
            add_alias_row(conn, alias_key, target)
        for name in ("a", "b", "c"):
            add_trio(conn, name, f"k-{name}")
        assert merge_aliases(conn).rows == 9
    for table in TABLES:
        assert keys_of(forward, table) == keys_of(backward, table)
        assert set(keys_of(forward, table).values()) == {"k-d"}


def test_a_chain_of_exactly_64_hops_resolves_and_one_hop_more_does_not() -> None:
    conn = memory_db()
    for index in range(CHAIN_CAP + 1):  # n0 -> n1 -> ... -> n65: n0 is 65 hops from the end
        add_alias_row(conn, f"n{index}", f"n{index + 1}")
    end = f"n{CHAIN_CAP + 1}"
    for name in ("n0", "n1", "n2"):
        add_trio(conn, name, name)
    assert merge_aliases(conn).rows == 6
    assert trio_keys(conn, "n0") == ("n0", "n0", "n0")  # 65 hops: skipped, left as it was
    assert trio_keys(conn, "n1") == (end, end, end)  # exactly 64 hops: resolved
    assert trio_keys(conn, "n2") == (end, end, end)
    assert merge_aliases(conn) == NOTHING  # n0 is still over the cap, so a rerun leaves it alone


# --- cycles -------------------------------------------------------------------------------------


def test_a_cycle_ends_the_walk_and_leaves_its_rows_while_other_aliases_still_resolve() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")  # a cycle of two
    add_alias_row(conn, "k-b", "k-a")
    add_alias_row(conn, "k-c", "k-a")  # runs into the cycle: no end either
    add_alias_row(conn, "k-s", "k-s")  # an alias to itself
    add_alias_row(conn, "k-x", "k-y")  # a plain alias elsewhere
    for name in ("a", "b", "c", "s", "x", "y"):
        add_trio(conn, name, f"k-{name}")
    assert merge_aliases(conn) == AliasMerge(rows=3, invocation_days=frozenset({DAY_1}))
    for name in ("a", "b", "c", "s", "y"):
        assert trio_keys(conn, name) == (f"k-{name}",) * 3, name
    assert trio_keys(conn, "x") == ("k-y", "k-y", "k-y")
    assert merge_aliases(conn) == NOTHING


def test_a_cycle_of_three_with_a_tail_into_a_valid_end_still_terminates() -> None:
    conn = memory_db()
    for alias_key, target in (("k-a", "k-b"), ("k-b", "k-c"), ("k-c", "k-a"), ("k-t", "k-end")):
        add_alias_row(conn, alias_key, target)
    for name in ("a", "b", "c", "t", "end"):
        add_trio(conn, name, f"k-{name}")
    assert merge_aliases(conn).rows == 3
    assert trio_keys(conn, "t") == ("k-end",) * 3
    for name in ("a", "b", "c"):
        assert trio_keys(conn, name) == (f"k-{name}",) * 3, name


# --- what is rewritten --------------------------------------------------------------------------


def test_sealed_and_unsealed_invocations_change_only_their_user_key() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-old", "k-new")
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, prompt_id, lane, user_key, team_key,"
        " agent, skill_key, plugin_name, skill_source, name_redacted, kind, tool_use_id,"
        " skill_version, skill_sha256, t0, t1, day, batch_size, batch_rank, decision_request_key,"
        " cost_decision_micros, cost_window_micros, cost_inv_micros, cost_tag_micros,"
        " ctx_abs_tokens, ctx_added_tokens, window_requests, owner_model, latency_ms, load_ms,"
        " load_failed, tool_calls, error_count, tools_json, is_eval, quality, built_at)"
        " VALUES ('id-sealed', 'ik-sealed', 'S9', 'P9', 'main', 'k-old', 'team-1', 'codex',"
        " 'plug:skill-z', 'plug', 'marketplace', 1, 'nested', 'tu-9', '1.2.3', 'sha-9',"
        " '2025-01-01T10:00:00.000Z', '2025-01-01T10:00:09.000Z', '2025-01-01', 3, 2, 'rk-9',"
        " 11, 22, 33, 44, 55, 66, 7, 'claude-sonnet-5-5', 88, 9, 1, 4, 2, '{\"Read\":1}', 1,"
        " 'degraded', '2025-01-02T00:00:00.000Z')"
    )
    conn.commit()
    add_invocation(conn, "ik-recent", "k-old", DAY_3)  # an unsealed row of the same user
    before = {str(row["inv_key"]): row for row in full_rows(conn, "tel_invocation")}
    assert len(before["ik-sealed"]) == 39  # the whole table row is compared below
    assert merge_aliases(conn) == AliasMerge(
        rows=2, invocation_days=frozenset({"2025-01-01", DAY_3})
    )
    after = {str(row["inv_key"]): row for row in full_rows(conn, "tel_invocation")}
    assert set(after) == {"ik-sealed", "ik-recent"}
    for inv_key, row in before.items():
        assert after[inv_key] == {**row, "user_key": "k-new"}, inv_key


def test_sessions_and_installs_change_only_their_user_key_and_the_alias_rows_stay() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-old", "k-new")
    add_trio(conn, "o", "k-old")
    tables = ("tel_session", "tel_install_event", "tel_user_alias")
    before = {table: full_rows(conn, table) for table in tables}
    assert merge_aliases(conn).rows == 3
    for table in tables:
        expected = [
            {**row, "user_key": "k-new"}
            if row["user_key"] == "k-old" and table != "tel_user_alias"
            else row
            for row in before[table]
        ]
        assert full_rows(conn, table) == expected, table
    assert [row["user_key_rank"] for row in full_rows(conn, "tel_session")] == [3]


def test_rows_of_other_users_and_rows_without_a_user_are_left_alone() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-old", "k-new")
    add_session(conn, "s-none", None)
    add_invocation(conn, "i-none", None)
    add_trio(conn, "other", "k-other")
    add_trio(conn, "target", "k-new")
    assert merge_aliases(conn) == NOTHING
    assert keys_of(conn, "tel_session") == {
        "s-none": None,
        "s-other": "k-other",
        "s-target": "k-new",
    }
    assert keys_of(conn, "tel_invocation") == {
        "i-none": None,
        "i-other": "k-other",
        "i-target": "k-new",
    }


def test_the_days_are_those_of_the_invocation_rows_that_were_rewritten() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-x")
    add_alias_row(conn, "k-b", "k-x")
    add_invocation(conn, "i-1", "k-a", DAY_1)
    add_invocation(conn, "i-2", "k-a", DAY_1)
    add_invocation(conn, "i-3", "k-a", DAY_2)
    add_invocation(conn, "i-4", "k-b", DAY_3)
    add_invocation(conn, "i-5", "k-x", DAY_4)  # already the end key: not rewritten, no day
    add_invocation(conn, "i-6", "k-z", DAY_4)
    assert merge_aliases(conn) == AliasMerge(
        rows=4, invocation_days=frozenset({DAY_1, DAY_2, DAY_3})
    )


def test_a_rewrite_of_sessions_and_installs_alone_reports_no_day() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-x")
    add_session(conn, "s-1", "k-a")
    add_install(conn, "e-1", "k-a")
    add_invocation(conn, "i-1", "k-z", DAY_1)
    assert merge_aliases(conn) == AliasMerge(rows=2, invocation_days=frozenset())


def test_a_rerun_returns_zero_and_a_database_without_aliases_is_left_alone() -> None:
    conn = memory_db()
    assert merge_aliases(conn) == NOTHING
    add_trio(conn, "a", "k-a")
    assert merge_aliases(conn) == NOTHING
    add_alias_row(conn, "k-a", "k-b")
    assert merge_aliases(conn).rows == 3
    snapshot = {table: full_rows(conn, table) for table in TABLES}
    assert merge_aliases(conn) == NOTHING
    assert {table: full_rows(conn, table) for table in TABLES} == snapshot
    assert not conn.in_transaction


def test_an_alias_that_appears_after_a_merge_is_merged_by_the_next_run() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")
    add_trio(conn, "a", "k-a")
    assert merge_aliases(conn).rows == 3
    add_trio(conn, "late", "k-a")  # a row that was written after the merge with the old key
    assert merge_aliases(conn) == AliasMerge(rows=3, invocation_days=frozenset({DAY_1}))
    assert trio_keys(conn, "late") == ("k-b",) * 3


# --- one transaction, failures ------------------------------------------------------------------


def test_a_refused_write_rolls_back_the_earlier_tables_and_a_rerun_finishes_the_job() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")
    add_trio(conn, "a", "k-a")
    conn.execute(
        "CREATE TRIGGER refuse BEFORE UPDATE ON tel_install_event"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="refused"):
        merge_aliases(conn)
    assert trio_keys(conn, "a") == ("k-a", "k-a", "k-a")  # session and invocation were undone
    assert not conn.in_transaction
    conn.execute("DROP TRIGGER refuse")
    assert merge_aliases(conn).rows == 3
    assert trio_keys(conn, "a") == ("k-b", "k-b", "k-b")


def test_a_connection_that_is_already_in_a_transaction_is_a_value_error() -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")
    add_trio(conn, "a", "k-a")
    conn.execute("BEGIN")
    with pytest.raises(ValueError, match="already in a transaction"):
        merge_aliases(conn)
    conn.rollback()
    assert trio_keys(conn, "a") == ("k-a", "k-a", "k-a")


def test_a_database_that_is_busy_is_a_store_busy_and_nothing_is_rewritten(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    conn = open_db(path)
    add_alias_row(conn, "k-a", "k-b")
    add_trio(conn, "a", "k-a")
    conn.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(StoreBusy):
            merge_aliases(conn)
        holder.execute("ROLLBACK")
    assert trio_keys(conn, "a") == ("k-a", "k-a", "k-a")
    assert merge_aliases(conn).rows == 3
    conn.close()


def test_the_database_files_stay_0600_after_a_merge(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    names = [db.name, f"{db.name}-wal", f"{db.name}-shm"]
    with umask(0):
        conn = open_db(db)
        conn.execute("PRAGMA journal_mode=WAL").fetchone()
        add_alias_row(conn, "k-a", "k-b")
        add_trio(conn, "a", "k-a")
    try:
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077, name  # teeth
        assert merge_aliases(conn).rows == 3
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
    finally:
        conn.close()


def test_the_result_is_a_frozen_value_and_the_merge_prints_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    conn = memory_db()
    add_alias_row(conn, "k-a", "k-b")
    add_invocation(conn, "i-1", "k-a")
    result = merge_aliases(conn)
    assert result == AliasMerge(rows=1, invocation_days=frozenset({DAY_1}))
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(result, "rows", 5)
    assert capsys.readouterr() == ("", "")


# --- a property against a walk that shares no code with the merge ------------------------------

KEYS = tuple(f"k{index}" for index in range(6))


def expected_end(aliases: dict[str, str], key: str) -> str:
    """The end of the chain from `key`; a walk longer than the number of keys is a cycle."""
    current = key
    for _ in range(len(KEYS) + 1):
        if current not in aliases:
            return current
        current = aliases[current]
    return key


@SETTINGS
@given(targets=st.lists(st.one_of(st.none(), st.integers(0, 5)), min_size=6, max_size=6))
def test_every_row_ends_at_the_end_of_its_chain_or_stays_when_the_chain_is_a_cycle(
    targets: list[int | None],
) -> None:
    aliases = {KEYS[index]: KEYS[t] for index, t in enumerate(targets) if t is not None}
    with closing(memory_db()) as conn:
        for alias_key, target in aliases.items():
            add_alias_row(conn, alias_key, target)
        for key in KEYS:
            add_trio(conn, key, key)
        result = merge_aliases(conn)
        moved = [key for key in KEYS if expected_end(aliases, key) != key]
        assert result.rows == 3 * len(moved)
        for key in KEYS:
            assert trio_keys(conn, key) == (expected_end(aliases, key),) * 3, key
        assert result.invocation_days == (frozenset({DAY_1}) if moved else frozenset())
        assert merge_aliases(conn) == NOTHING
