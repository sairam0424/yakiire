"""S05 pipeline M2, unit U16b: `drain_installs`, the install drain of the rollup (spec T8).

Every expected value is typed next to its case from the rule of the unit, or built with the public
pseudonym function of milestone M1 (never with the code under test). Events are written with plain
SQL and committed, so the drain always starts outside a transaction unless a test opens one on
purpose. The only fakes are a wrapper around one M1 function that raises on its second call (the
rollback case) and a real second connection that holds the write lock (the busy case). Files live
under `tmp_path`. No guard module is imported.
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

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry import store_feeds
from yakiire.telemetry.pipeline_types import InstallEvent, StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.rollup import DrainInstalls, InstallIdentity, drain_installs

RAW = "ur-1"
KEY = bytes(range(32))
USER_KEY = pseudonymize(RAW, KEY)
IDENTITY = InstallIdentity(user_ref=RAW, team="platform")
NOW = "2026-12-21T09:00:00Z"
NOW_MS = "2026-12-21T09:00:00.000Z"
T1 = "2026-12-01T10:00:00.000Z"
T2 = "2026-12-02T10:00:00.000Z"
T3 = "2026-12-03T10:00:00.000Z"
T4 = "2026-12-04T10:00:00.000Z"
T5 = "2026-12-05T10:00:00.000Z"
SKILL_A = "plug:skill-a"
SKILL_B = "plug:skill-b"
OLD_DELIVERY = "2026-11-01T00:00:00.000Z"
NONE_DONE = DrainInstalls(handled=0, created=0, skipped_invalid=0)


def add_event(
    conn: sqlite3.Connection,
    event_id: str,
    ts: str,
    kind: str = "item_installed",
    *,
    agent: str | None = "claude-code",
    skill: str | None = SKILL_A,
    version: str | None = None,
    sha: str | None = None,
    delivered_at: str | None = None,
) -> None:
    """One `ins_event` row by plain SQL, committed."""
    conn.execute(
        "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, version, source_sha256,"
        " actor, delivered_at) VALUES (?, ?, ?, ?, 'plug', ?, ?, ?, 'user', ?)",
        (event_id, ts, kind, agent, skill, version, sha, delivered_at),
    )
    conn.commit()


def drain(
    conn: sqlite3.Connection,
    *,
    identity: InstallIdentity | None = IDENTITY,
    key: bytes | None = KEY,
    now: str = NOW,
) -> DrainInstalls:
    return drain_installs(conn, identity=identity, pseudonym_key=key, now=now)


def delivered(conn: sqlite3.Connection) -> dict[str, str | None]:
    rows = conn.execute("SELECT id, delivered_at FROM ins_event").fetchall()
    return {str(row[0]): row[1] for row in rows}


def actions(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    """(event key, action) of every stored install event, in the time order of the events."""
    rows = conn.execute(
        "SELECT event_key, action FROM tel_install_event ORDER BY ts, event_key"
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows]


def count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])


def tables_holding(conn: sqlite3.Connection, needle: str) -> list[str]:
    """The tables that hold `needle` in any column of any row."""
    names = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    found: list[str] = []
    for name_row in names:
        table = str(name_row[0])
        for row in conn.execute(f'SELECT * FROM "{table}"').fetchall():
            if any(needle in str(value) for value in row):
                found.append(table)
                break
    return found


def assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


@contextmanager
def umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


# --- T8 end to end ------------------------------------------------------------------------------


def test_t8_five_events_give_three_install_rows_and_a_clean_rerun() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, version="aaaa", sha="sha-a")
    add_event(conn, "e2", T2, version="bbbb", sha="sha-b")
    add_event(conn, "e3", T3, kind="item_removed", version="bbbb", sha="sha-b")
    add_event(conn, "e4", T4, kind="item_drifted", version="bbbb")
    add_event(conn, "e5", T5, kind="sync_completed", skill=None)
    assert drain(conn) == DrainInstalls(handled=5, created=3, skipped_invalid=0)
    rows = conn.execute(
        "SELECT event_key, ts, user_key, team_key, agent, skill_key, action, version, sha256"
        " FROM tel_install_event ORDER BY ts"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        ("e1", T1, USER_KEY, "platform", "claude-code", SKILL_A, "install", "aaaa", "sha-a"),
        ("e2", T2, USER_KEY, "platform", "claude-code", SKILL_A, "update", "bbbb", "sha-b"),
        ("e3", T3, USER_KEY, "platform", "claude-code", SKILL_A, "remove", "bbbb", "sha-b"),
    ]
    stamped = delivered(conn)
    assert stamped == {name: NOW_MS for name in ("e1", "e2", "e3", "e4", "e5")}
    assert drain(conn) == NONE_DONE
    assert delivered(conn) == stamped
    assert count(conn, "tel_install_event") == 3
    assert tables_holding(conn, RAW) == []


def test_the_raw_user_reference_scan_has_teeth() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    conn.execute("UPDATE ins_event SET attrs_json = ? WHERE id = 'e1'", (f'{{"who":"{RAW}"}}',))
    conn.commit()
    assert tables_holding(conn, RAW) == ["ins_event"]


def test_each_stored_row_gets_its_own_new_ulid() -> None:
    conn = memory_db()
    for index, stamp in enumerate((T1, T2, T3), start=1):
        add_event(conn, f"e{index}", stamp)
    drain(conn)
    ids = [str(row[0]) for row in conn.execute("SELECT id FROM tel_install_event").fetchall()]
    assert len(ids) == 3 and len(set(ids)) == 3
    assert all(is_ulid(value) for value in ids)
    assert not set(ids) & {"e1", "e2", "e3"}


# --- nothing happens without an enabled identity or a key ---------------------------------------


@pytest.mark.parametrize(
    ("identity", "key"),
    [(None, KEY), (IDENTITY, None), (None, None)],
    ids=["no-identity", "no-key", "neither"],
)
def test_without_an_identity_or_a_key_nothing_is_touched(
    identity: InstallIdentity | None, key: bytes | None
) -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2, kind="sync_completed", skill=None)
    assert drain(conn, identity=identity, key=key) == NONE_DONE
    assert delivered(conn) == {"e1": None, "e2": None}
    assert count(conn, "tel_install_event") == 0


def test_a_drain_that_did_nothing_does_not_start_a_transaction() -> None:
    conn = memory_db()
    assert drain(conn, identity=None) == NONE_DONE
    assert not conn.in_transaction


def test_nothing_to_drain_gives_zeros() -> None:
    assert drain(memory_db()) == NONE_DONE


def test_the_first_drain_after_a_disabled_one_delivers_everything() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    drain(conn, identity=None)
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=0)
    assert delivered(conn) == {"e1": NOW_MS}


# --- install, update and remove -----------------------------------------------------------------


def test_a_second_install_of_the_same_skill_in_one_run_is_an_update() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2)
    drain(conn)
    assert actions(conn) == [("e1", "install"), ("e2", "update")]


def test_an_install_seen_in_an_earlier_run_makes_a_later_one_an_update() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    drain(conn)
    add_event(conn, "e2", T2)
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=0)
    assert actions(conn) == [("e1", "install"), ("e2", "update")]


def test_another_agent_or_another_skill_is_a_new_install() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2, agent="codex")
    add_event(conn, "e3", T3, skill=SKILL_B)
    drain(conn)
    assert actions(conn) == [("e1", "install"), ("e2", "install"), ("e3", "install")]


def test_an_install_of_another_user_does_not_count() -> None:
    conn = memory_db()
    conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, team_key, agent, skill_key,"
        " action) VALUES ('pre', 'pre-key', ?, 'u_someone_else', NULL, 'claude-code', ?,"
        " 'install')",
        (T1, SKILL_A),
    )
    conn.commit()
    add_event(conn, "e1", T2)
    drain(conn)
    assert actions(conn) == [("pre-key", "install"), ("e1", "install")]


def test_a_remove_event_is_a_remove_even_with_nothing_installed() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, kind="item_removed", version="aaaa")
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=0)
    assert actions(conn) == [("e1", "remove")]


def test_a_remove_alone_does_not_make_the_next_install_an_update() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, kind="item_removed")
    add_event(conn, "e2", T2)
    drain(conn)
    assert actions(conn) == [("e1", "remove"), ("e2", "install")]


def test_a_reinstall_after_a_remove_is_an_update_as_the_rule_reads_literally() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2, kind="item_removed")
    add_event(conn, "e3", T3)
    drain(conn)
    assert actions(conn) == [("e1", "install"), ("e2", "remove"), ("e3", "update")]


def test_the_events_are_taken_in_time_order_whatever_the_order_they_were_written() -> None:
    conn = memory_db()
    add_event(conn, "late", T2)
    add_event(conn, "early", T1)
    drain(conn)
    assert actions(conn) == [("early", "install"), ("late", "update")]


def test_a_time_without_milliseconds_sorts_by_the_time_it_means() -> None:
    conn = memory_db()
    # As text '...:00.500Z' sorts BEFORE '...:00Z' because '.' is below 'Z', but it is later.
    add_event(conn, "half", "2026-12-01T10:00:00.500Z")
    add_event(conn, "whole", "2026-12-01T10:00:00Z")
    drain(conn)
    assert actions(conn) == [("whole", "install"), ("half", "update")]
    stored = conn.execute("SELECT ts FROM tel_install_event ORDER BY ts").fetchall()
    assert [row[0] for row in stored] == ["2026-12-01T10:00:00.000Z", "2026-12-01T10:00:00.500Z"]


def test_events_of_one_instant_are_taken_in_the_order_of_their_ids() -> None:
    conn = memory_db()
    add_event(conn, "e-b", T1)
    add_event(conn, "e-a", T1)
    drain(conn)
    assert actions(conn) == [("e-a", "install"), ("e-b", "update")]


# --- rows that create nothing -------------------------------------------------------------------


def test_plugin_level_rows_create_no_install_event_but_are_delivered() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, skill=None)
    add_event(conn, "e2", T2, kind="item_removed", skill=None)
    assert drain(conn) == DrainInstalls(handled=2, created=0, skipped_invalid=0)
    assert count(conn, "tel_install_event") == 0
    assert delivered(conn) == {"e1": NOW_MS, "e2": NOW_MS}


@pytest.mark.parametrize("kind", ["item_drifted", "sync_completed", "mcp_call"])
def test_other_kinds_create_no_install_event_even_with_a_skill_but_are_delivered(
    kind: str,
) -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, kind=kind)
    assert drain(conn) == DrainInstalls(handled=1, created=0, skipped_invalid=0)
    assert count(conn, "tel_install_event") == 0
    assert delivered(conn) == {"e1": NOW_MS}


def test_rows_that_were_delivered_before_are_left_alone() -> None:
    conn = memory_db()
    add_event(conn, "old", T1, delivered_at=OLD_DELIVERY)
    add_event(conn, "new", T2)
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=0)
    assert delivered(conn) == {"old": OLD_DELIVERY, "new": NOW_MS}
    assert actions(conn) == [("new", "install")]


def test_an_event_key_that_is_already_stored_counts_as_delivered_and_creates_nothing() -> None:
    conn = memory_db()
    conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, team_key, agent, skill_key,"
        " action) VALUES ('pre', 'e1', ?, ?, NULL, 'claude-code', ?, 'remove')",
        (T1, USER_KEY, SKILL_A),
    )
    conn.commit()
    add_event(conn, "e1", T1)
    assert drain(conn) == DrainInstalls(handled=1, created=0, skipped_invalid=0)
    assert delivered(conn) == {"e1": NOW_MS}
    assert actions(conn) == [("e1", "remove")]


# --- values written -----------------------------------------------------------------------------


def test_a_missing_agent_is_stored_as_unknown() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1, agent=None)
    drain(conn)
    row = conn.execute("SELECT agent FROM tel_install_event").fetchone()
    assert row[0] == "unknown"


def test_no_team_in_the_identity_stores_no_team() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    drain(conn, identity=InstallIdentity(user_ref=RAW, team=None))
    row = conn.execute("SELECT team_key, user_key FROM tel_install_event").fetchone()
    assert (row[0], row[1]) == (None, USER_KEY)


def test_a_version_or_hash_that_is_missing_stays_missing() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    drain(conn)
    row = conn.execute("SELECT version, sha256 FROM tel_install_event").fetchone()
    assert (row[0], row[1]) == (None, None)


def test_timestamps_are_stored_in_the_millisecond_form_and_the_delivery_stamp_too() -> None:
    conn = memory_db()
    add_event(conn, "e1", "2026-12-01T10:00:00Z")
    drain(conn, now="2026-12-21T09:00:00.250Z")
    row = conn.execute("SELECT ts FROM tel_install_event").fetchone()
    assert row[0] == "2026-12-01T10:00:00.000Z"
    assert delivered(conn) == {"e1": "2026-12-21T09:00:00.250Z"}


# --- invalid times ------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["not-a-time", "", "2026-13-45T00:00:00Z"])
def test_a_row_whose_time_does_not_parse_stays_undelivered_and_is_counted(bad: str) -> None:
    conn = memory_db()
    add_event(conn, "bad", bad)
    add_event(conn, "good", T1)
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=1)
    assert delivered(conn) == {"bad": None, "good": NOW_MS}
    assert drain(conn) == DrainInstalls(handled=0, created=0, skipped_invalid=1)
    assert actions(conn) == [("good", "install")]


def test_a_row_of_another_kind_with_a_bad_time_is_also_skipped() -> None:
    conn = memory_db()
    add_event(conn, "bad", "nope", kind="sync_completed", skill=None)
    assert drain(conn) == DrainInstalls(handled=0, created=0, skipped_invalid=1)
    assert delivered(conn) == {"bad": None}


# --- one transaction, failures ------------------------------------------------------------------


def test_a_failing_insert_rolls_everything_back_and_stamps_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2)
    add_event(conn, "e3", T3)
    real = store_feeds.insert_install_event
    seen: list[str] = []

    def flaky(c: sqlite3.Connection, ev: InstallEvent, new_id: str, user_key: str) -> bool:
        seen.append(ev.event_key)
        if len(seen) == 2:
            raise RuntimeError("insert failed")
        return real(c, ev, new_id, user_key)

    monkeypatch.setattr(store_feeds, "insert_install_event", flaky)
    with pytest.raises(RuntimeError, match="^insert failed$"):
        drain(conn)
    assert seen == ["e1", "e2"]
    assert delivered(conn) == {"e1": None, "e2": None, "e3": None}
    assert count(conn, "tel_install_event") == 0
    assert not conn.in_transaction


def test_a_row_is_stamped_after_its_own_insert_and_all_rows_share_one_transaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2)
    real = store_feeds.insert_install_event
    snapshots: list[tuple[bool, dict[str, str | None]]] = []

    def watching(c: sqlite3.Connection, ev: InstallEvent, new_id: str, user_key: str) -> bool:
        snapshots.append((c.in_transaction, delivered(c)))
        return real(c, ev, new_id, user_key)

    monkeypatch.setattr(store_feeds, "insert_install_event", watching)
    drain(conn)
    assert snapshots == [
        (True, {"e1": None, "e2": None}),  # nothing is stamped before the first insert
        (True, {"e1": NOW_MS, "e2": None}),  # the first row was stamped, still one open transaction
    ]
    assert not conn.in_transaction


def test_a_database_error_on_a_later_row_rolls_back_the_earlier_rows() -> None:
    conn = memory_db()
    conn.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_install_event WHEN NEW.skill_key = 'plug:boom'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    add_event(conn, "e1", T1)
    add_event(conn, "e2", T2, skill="plug:boom")
    with pytest.raises(sqlite3.IntegrityError, match="refused"):
        drain(conn)
    assert delivered(conn) == {"e1": None, "e2": None}
    assert count(conn, "tel_install_event") == 0
    # the same rows go through once the cause is gone
    conn.execute("DROP TRIGGER refuse")
    assert drain(conn) == DrainInstalls(handled=2, created=2, skipped_invalid=0)


def test_a_connection_that_is_already_in_a_transaction_is_a_value_error() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    conn.execute("BEGIN")
    with pytest.raises(ValueError, match="already in a transaction"):
        drain(conn)
    conn.rollback()
    assert delivered(conn) == {"e1": None}
    assert count(conn, "tel_install_event") == 0


def test_a_delivery_time_that_does_not_parse_is_a_value_error_and_changes_nothing() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    with pytest.raises(ValueError):
        drain(conn, now="yesterday")
    assert delivered(conn) == {"e1": None}
    assert count(conn, "tel_install_event") == 0


def test_a_key_that_is_too_short_is_a_value_error_and_changes_nothing() -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    with pytest.raises(ValueError):
        drain(conn, key=b"short")
    assert delivered(conn) == {"e1": None}


def test_a_database_that_is_busy_is_a_store_busy_and_nothing_is_stamped(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    conn = open_db(path)
    add_event(conn, "e1", T1)
    conn.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(StoreBusy):
            drain(conn)
        holder.execute("ROLLBACK")
    assert delivered(conn) == {"e1": None}
    assert drain(conn) == DrainInstalls(handled=1, created=1, skipped_invalid=0)
    conn.close()


# --- files --------------------------------------------------------------------------------------


def test_the_database_files_stay_0600_and_hold_no_raw_user_reference(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    names = [db.name, f"{db.name}-wal", f"{db.name}-shm"]
    with umask(0):
        conn = open_db(db)
        conn.execute("PRAGMA journal_mode=WAL").fetchone()
        add_event(conn, "e1", T1)
        add_event(conn, "e2", T2, kind="item_removed")
    try:
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077, name  # teeth
        assert drain(conn) == DrainInstalls(handled=2, created=2, skipped_invalid=0)
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
        assert scan_tree(tmp_path, [RAW.encode()]) == []
        assert scan_tree(tmp_path, [USER_KEY.encode()]) != []  # the pseudonym is there
    finally:
        conn.close()


# --- the result type ----------------------------------------------------------------------------


def test_the_result_is_a_frozen_value() -> None:
    result = DrainInstalls(handled=1, created=2, skipped_invalid=3)
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(result, "handled", 9)
    assert result == DrainInstalls(handled=1, created=2, skipped_invalid=3)
    assert not hasattr(result, "__dict__")


def test_the_drain_prints_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    conn = memory_db()
    add_event(conn, "e1", T1)
    add_event(conn, "bad", "nope")
    drain(conn)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
