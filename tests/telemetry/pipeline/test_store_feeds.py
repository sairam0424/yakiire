"""S05 pipeline M1, unit U13: the install-event and skill-version feeds of the store.

`insert_install_event` and `insert_skill_version` are tried on a bare connection (the statement
level: first row wins, a NOT NULL violation raises) and through the store methods
`record_install_event` and `record_skill_version` (the transaction level: pseudonymized user key,
busy database, commit, modes). A busy database is a real second connection holding a write lock.
No conftest and no guard module is imported (this module is outside the four judge-guard
families).
"""

from __future__ import annotations

import json
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import PSEUDONYM_KEY, USER_REF, t2_body
from yakiire.core.clock import FixedClock
from yakiire.telemetry import otlp
from yakiire.telemetry.pipeline_types import InstallAction, InstallEvent, SkillVersion, StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store import TelemetryStore, open_store, open_store_readonly
from yakiire.telemetry.store_feeds import (
    INSTALL_ACTIONS,
    insert_install_event,
    insert_skill_version,
)

NOW_MS = 1795687203000
RECEIVE_MS = 1795687203456
FAST_BUSY_MS = 50
LONG_USER_REF = "ur-install-7d41c0e92b"
Feed = Callable[[TelemetryStore], bool]


def install(**overrides: Any) -> InstallEvent:
    base = InstallEvent(
        event_key="ins-evt-1",
        ts="2026-11-26T10:05:00.000Z",
        user_ref=USER_REF,
        team_key="team-a",
        agent="claude-code",
        skill_key="alpha",
        action="install",
        version="1.2.0",
        sha256="ab" * 32,
    )
    return replace(base, **overrides)


def version(**overrides: Any) -> SkillVersion:
    base = SkillVersion(
        skill_key="alpha", version="1.2.0", sha256="cd" * 32, released_at="2026-11-20T08:00:00.000Z"
    )
    return replace(base, **overrides)


def new_store(conn: sqlite3.Connection) -> TelemetryStore:
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(NOW_MS))


def rows(conn: sqlite3.Connection, table: str) -> list[sqlite3.Row]:
    return conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()


@contextmanager
def held_lock(db_path: Path) -> Iterator[None]:
    """A second connection holds the write lock of the database until the block ends."""
    holder = sqlite3.connect(db_path, timeout=0, isolation_level=None)
    try:
        holder.execute("BEGIN IMMEDIATE")
        yield
    finally:
        holder.close()


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    opened = open_store(":memory:")
    try:
        yield opened
    finally:
        opened.close()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "telemetry" / "yakiire.db"


FEEDS: dict[str, tuple[Feed, str]] = {
    "install": (lambda store: store.record_install_event(install()), "tel_install_event"),
    "skill-version": (lambda store: store.record_skill_version(version()), "tel_skill_version"),
}


# --- the install event ---------------------------------------------------------------------------


def test_install_event_is_inserted_once_and_a_replay_returns_false(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    assert store.record_install_event(install()) is True
    assert store.record_install_event(install()) is False
    assert store.record_install_event(install()) is False
    assert len(rows(conn, "tel_install_event")) == 1
    assert store.record_install_event(install(event_key="ins-evt-2")) is True
    assert len(rows(conn, "tel_install_event")) == 2


def test_the_first_install_row_wins_over_a_replay_with_other_content(
    conn: sqlite3.Connection,
) -> None:
    assert insert_install_event(conn, install(), "id-first", "u_first") is True
    changed = install(ts="2027-01-01T00:00:00.000Z", version="9.9.9", action="remove")
    assert insert_install_event(conn, changed, "id-second", "u_second") is False
    stored = rows(conn, "tel_install_event")
    assert [(r["id"], r["user_key"], r["version"], r["action"]) for r in stored] == [
        ("id-first", "u_first", "1.2.0", "install")
    ]


@pytest.mark.parametrize("action", ["purge", "", "INSTALL"])
def test_install_event_with_a_bad_action_is_value_error(
    conn: sqlite3.Connection, action: str
) -> None:
    bad = install(action=cast(InstallAction, action))
    with pytest.raises(ValueError, match="install action"):
        insert_install_event(conn, bad, "id-1", "u_x")
    store = new_store(conn)
    with pytest.raises(ValueError, match="install action"):
        store.record_install_event(bad)
    assert rows(conn, "tel_install_event") == []
    assert not conn.in_transaction
    assert store.record_install_event(install()) is True  # the store is still usable


def test_every_action_the_schema_allows_is_accepted(conn: sqlite3.Connection) -> None:
    assert sorted(INSTALL_ACTIONS) == ["install", "remove", "update"]
    store = new_store(conn)
    for action in sorted(INSTALL_ACTIONS):
        event = install(event_key=f"key-{action}", action=cast(InstallAction, action))
        assert store.record_install_event(event) is True
    stored = {r["action"] for r in rows(conn, "tel_install_event")}
    assert stored == INSTALL_ACTIONS


def test_install_event_stores_only_the_pseudonymized_user_key_and_it_equals_the_session_key(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    body = json.dumps(t2_body()).encode("utf-8")
    store.ingest(
        otlp.decode_logs(body, "application/json", None, receive_ms=RECEIVE_MS), channel="otlp-logs"
    )
    assert store.record_install_event(install(user_ref=USER_REF)) is True
    stored = rows(conn, "tel_install_event")[0]["user_key"]
    session = conn.execute("SELECT user_key FROM tel_session WHERE session_id = 'S1'").fetchone()
    assert stored == session["user_key"] == pseudonymize(USER_REF, PSEUDONYM_KEY)
    assert stored.startswith("u_") and USER_REF not in stored


def test_install_event_without_a_user_ref_is_value_error_and_writes_nothing(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    with pytest.raises(ValueError):
        store.record_install_event(install(user_ref=""))
    assert rows(conn, "tel_install_event") == []
    assert not conn.in_transaction


def test_install_event_keeps_its_fields_and_stores_missing_ones_as_null(
    conn: sqlite3.Connection,
) -> None:
    store = new_store(conn)
    store.record_install_event(install())
    store.record_install_event(
        install(event_key="bare", team_key=None, version=None, sha256=None, action="remove")
    )
    full, bare = (
        conn.execute("SELECT * FROM tel_install_event WHERE event_key = ?", (key,)).fetchone()
        for key in ("ins-evt-1", "bare")
    )
    assert (full["ts"], full["team_key"], full["agent"], full["skill_key"]) == (
        "2026-11-26T10:05:00.000Z",
        "team-a",
        "claude-code",
        "alpha",
    )
    assert (full["version"], full["sha256"]) == ("1.2.0", "ab" * 32)
    assert (bare["team_key"], bare["version"], bare["sha256"]) == (None, None, None)


@pytest.mark.parametrize("field", ["ts", "agent", "skill_key"])
def test_a_not_null_violation_raises_instead_of_reading_as_a_replay(
    conn: sqlite3.Connection, field: str
) -> None:
    store = new_store(conn)
    with pytest.raises(sqlite3.IntegrityError):
        store.record_install_event(install(**{field: None}))
    assert rows(conn, "tel_install_event") == []
    assert not conn.in_transaction


# --- the skill version ---------------------------------------------------------------------------


def test_skill_version_is_unique_on_skill_and_version(conn: sqlite3.Connection) -> None:
    store = new_store(conn)
    assert store.record_skill_version(version()) is True
    assert store.record_skill_version(version()) is False
    assert store.record_skill_version(version(sha256="ef" * 32, released_at="2027-01-01")) is False
    assert store.record_skill_version(version(version="1.3.0")) is True
    assert store.record_skill_version(version(skill_key="beta")) is True
    pairs = [(r["skill_key"], r["version"]) for r in rows(conn, "tel_skill_version")]
    assert sorted(pairs) == [("alpha", "1.2.0"), ("alpha", "1.3.0"), ("beta", "1.2.0")]


def test_the_first_skill_version_row_wins_over_a_replay_with_other_content(
    conn: sqlite3.Connection,
) -> None:
    assert insert_skill_version(conn, version(), "id-first") is True
    assert (
        insert_skill_version(conn, version(sha256=None, released_at="2027-01-01"), "id-2") is False
    )
    stored = rows(conn, "tel_skill_version")
    assert [(r["id"], r["sha256"], r["released_at"]) for r in stored] == [
        ("id-first", "cd" * 32, "2026-11-20T08:00:00.000Z")
    ]


def test_a_skill_version_without_a_sha_is_stored_with_null(conn: sqlite3.Connection) -> None:
    assert new_store(conn).record_skill_version(version(sha256=None)) is True
    assert rows(conn, "tel_skill_version")[0]["sha256"] is None


def test_a_skill_version_without_a_release_time_raises(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        new_store(conn).record_skill_version(version(released_at=None))
    assert rows(conn, "tel_skill_version") == []
    assert not conn.in_transaction


# --- the transaction around each feed ------------------------------------------------------------


@pytest.mark.parametrize("feed", sorted(FEEDS))
def test_both_feeds_survive_a_busy_database_as_store_busy(db_path: Path, feed: str) -> None:
    write, table = FEEDS[feed]
    with closing(open_store(db_path)) as conn:
        conn.execute(f"PRAGMA busy_timeout={FAST_BUSY_MS}")
        store = new_store(conn)
        with held_lock(db_path), pytest.raises(StoreBusy) as caught:
            write(store)
        assert caught.value.retry_after == 2
        assert isinstance(caught.value.__cause__, sqlite3.OperationalError)
        assert not conn.in_transaction
        assert rows(conn, table) == []
        assert write(store) is True  # the lock is gone: the same call now works
        assert len(rows(conn, table)) == 1


@pytest.mark.parametrize("feed", sorted(FEEDS))
def test_a_feed_write_is_committed_and_visible_to_another_connection(
    db_path: Path, feed: str
) -> None:
    write, table = FEEDS[feed]
    with closing(open_store(db_path)) as conn:
        assert write(new_store(conn)) is True
        assert not conn.in_transaction
        with closing(open_store_readonly(db_path)) as reader:
            assert reader.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1


def test_the_raw_user_ref_never_reaches_the_database_file(db_path: Path) -> None:
    with closing(open_store(db_path)) as conn:
        store = new_store(conn)
        assert store.record_install_event(install(user_ref=LONG_USER_REF)) is True
        raw = LONG_USER_REF.encode()
        pseudonym = pseudonymize(LONG_USER_REF, PSEUDONYM_KEY).encode()
        wal = Path(f"{db_path}-wal")
        assert wal.stat().st_size > 0  # the row is in the WAL, so the scan below reads it
        assert scan_tree(db_path.parent, [raw]) == []
        assert wal in scan_tree(db_path.parent, [pseudonym])
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        assert scan_tree(db_path.parent, [raw]) == []
        assert db_path in scan_tree(db_path.parent, [pseudonym])


@pytest.mark.parametrize("feed", sorted(FEEDS))
def test_the_database_files_stay_0600_after_a_feed_write(db_path: Path, feed: str) -> None:
    write, _table = FEEDS[feed]
    with closing(open_store(db_path)) as conn:
        write(new_store(conn))
        for path in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name
