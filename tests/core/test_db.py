"""The schema loads, is idempotent and has the shape the build spec promises."""

import sqlite3
import stat
from pathlib import Path

from yakiire.core.db import BUSY_TIMEOUT_MS, ensure_schema, open_db, schema_sql

# Build spec, wave 1 exit criterion 1: 113 tables, a schema_version row per module S01..S12.
EXPECTED_TABLES = 113
EXPECTED_INDEXES = 272
EXPECTED_MODULES = [f"S{n:02d}" for n in range(1, 13)]


def _count(conn: sqlite3.Connection, kind: str) -> int:
    row = conn.execute("SELECT count(*) FROM sqlite_master WHERE type = ?", (kind,)).fetchone()
    return int(row[0])


def test_packaged_schema_is_the_spec_file() -> None:
    assert schema_sql().startswith("-- yakiire unified store")


def test_schema_has_the_promised_shape() -> None:
    conn = sqlite3.connect(":memory:")
    ensure_schema(conn)
    assert _count(conn, "table") == EXPECTED_TABLES
    assert _count(conn, "index") == EXPECTED_INDEXES
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_applying_twice_changes_nothing(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "yakiire.db")
    first = conn.execute(
        "SELECT module, version, description, applied_at FROM schema_version ORDER BY module"
    ).fetchall()
    ensure_schema(conn)
    second = conn.execute(
        "SELECT module, version, description, applied_at FROM schema_version ORDER BY module"
    ).fetchall()
    assert [tuple(r) for r in first] == [tuple(r) for r in second]  # applied_at is not rewritten
    assert [r["module"] for r in second] == EXPECTED_MODULES
    assert {r["version"] for r in second} == {1}
    assert _count(conn, "table") == EXPECTED_TABLES
    assert _count(conn, "index") == EXPECTED_INDEXES


def test_open_db_sets_the_connection_pragmas(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "yakiire.db")
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == BUSY_TIMEOUT_MS == 5000
    assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL


def test_open_db_creates_a_private_state_directory(tmp_path: Path) -> None:
    target = tmp_path / "home" / "yakiire.db"
    open_db(target).close()
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_a_second_connection_sees_the_same_schema(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    open_db(path).close()
    again = open_db(path)
    assert _count(again, "table") == EXPECTED_TABLES


def test_open_db_in_memory() -> None:
    conn = open_db(":memory:")
    assert _count(conn, "table") == EXPECTED_TABLES
