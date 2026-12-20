"""S05 pipeline M1, unit U12: `open_store` and `open_store_readonly`.

Real files in `tmp_path`, real modes under two umasks, the real SQLite library. The old SQLite case
replaces the stdlib attribute `sqlite3.sqlite_version_info` (a dependency, not the code under test).
No conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.telemetry.pipeline.otlp_fixtures import PSEUDONYM_KEY, t2_body
from yakiire.core.clock import FixedClock
from yakiire.core.errors import ConfigError
from yakiire.telemetry import otlp
from yakiire.telemetry.pipeline_types import DecodeResult
from yakiire.telemetry.store import (
    MIN_SQLITE,
    TelemetryStore,
    open_store,
    open_store_readonly,
    sqlite_version,
)

NOW_MS = 1795687203000
RECEIVE_MS = 1795687203456
DB_MODE = 0o600
DIR_MODE = 0o700


@contextmanager
def umask(value: int) -> Iterator[None]:
    """Run with a process umask and put the old one back."""
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def sidecars(db_file: Path) -> list[Path]:
    return [Path(f"{db_file}-wal"), Path(f"{db_file}-shm")]


def t2_result() -> DecodeResult:
    raw = json.dumps(t2_body()).encode("utf-8")
    return otlp.decode_logs(raw, "application/json", None, receive_ms=RECEIVE_MS)


def new_store(conn: sqlite3.Connection) -> TelemetryStore:
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(NOW_MS))


def count(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()
    return int(row["n"])


@pytest.fixture
def db_file(tmp_path: Path) -> Path:
    return tmp_path / "home" / "telemetry" / "yakiire.db"


@pytest.fixture
def conn(db_file: Path) -> Iterator[sqlite3.Connection]:
    opened = open_store(db_file)
    try:
        yield opened
    finally:
        opened.close()


@pytest.mark.parametrize("mask", [0o022, 0o000])
def test_open_store_creates_the_parent_0700_and_the_files_0600_on_a_fresh_home(
    db_file: Path, mask: int
) -> None:
    assert not db_file.parent.exists()
    with umask(mask):
        opened = open_store(db_file)
    try:
        assert mode_of(db_file.parent) == DIR_MODE
        assert mode_of(db_file) == DB_MODE
        for sidecar in sidecars(db_file):
            if sidecar.exists():
                assert mode_of(sidecar) == DB_MODE
    finally:
        opened.close()


def test_open_store_sets_wal_synchronous_busy_timeout_foreign_keys(
    conn: sqlite3.Connection,
) -> None:
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.row_factory is sqlite3.Row
    assert count(conn, "tel_batch") == 0


def test_wal_and_shm_are_0600_after_a_write(db_file: Path, conn: sqlite3.Connection) -> None:
    for sidecar in sidecars(db_file):
        assert sidecar.exists()
        os.chmod(sidecar, 0o644)  # as if an older process had created them wide
    new_store(conn).ingest(t2_result(), channel="otlp-logs")
    for sidecar in sidecars(db_file):
        assert mode_of(sidecar) == DB_MODE
    assert mode_of(db_file) == DB_MODE


def test_open_store_tightens_a_database_that_exists_with_a_wide_mode(db_file: Path) -> None:
    db_file.parent.mkdir(parents=True)
    db_file.write_bytes(b"")
    os.chmod(db_file, 0o644)
    opened = open_store(db_file)
    try:
        assert mode_of(db_file) == DB_MODE
    finally:
        opened.close()


def test_open_store_keeps_what_an_earlier_open_wrote(db_file: Path) -> None:
    first = open_store(db_file)
    try:
        new_store(first).ingest(t2_result(), channel="otlp-logs")
    finally:
        first.close()
    second = open_store(db_file)
    try:
        assert count(second, "tel_event") == 2
        assert count(second, "tel_batch") == 1
    finally:
        second.close()


def test_open_store_refuses_a_database_path_that_is_a_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.db"
    real.write_bytes(b"")
    link = tmp_path / "link.db"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="cannot prepare the telemetry database"):
        open_store(link)
    assert real.read_bytes() == b""


def test_open_store_refuses_a_parent_that_is_a_file(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_bytes(b"x")
    with pytest.raises(ConfigError):
        open_store(blocker / "yakiire.db")


def test_open_store_readonly_refuses_a_missing_db_and_creates_nothing(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no telemetry database"):
        open_store_readonly(tmp_path / "absent" / "yakiire.db")
    with pytest.raises(ConfigError, match="no telemetry database"):
        open_store_readonly(tmp_path / "yakiire.db")
    with pytest.raises(ConfigError):
        open_store_readonly(":memory:")
    assert list(tmp_path.iterdir()) == []


def test_open_store_readonly_reads_what_open_store_wrote_and_cannot_write(
    db_file: Path, conn: sqlite3.Connection
) -> None:
    new_store(conn).ingest(t2_result(), channel="otlp-logs")
    reader = open_store_readonly(db_file)
    try:
        assert reader.row_factory is sqlite3.Row
        assert count(reader, "tel_event") == 2
        assert count(reader, "tel_session") == 1
        assert reader.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            reader.execute("DELETE FROM tel_event")
        assert count(reader, "tel_event") == 2
    finally:
        reader.close()


def test_open_store_readonly_works_after_the_writer_has_closed(db_file: Path) -> None:
    writer = open_store(db_file)
    try:
        new_store(writer).ingest(t2_result(), channel="otlp-logs")
    finally:
        writer.close()
    reader = open_store_readonly(db_file)
    try:
        assert count(reader, "tel_api_request") == 1
        with pytest.raises(sqlite3.OperationalError):
            reader.execute(
                "INSERT INTO tel_batch (id, received_at, channel) VALUES ('x', 'y', 'spool')"
            )
    finally:
        reader.close()


def test_open_store_readonly_never_applies_the_schema(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()  # a valid, empty database file
    reader = open_store_readonly(empty)
    try:
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            reader.execute("SELECT count(*) FROM tel_batch")
    finally:
        reader.close()


def test_old_sqlite_is_config_error_naming_the_version(
    db_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sqlite3, "sqlite_version_info", (3, 23, 1))
    assert sqlite_version() == (3, 23, 1)
    with pytest.raises(ConfigError, match=r"SQLite 3\.23\.1 is too old"):
        open_store(db_file)


def test_the_running_sqlite_meets_the_minimum_and_has_json_functions(
    conn: sqlite3.Connection,
) -> None:
    assert sqlite_version() >= MIN_SQLITE
    row = conn.execute("SELECT json_extract('{\"a\":7}', '$.a') AS v").fetchone()
    assert row["v"] == 7


def test_memory_database_passes_through() -> None:
    opened = open_store(":memory:")
    try:
        assert opened.row_factory is sqlite3.Row
        assert count(opened, "tel_batch") == 0
        assert opened.execute("PRAGMA journal_mode").fetchone()[0] == "memory"
        assert opened.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        opened.close()
