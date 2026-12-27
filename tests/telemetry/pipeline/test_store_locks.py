"""A process that holds the telemetry database must keep SQLite's locks on it.

Closing any descriptor of a file drops every POSIX lock the process holds on that file. When the
store opened the database, `-wal` or `-shm` files only to set their mode, another process could
then believe it was alone, delete the `-wal` file on close, and everything written afterwards was
lost. Each test runs that other process.
"""

import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from yakiire.telemetry.store import open_store

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX advisory locks")

_VISIT = (
    "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
    "c.execute('select count(*) from sqlite_master'); c.close()"
)
_COUNT = (
    "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
    "print(c.execute('select count(*) from lock_probe').fetchone()[0]); c.close()"
)


def other_process(code: str, database: Path) -> str:
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, str(database)],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return done.stdout.strip()


def add_probe_row(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS lock_probe (n INTEGER)")
    conn.execute("INSERT INTO lock_probe VALUES (1)")
    conn.commit()


def test_a_row_written_after_another_process_left_is_still_there(tmp_path: Path) -> None:
    database = tmp_path / "home" / "yakiire.db"
    with closing(open_store(database)) as conn:
        add_probe_row(conn)
        other_process(_VISIT, database)
        add_probe_row(conn)
        assert other_process(_COUNT, database) == "2"


def test_opening_the_same_store_again_keeps_the_first_connection_safe(tmp_path: Path) -> None:
    database = tmp_path / "home" / "yakiire.db"
    with closing(open_store(database)) as first:
        add_probe_row(first)
        with closing(open_store(database)):
            pass
        other_process(_VISIT, database)
        add_probe_row(first)
        assert other_process(_COUNT, database) == "2"


def test_a_database_with_a_wider_mode_is_still_tightened(tmp_path: Path) -> None:
    database = tmp_path / "home" / "yakiire.db"
    with closing(open_store(database)):
        pass
    os.chmod(database, 0o644)
    with closing(open_store(database)):
        assert stat.S_IMODE(os.stat(database).st_mode) == 0o600
