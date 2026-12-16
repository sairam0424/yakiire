"""S12 step 9, `dbguard` (S12G-6): one way to run SQL, a fixed phrase for every failure.

SQLite text can name a value, a table or a column, so none of it reaches a `StoreError`: a lock,
a broken constraint and every other failure each have a fixed phrase. A write takes the write lock
first (`BEGIN IMMEDIATE`, design review S12G-4), so that the serial check of a feed import reads
inside a transaction nobody else can write in.
"""

import sqlite3
from pathlib import Path

import pytest

from tests.supplychain.store_support import (
    apply_feed,
    db_file,
    feed_text,
    open_home,
    table,
)

MARKER = "zq_marker_7f3a9"
LOCKED = "the database is locked by another connection"


def test_a_failure_that_is_not_a_lock_or_a_constraint_gives_a_fixed_phrase_without_its_text() -> (
    None
):
    from yakiire.supplychain.dbguard import read_rows
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    with pytest.raises(sqlite3.OperationalError, match=MARKER):
        conn.execute(f"SELECT * FROM {MARKER}")

    with pytest.raises(StoreError) as caught:
        read_rows(conn, "demo", f"SELECT * FROM {MARKER}")

    assert caught.value.reason == "store_error"
    assert str(caught.value) == "demo: the database failed (OperationalError)"
    assert MARKER not in str(caught.value)


def test_a_closed_connection_gives_the_fixed_phrase_of_its_class() -> None:
    from yakiire.supplychain.dbguard import read_rows
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    conn.close()

    with pytest.raises(StoreError) as caught:
        read_rows(conn, "demo", "SELECT 1")

    assert str(caught.value) == "demo: the database failed (ProgrammingError)"


def test_a_write_that_fails_rolls_back_and_gives_the_same_fixed_phrase() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE kept (id INTEGER PRIMARY KEY)")

    with pytest.raises(StoreError) as caught, write_transaction(conn, "demo"):
        conn.execute("INSERT INTO kept VALUES (1)")
        conn.execute(f"INSERT INTO {MARKER} VALUES (1)")

    assert str(caught.value) == "demo: the database failed (OperationalError)"
    assert MARKER not in str(caught.value)
    assert conn.in_transaction is False
    assert conn.execute("SELECT COUNT(*) FROM kept").fetchone()[0] == 0


def test_a_broken_constraint_gives_the_constraint_phrase_and_no_value() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    conn.execute(f"CREATE TABLE t_{MARKER} (name TEXT UNIQUE)")
    conn.execute(f"INSERT INTO t_{MARKER} VALUES ('dup-{MARKER}')")
    conn.commit()

    with pytest.raises(StoreError) as caught, write_transaction(conn, "demo"):
        conn.execute(f"INSERT INTO t_{MARKER} VALUES ('dup-{MARKER}')")

    assert str(caught.value) == "demo: a row broke a constraint of the store"
    assert MARKER not in str(caught.value)
    assert conn.in_transaction is False


def test_a_write_transaction_begins_with_the_write_lock(tmp_path: Path) -> None:
    from yakiire.supplychain.dbguard import write_transaction

    conn = open_home(tmp_path)
    seen: list[str] = []
    conn.set_trace_callback(seen.append)

    with write_transaction(conn, "demo"):
        conn.execute("SELECT 1").fetchall()

    assert seen[0] == "BEGIN IMMEDIATE"
    assert seen[-1] == "COMMIT"


def test_a_feed_import_does_not_read_its_state_while_another_writer_holds_the_lock(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError

    conn = open_home(tmp_path)
    conn.execute("PRAGMA busy_timeout = 50")
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    blocker = sqlite3.connect(db_file(tmp_path), timeout=0)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(StoreError) as caught:
            apply_feed(conn, feed_text())
    finally:
        blocker.rollback()
        blocker.close()

    assert str(caught.value) == f"sec_feed_state: {LOCKED}"
    assert not any("sec_feed_state" in statement for statement in seen)
    assert table(conn, "sec_revocation") == []
    assert table(conn, "sec_feed_state") == []
