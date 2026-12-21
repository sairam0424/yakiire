"""W5 (R-8): `write_transaction` refuses to nest and never rolls the caller's work back.

SQLite has no nested transaction. The old guard ran `BEGIN IMMEDIATE` blind: inside an open
transaction SQLite refused it, and the failure path then rolled back the CALLER's transaction
before the `StoreError` was raised, so a refused write silently destroyed the work around it. The
guard now looks at `in_transaction` first and refuses with a fixed phrase, touching nothing. A
commit that fails is still a `StoreError` with the phrase of its class and no open transaction.
"""

import sqlite3

import pytest

REFUSED = "demo: a transaction is already open"
LOCKED = "demo: the database is locked by another connection"
MARKER = "zq_marker_w5_9c1e"


def _kept_table(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE kept (id INTEGER PRIMARY KEY)")
    conn.commit()


def _kept_count(conn: sqlite3.Connection) -> int:
    count: int = conn.execute("SELECT COUNT(*) FROM kept").fetchone()[0]
    return count


class _CommitLocked(sqlite3.Connection):
    """A connection whose commit fails the way a lock that outlasts the busy timeout does."""

    def commit(self) -> None:
        raise sqlite3.OperationalError(f"database is locked: {MARKER}")


def test_a_write_inside_an_open_transaction_is_refused_and_the_callers_row_survives() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    _kept_table(conn)
    conn.execute("INSERT INTO kept VALUES (1)")
    assert conn.in_transaction is True
    body_ran: list[bool] = []

    with pytest.raises(StoreError) as caught, write_transaction(conn, "demo"):
        body_ran.append(True)

    assert str(caught.value) == REFUSED
    assert caught.value.reason == "store_error"
    assert body_ran == []
    assert conn.in_transaction is True
    assert _kept_count(conn) == 1
    conn.commit()
    assert _kept_count(conn) == 1


def test_the_refusal_names_no_sql_and_no_sqlite_text() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    _kept_table(conn)
    conn.execute("INSERT INTO kept VALUES (1)")

    with pytest.raises(StoreError) as caught, write_transaction(conn, "demo"):
        pass

    text = str(caught.value).lower()
    assert "begin" not in text
    assert "immediate" not in text
    assert "within a transaction" not in text
    assert "cannot start" not in text


def test_a_nested_write_transaction_is_refused_and_the_outer_one_still_commits() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    _kept_table(conn)
    refusals: list[str] = []

    with write_transaction(conn, "outer"):
        conn.execute("INSERT INTO kept VALUES (1)")
        try:
            with write_transaction(conn, "demo"):
                conn.execute("INSERT INTO kept VALUES (2)")
        except StoreError as error:
            refusals.append(str(error))
        assert conn.in_transaction is True

    assert refusals == [REFUSED]
    assert conn.in_transaction is False
    assert conn.execute("SELECT id FROM kept ORDER BY id").fetchall() == [(1,)]


def test_a_refused_write_leaves_the_connection_usable_for_the_next_write() -> None:
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:")
    _kept_table(conn)
    conn.execute("INSERT INTO kept VALUES (1)")
    with pytest.raises(StoreError), write_transaction(conn, "demo"):
        pass
    conn.rollback()

    with write_transaction(conn, "demo"):
        conn.execute("INSERT INTO kept VALUES (2)")

    assert conn.in_transaction is False
    assert conn.execute("SELECT id FROM kept ORDER BY id").fetchall() == [(2,)]


def test_two_writes_in_a_row_are_not_mistaken_for_nesting() -> None:
    from yakiire.supplychain.dbguard import write_transaction

    conn = sqlite3.connect(":memory:")
    _kept_table(conn)

    with write_transaction(conn, "demo"):
        conn.execute("INSERT INTO kept VALUES (1)")
    assert conn.in_transaction is False
    with write_transaction(conn, "demo"):
        conn.execute("INSERT INTO kept VALUES (2)")

    assert conn.in_transaction is False
    assert _kept_count(conn) == 2


def test_a_commit_that_fails_is_a_store_error_with_the_locked_phrase_and_no_open_transaction() -> (
    None
):
    from yakiire.supplychain.dbguard import write_transaction
    from yakiire.supplychain.errors import StoreError

    conn = sqlite3.connect(":memory:", factory=_CommitLocked)
    conn.execute("CREATE TABLE kept (id INTEGER PRIMARY KEY)")

    with pytest.raises(StoreError) as caught, write_transaction(conn, "demo"):
        conn.execute("INSERT INTO kept VALUES (1)")

    assert str(caught.value) == LOCKED
    assert MARKER not in str(caught.value)
    assert conn.in_transaction is False
    assert _kept_count(conn) == 0
