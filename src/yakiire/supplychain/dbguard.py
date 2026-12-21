"""One way to run SQL in the security store: a write is one transaction, a failure a `StoreError`.

A `sqlite3.Error` is never passed on as it is: its text can name a value, and a caller that sees it
cannot tell "the store failed" from "nothing found". Every statement of the store and of the
revocation module goes through here, so that a locked database, a missing table or a closed
connection gives `StoreError` with a fixed phrase and no content (S12G-6, S12 6.5).
Standard library plus the errors of this package.
"""

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any, Protocol

from yakiire.supplychain.errors import StoreError

__all__ = ["IdSource", "problem_of", "read_rows", "write_transaction"]


class IdSource(Protocol):
    """What the store needs to make a row id: `core.ids.UlidGenerator` fits."""

    def new(self) -> str: ...


def problem_of(error: sqlite3.Error) -> str:
    """A fixed phrase for a SQLite failure. The text of the error is never copied."""
    text = str(error).lower()
    if isinstance(error, sqlite3.OperationalError) and ("locked" in text or "busy" in text):
        return "the database is locked by another connection"
    if isinstance(error, sqlite3.IntegrityError):
        return "a row broke a constraint of the store"
    return f"the database failed ({type(error).__name__})"


def read_rows(
    conn: sqlite3.Connection, where: str, sql: str, params: Sequence[object] = ()
) -> list[Any]:
    """All rows of a query; any SQLite failure is a `StoreError`, never an empty answer."""
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error as error:
        raise StoreError(where, problem_of(error)) from None


def _abandon(conn: sqlite3.Connection) -> None:
    """Roll back what is left of a failed transaction. A rollback that fails too adds nothing to
    the error that is being raised, which is the one the caller must see."""
    try:
        conn.rollback()
    except sqlite3.Error:
        return


@contextmanager
def write_transaction(conn: sqlite3.Connection, where: str) -> Iterator[None]:
    """`BEGIN IMMEDIATE`, then commit; any failure rolls everything back.

    A SQLite failure (a lock that outlasts the busy timeout, a constraint, a full disk) becomes
    `StoreError`; any other exception rolls back and is raised as it is.

    SQLite has no nested transaction, so a connection that already has one open is refused with
    `StoreError` BEFORE anything is started: nothing is rolled back and the caller's open
    transaction survives untouched (R-8). Without the check, SQLite refuses the nested `BEGIN` and
    the failure path would roll back the caller's work before the error is raised.
    """
    try:
        if conn.in_transaction:
            raise StoreError(where, "a transaction is already open")
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            conn.rollback()
            raise
        conn.commit()
    except sqlite3.Error as error:
        _abandon(conn)
        raise StoreError(where, problem_of(error)) from None
