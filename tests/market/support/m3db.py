"""A throwaway database for the tests of milestone M3, and a way to compare it before and after.

- `open_memory_db()` is `core.db.open_db(":memory:")`: the real schema (`store_schema.sql`), the
  row factory and the foreign keys the code under test sees in production, in a database that
  vanishes with the connection.
- `table_rows(conn)` lists every `mk_*` table with all of its rows in rowid order, so a test can
  assert that a refused call, a read or a rollback changed nothing: take the listing before and
  after and compare the two values. Table names come from `sqlite_master`, never from a caller.

A test module that uses this support binds the network guard itself (a `conftest.py` is a judge
file the guards refuse) and imports no guard module.
"""

import sqlite3
from typing import Any

from yakiire.core.db import MEMORY, open_db

__all__ = ["open_memory_db", "table_rows"]

_MK_TABLES = (
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name GLOB 'mk_*' ORDER BY name"
)


def open_memory_db() -> sqlite3.Connection:
    """An in-memory database with the full schema applied; the caller closes it."""
    return open_db(MEMORY)


def table_rows(conn: sqlite3.Connection) -> dict[str, tuple[tuple[Any, ...], ...]]:
    """Table name -> every row as a tuple, for every `mk_*` table, rows in rowid order."""
    names = [str(row[0]) for row in conn.execute(_MK_TABLES).fetchall()]
    return {
        name: tuple(tuple(row) for row in conn.execute(f"SELECT * FROM {name} ORDER BY rowid"))
        for name in names
    }
