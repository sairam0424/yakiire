"""The one SQLite database: open it with the right settings and apply the schema.

`store_schema.sql` is generated from the section DDL of the build spec and shipped here
unchanged. Every object in it is `IF NOT EXISTS` and the `schema_version` rows are
`INSERT OR IGNORE`, so applying it again is harmless and never rewrites `applied_at`.
"""

import sqlite3
from importlib import resources
from pathlib import Path

BUSY_TIMEOUT_MS = 5000
MEMORY = ":memory:"


def schema_sql() -> str:
    """The packaged schema text."""
    return resources.files("yakiire.core").joinpath("store_schema.sql").read_text(encoding="utf-8")


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create every table and index that is missing and record each module's schema version."""
    conn.executescript(schema_sql())


def open_db(path: Path | str) -> sqlite3.Connection:
    """Open (creating if needed) the database at `path` and make sure the schema exists.

    The parent directory is created with mode 0700 because the database holds usage data.
    Pass ":memory:" for a throwaway database.
    """
    target = str(path)
    if target != MEMORY:
        Path(target).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")
    ensure_schema(conn)
    return conn
