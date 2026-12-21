"""The T5 fixture of spec section 6 as a stored database and as a state folder (S05 M3 unit U2).

`make_t5_db` builds the T5 rows with `measure_support.build_t5` and stores the measure windows
and the daily rows through the shipped `rollup.refresh_measures`, at the fixed `BUILT_AT` instant.
`make_t5_home` puts such a database and a pseudonym key into a state folder the way the pipeline
commands find them. Plain helpers: no conftest and no guard module.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Final

from tests.telemetry.pipeline.measure_support import BUILT_AT, T5_ROWS, build_t5
from yakiire.core.config import db_path
from yakiire.telemetry.pseudonym import load_or_create_key
from yakiire.telemetry.rollup import refresh_measures
from yakiire.telemetry.store import open_store

#: The days that hold the invocations of the T5 table.
T5_DAYS: Final[frozenset[str]] = frozenset(row.day for row in T5_ROWS)

TELEMETRY_DIR_NAME: Final[str] = "telemetry"
STATE_DIR_NAME: Final[str] = "state"


def make_t5_db(path: Path) -> sqlite3.Connection:
    """A telemetry database at `path` that holds T5 and its stored windows; the caller closes it."""
    conn = open_store(path)
    try:
        build_t5(conn)
        refresh_measures(conn, touched_days=T5_DAYS, now=BUILT_AT)
    except BaseException:
        conn.close()
        raise
    return conn


def make_t5_home(root: Path) -> Path:
    """A state folder `root/state` with the T5 database and a pseudonym key; returns the folder.

    The telemetry folder is made with mode 0700 and the key with mode 0600 by the shipped
    `load_or_create_key`; the database is closed again before the folder is returned.
    """
    home = root / STATE_DIR_NAME
    telemetry_dir = home / TELEMETRY_DIR_NAME
    load_or_create_key(telemetry_dir)
    make_t5_db(db_path(home)).close()
    return home
