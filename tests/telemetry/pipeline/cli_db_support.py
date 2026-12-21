"""Database builders and probes of the rollup and prune CLI tests (S05 M3, unit U9b).

`home_with_batches` makes a state folder through the shipped `telemetry init` and stores the given
record batches in its database, each stamped with its own store time (`received_at` is the STORE
clock, so a late batch is observable). `patch_now` moves the command clock (`cli_pipeline.now_utc`)
so a rollup or a prune runs at a day the test names. The probes read the database through a
read-only connection. Plain helpers: no conftest and no guard module.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.inv_support import StoreClock, ingest, make_store, read_invocations
from yakiire.core.config import db_path
from yakiire.telemetry import cli_pipeline
from yakiire.telemetry.pipeline_types import LogRecord
from yakiire.telemetry.store import open_store

Batch = tuple[str, Sequence[LogRecord]]


def add_batches(home: Path, *batches: Batch) -> None:
    """Store each `(store time, records)` batch in the database of `home` (made when missing)."""
    conn = open_store(db_path(home))
    try:
        clock = StoreClock()
        store = make_store(conn, clock=clock)
        for store_now, records in batches:
            clock.set(store_now)
            ingest(store, records)
    finally:
        conn.close()


def home_with_batches(root: Path, *batches: Batch) -> Path:
    """A state folder made by `telemetry init` whose database holds `batches`."""
    home = support.make_home(root)
    add_batches(home, *batches)
    return home


def patch_now(monkeypatch: pytest.MonkeyPatch, now: str) -> None:
    """Make the commands read `now` (`...T..:..:..mmmZ`) as the current UTC time."""
    monkeypatch.setattr(cli_pipeline, "now_utc", lambda: now)


def _connect(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path(home)}?mode=ro", uri=True)


def rows(home: Path, sql: str, params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
    """The rows of `sql` over the database of `home`, read through a read-only connection."""
    with closing(_connect(home)) as conn:
        return [tuple(row) for row in conn.execute(sql, tuple(params)).fetchall()]


def count(home: Path, table: str) -> int:
    """The number of rows of `table`."""
    return int(rows(home, f"SELECT count(*) FROM {table}")[0][0])


def invocations(home: Path) -> list[dict[str, object]]:
    """Every `tel_invocation` row but its `id` and `built_at`, in a stable order."""
    with closing(_connect(home)) as conn:
        return read_invocations(conn)


def digest(path: Path) -> str:
    """The SHA-256 of the bytes of `path`."""
    return hashlib.sha256(path.read_bytes()).hexdigest()
