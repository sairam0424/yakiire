"""CT-11, one database: S02 sync, S03 apply, S12 record and S05 ingest share one `yakiire.db`.

Every connection that writes it is watched: its busy timeout and foreign keys, and afterwards the
file's schema, which must be the one `core.db.open_db` makes. What some of these writers do while a
second process holds a write transaction is checked too.
"""

import re
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest

from tests.contracts import w2_ct_world as world
from tests.market.support import fixtures
from yakiire.core import db as core_db

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

_WRITE: Final = re.compile(
    r"\s*(?:INSERT(?: OR \w+)? INTO|UPDATE(?: OR \w+)?|DELETE FROM)\s+", re.I
)
HOLDER: Final = (
    "import sqlite3, sys\n"
    "conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
    "conn.execute('BEGIN IMMEDIATE')\n"
    "print('held', flush=True)\n"
    "sys.stdin.read()\n"
)
WAIT_LIMIT_S: Final = 30.0


class Watched(sqlite3.Connection):
    """A connection that remembers whether it wrote, and its settings when it closed."""

    target = ""
    wrote = False
    settings: tuple[int, int, str] | None = None

    def see(self, statement: str) -> None:
        if _WRITE.match(statement):
            self.wrote = True

    def measure(self) -> None:
        if self.settings is None and self.wrote:
            values = [
                sqlite3.Connection.execute(self, f"PRAGMA {name}").fetchone()[0]
                for name in ("busy_timeout", "foreign_keys", "journal_mode")
            ]
            self.settings = (int(values[0]), int(values[1]), str(values[2]))

    def close(self) -> None:
        self.measure()
        super().close()


def _watch(monkeypatch: pytest.MonkeyPatch) -> list[Watched]:
    made: list[Watched] = []
    real = sqlite3.connect

    def connect(database: Any, *args: Any, **kwargs: Any) -> Watched:
        conn: Watched = real(database, *args, **{**kwargs, "factory": Watched})
        conn.target = str(database)
        conn.set_trace_callback(conn.see)
        made.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    return made


def _schema(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    sql = "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
    return [tuple(row) for row in conn.execute(sql)]


def _versions(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    columns = [r[1] for r in conn.execute("PRAGMA table_info(schema_version)")]
    kept = ", ".join(c for c in columns if not c.endswith("_at"))
    return sorted(tuple(row) for row in conn.execute(f"SELECT {kept} FROM schema_version"))


def test_four_lanes_write_one_database_with_the_same_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = _watch(monkeypatch)
    home = tmp_path / "state"
    database = home / "yakiire.db"
    cwd = tmp_path / "cwd"
    world.healme_tree(cwd)
    other = world.healme_tree(tmp_path / "other")
    writers: dict[str, list[Watched]] = {}

    def step(lane: str, run: Callable[[], object]) -> None:
        first = len(made)
        run()
        for conn in made[first:]:
            if conn.wrote and "yakiire.db" in conn.target:
                if conn.settings is None:
                    conn.measure()
                writers.setdefault(lane, []).append(conn)

    step("S02", lambda: world.publish_and_sync(tmp_path, monkeypatch, home))
    session = world.lock_session(tmp_path, cwd, home)
    step(
        "S03",
        lambda: world.install_healme(tmp_path, monkeypatch, database, other, plugin="tooling"),
    )
    step("S12", lambda: world.lock_add(session, monkeypatch, "healme"))
    world.telemetry_on(home)
    world.activate(home, "tooling:healme", "session-1")
    step("S05", lambda: world.rollup(home))

    assert sorted(writers) == ["S02", "S03", "S05", "S12"]
    for lane, conns in writers.items():
        for conn in conns:
            assert conn.settings is not None, lane
            assert conn.settings == (core_db.BUSY_TIMEOUT_MS, 1, "wal"), (lane, conn.settings)
    assert core_db.BUSY_TIMEOUT_MS == 5000
    assert [*tmp_path.rglob("yakiire.db")] == [database]

    used = core_db.open_db(database)
    fresh = core_db.open_db(tmp_path / "fresh" / "fresh.db")
    try:
        assert used.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert used.execute("PRAGMA foreign_key_check").fetchall() == []
        assert _schema(used) == _schema(fresh)
        tables = [row for row in _schema(used) if row[0] == "table"]
        created = re.findall(r"^\s*CREATE TABLE IF NOT EXISTS (\w+)", core_db.schema_sql(), re.M)
        assert sorted(str(row[1]) for row in tables) == sorted(created)
        assert _versions(used) == _versions(fresh)
        assert _versions(used)
    finally:
        used.close()
        fresh.close()


def test_behaviour_while_another_process_holds_a_write_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "state"
    database = home / "yakiire.db"
    cwd = tmp_path / "cwd"
    world.healme_tree(cwd)
    root = world.publish_and_sync(tmp_path, monkeypatch, home)
    session = world.lock_session(tmp_path, cwd, home)
    other = world.healme_tree(tmp_path / "other")
    install = world.prepared_install(tmp_path, monkeypatch, database, other)
    writers: dict[str, Callable[[], Any]] = {
        "S02": lambda: world.cli("market", "sync", "--path", str(root), "--home", str(home)),
        "S12": lambda: world.lock_add(session, monkeypatch, "healme"),
    }
    holder = subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", HOLDER, str(database)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "held"
        outcomes = {}
        for lane, run in writers.items():
            started = time.monotonic()
            result = run()
            outcomes[lane] = (
                result.exit_code,
                type(result.exception).__name__,
                time.monotonic() - started,
                result.output[-300:],
            )
        started = time.monotonic()
        report = install()
        install_waited = time.monotonic() - started
    finally:
        holder.communicate(timeout=20)
    for lane, (code, raised, waited, output) in outcomes.items():
        assert waited < WAIT_LIMIT_S, (lane, waited)
        assert code != 0, (lane, output)
        assert raised == "SystemExit", (lane, raised, output)
        assert "Traceback" not in output, (lane, output)
    assert install_waited < WAIT_LIMIT_S
    assert [(o.status, o.reason) for o in report.outcomes] == [("failed", "record_failed")]
    assert report.event_ids == ()
