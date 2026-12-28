"""CT-13, ids and time: what one lane writes, the next can read and order.

After every lane has written the one database, each primary key named `id` or `*_id` in it holds
a ULID made by `core.ids` (the ledger adds its successor rule), each timestamp parses with
`core.clock.parse_utc`, and the S05 drain
takes the install events in `(ts, id)` order, which is their order in time.
"""

import re
import sqlite3
from pathlib import Path
from typing import Final, Literal

import pytest

from tests.contracts import w2_ct_world as world
from tests.market.support import fixtures
from yakiire.core import ids
from yakiire.core.clock import parse_utc

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

_STAMPED: Final = re.compile(r'"(ts|[a-z_]+_at|[a-z_]+_ts)"\s*:\s*"([^"]+)"')


def _file_times(folder: Path) -> list[tuple[str, str, str]]:
    """`(file, key, value)` for each time written into a file of the state folder or the lock."""
    found = []
    for path in folder.rglob("*"):
        if path.is_file() and not path.name.startswith("yakiire.db"):
            text = path.read_bytes().decode("utf-8", errors="replace")
            found += [(path.name, key, value) for key, value in _STAMPED.findall(text)]
    return found


def _columns(conn: sqlite3.Connection) -> list[tuple[str, str, bool]]:
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    return [
        (table, str(column[1]), bool(column[5]))
        for table in tables
        for column in conn.execute(f"PRAGMA table_info({table})")
    ]


def _is_time(column: str) -> bool:
    return column == "ts" or column.endswith(("_at", "_ts"))


def test_every_primary_key_id_is_a_ulid_every_time_parses_and_the_drain_keeps_time_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued: set[str] = set()
    make = ids.UlidGenerator.new

    def watched(self: ids.UlidGenerator) -> str:
        value = make(self)
        issued.add(value)
        return value

    monkeypatch.setattr(ids.UlidGenerator, "new", watched)
    home = tmp_path / "state"
    database = home / "yakiire.db"
    cwd = tmp_path / "cwd"
    world.healme_tree(cwd)
    other = world.healme_tree(tmp_path / "other")
    world.publish_and_sync(tmp_path, monkeypatch, home)
    session = world.lock_session(tmp_path, cwd, home)
    added = world.lock_add(session, monkeypatch, "healme")
    assert added.exit_code == 0, (added.output, added.exception)
    agents: tuple[Literal["codex", "cursor", "opencode"], ...] = ("codex", "cursor", "opencode")
    world.install_healme(tmp_path, monkeypatch, database, other, agents=agents, plugin="tooling")
    world.telemetry_on(home)
    world.activate(home, "tooling:healme", "session-1")
    world.rollup(home)

    written = _file_times(home)
    assert written
    for name, key, value in written:
        assert parse_utc(value) >= 0, (name, key, value)

    conn = sqlite3.connect(database)
    try:
        made: dict[str, int] = {}
        times: dict[str, int] = {}
        not_ulid: set[str] = set()
        for table, column, is_key in _columns(conn):
            sql = f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL AND {column} <> ''"
            for (value,) in conn.execute(sql):
                if not isinstance(value, str):
                    continue
                if _is_time(column):
                    assert parse_utc(value) >= 0, (table, column, value)
                    times[table] = times.get(table, 0) + 1
                if is_key and (column == "id" or column.endswith("_id")):
                    if ids.is_ulid(value):
                        made[table] = made.get(table, 0) + 1
                        assert value in issued, (table, column, value)
                    else:
                        not_ulid.add(f"{table}.{column}")
        assert made and times
        assert not not_ulid, not_ulid
        events = conn.execute("SELECT id, ts FROM ins_event").fetchall()
        drained = [
            r[0] for r in conn.execute("SELECT event_key FROM tel_install_event ORDER BY id")
        ]
    finally:
        conn.close()
    assert len(events) >= len(agents)
    in_time = [key for key, _ in sorted(events, key=lambda row: (parse_utc(row[1]), row[0]))]
    assert drained == in_time
    assert [key for key, _ in sorted(events, key=lambda row: (row[1], row[0]))] == in_time

    # The second form and the millisecond form of one second, made so that text order and id order
    # both disagree with time order.
    later, sooner = ids.new_ulid(), ids.new_ulid()
    conn = sqlite3.connect(database)
    try:
        for event_id, ts in ((later, "2027-01-01T00:00:00.500Z"), (sooner, "2027-01-01T00:00:00Z")):
            conn.execute(
                "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, version,"
                " source_sha256, actor) SELECT ?, ?, kind, agent, plugin, skill, ?,"
                " source_sha256, actor FROM ins_event ORDER BY id LIMIT 1",
                (event_id, ts, event_id),
            )
        conn.commit()
    finally:
        conn.close()
    world.rollup(home)
    conn = sqlite3.connect(database)
    try:
        sql = "SELECT event_key FROM tel_install_event WHERE event_key IN (?, ?) ORDER BY id"
        assert [r[0] for r in conn.execute(sql, (later, sooner))] == [sooner, later]
    finally:
        conn.close()
