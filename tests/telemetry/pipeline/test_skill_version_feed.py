"""S05 pipeline M2, unit U17b: `sync_skill_versions`, the `tel_skill_version` feed (decision D15).

The marketplace tables (`mk_releases`, `mk_plugin_versions`, `mk_skill_versions`) are filled here
with plain SQL, releases first (foreign keys are on), and every plugin hash differs from every
skill hash and from the release times, so a sync that reads the wrong column is caught. Every
expected value is typed next to its case from the rule of the unit: the key is the qualified name,
the hash is the hash of the skill, the time is the first release time of the plugin version in the
millisecond form, a rerun inserts nothing. The measure that reads the fed rows (`latest_version`)
is run through the public `compute_measures`. The import rule (IC-07) is checked on the syntax tree
of the six M2 modules, and the scanner itself is checked on synthetic sources, so it cannot pass
by finding nothing. The only fakes are a real second connection that holds the write lock (the
busy case) and a trigger that refuses a write (the rollback case). Files live under `tmp_path`. No
guard module is imported.
"""

from __future__ import annotations

import ast
import os
import sqlite3
import stat
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path

import pytest

from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.db import open_db
from yakiire.telemetry.measures import compute_measures
from yakiire.telemetry.pipeline_types import StoreBusy
from yakiire.telemetry.rollup import sync_skill_versions

PLUGIN = "probe-plug"
SKILL = "plug-skill"
QUALIFIED = "probe-plug:plug-skill"
PLUGIN_HASH = "p" * 64  # the hash of a plugin version: never the hash of a skill
SKILL_HASH = "5" * 64
RELEASE_PUBLISHED = "2026-01-01T00:00:00.000Z"  # release times that must never be copied
RELEASE_INGESTED = "2026-01-02T00:00:00.000Z"
FIRST_RELEASED = "2026-12-01T00:00:00Z"
FIRST_RELEASED_MS = "2026-12-01T00:00:00.000Z"
WINDOW_END = "2026-12-10"
SOURCE_DIR = Path(__file__).resolve().parents[3] / "src" / "yakiire" / "telemetry"
M2_MODULES = (
    "invocations",
    "inv_ownership",
    "inv_write",
    "measures",
    "measure_display",
    "rollup",
)
FORBIDDEN_ROOTS = ("yakiire.market", "yakiire.supplychain")
FedRow = tuple[str, str, str | None, str]


def add_release(conn: sqlite3.Connection) -> None:
    """The one release every plugin version points at (a no-op after the first call)."""
    conn.execute(
        "INSERT OR IGNORE INTO mk_releases (release_id, marketplace, source_commit, index_sha256,"
        " published_at, ingested_at, plugin_count, skill_count) VALUES ('rel-1', 'probe-market',"
        " ?, ?, ?, ?, 1, 1)",
        ("a" * 40, "i" * 64, RELEASE_PUBLISHED, RELEASE_INGESTED),
    )


def add_plugin_version(
    conn: sqlite3.Connection,
    plugin: str,
    version: str,
    skills: Mapping[str, str],
    *,
    released_at: str = FIRST_RELEASED,
    plugin_hash: str = PLUGIN_HASH,
) -> None:
    """One plugin version with its skills (`skills` maps a skill name to its hash); committed."""
    add_release(conn)
    conn.execute(
        "INSERT INTO mk_plugin_versions (plugin_version_id, plugin, version, content_hash, tag,"
        " first_release_id, first_released_at, skill_count, has_scripts, listing_chars)"
        " VALUES (?, ?, ?, ?, ?, 'rel-1', ?, ?, 0, 10)",
        (
            f"pv-{plugin}-{version}",
            plugin,
            version,
            plugin_hash,
            f"{plugin}-{version}",
            released_at,
            len(skills),
        ),
    )
    for skill, skill_hash in skills.items():
        conn.execute(
            "INSERT INTO mk_skill_versions (plugin, version, skill, qualified, content_hash,"
            " description_chars, listing_chars, lines, has_scripts)"
            " VALUES (?, ?, ?, ?, ?, 5, 6, 7, 0)",
            (plugin, version, skill, f"{plugin}:{skill}", skill_hash),
        )
    conn.commit()


def fed(conn: sqlite3.Connection) -> list[FedRow]:
    """Every `tel_skill_version` row as (skill_key, version, sha256, released_at), by content."""
    cursor = conn.execute(
        "SELECT skill_key, version, sha256, released_at FROM tel_skill_version"
        " ORDER BY skill_key, version"
    )
    return [(str(row[0]), str(row[1]), row[2], str(row[3])) for row in cursor]


def fed_in_write_order(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    """(skill_key, version) in the order the rows were written (the ids never sort backwards)."""
    cursor = conn.execute("SELECT skill_key, version FROM tel_skill_version ORDER BY id")
    return [(str(row[0]), str(row[1])) for row in cursor]


def mk_rows(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    """The content of the three marketplace tables, to prove that the sync leaves them alone."""
    rows: list[tuple[object, ...]] = []
    for table in ("mk_releases", "mk_plugin_versions", "mk_skill_versions"):
        rows.extend(tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY 1, 2"))
    return rows


@contextmanager
def umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


# --- the mapping --------------------------------------------------------------------------------


def test_a_skill_is_fed_under_its_qualified_name_with_the_first_release_time_in_ms() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    assert sync_skill_versions(conn) == 1
    assert fed(conn) == [(QUALIFIED, "1.0.0", SKILL_HASH, FIRST_RELEASED_MS)]
    assert not conn.in_transaction


def test_the_hash_is_the_hash_of_the_skill_and_never_the_hash_of_the_plugin() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {"alpha": "a" * 64, "beta": "b" * 64})
    assert sync_skill_versions(conn) == 2
    assert [(row[0], row[2]) for row in fed(conn)] == [
        ("probe-plug:alpha", "a" * 64),
        ("probe-plug:beta", "b" * 64),
    ]
    assert PLUGIN_HASH not in {row[2] for row in fed(conn)}


def test_the_time_is_the_first_release_time_of_the_plugin_version_not_a_release_time() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH}, released_at=FIRST_RELEASED)
    sync_skill_versions(conn)
    released = {row[3] for row in fed(conn)}
    assert released == {FIRST_RELEASED_MS}
    assert released.isdisjoint({RELEASE_PUBLISHED, RELEASE_INGESTED})


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ("2026-12-01T00:00:00Z", "2026-12-01T00:00:00.000Z"),
        ("2026-12-01T00:00:00.5Z", "2026-12-01T00:00:00.500Z"),
        ("2026-12-01T00:00:00.123Z", "2026-12-01T00:00:00.123Z"),
        ("2026-12-01T00:00:00.123987Z", "2026-12-01T00:00:00.123Z"),
    ],
)
def test_the_time_is_written_in_the_millisecond_form(stored: str, expected: str) -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH}, released_at=stored)
    sync_skill_versions(conn)
    assert [row[3] for row in fed(conn)] == [expected]


def test_a_version_of_a_plugin_without_skills_feeds_nothing() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {})
    assert sync_skill_versions(conn) == 0
    assert fed(conn) == []


def test_empty_marketplace_tables_feed_nothing_and_leave_no_transaction_open() -> None:
    conn = memory_db()
    result = sync_skill_versions(conn)
    assert result == 0
    assert type(result) is int
    assert fed(conn) == []
    assert not conn.in_transaction


def test_the_sync_leaves_the_marketplace_tables_as_they_were() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    before = mk_rows(conn)
    assert before
    sync_skill_versions(conn)
    assert mk_rows(conn) == before


# --- reruns, new versions, several plugins ------------------------------------------------------


def test_a_rerun_inserts_nothing_and_leaves_every_row_as_it_was() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    assert sync_skill_versions(conn) == 1
    rows = conn.execute("SELECT * FROM tel_skill_version").fetchall()
    assert sync_skill_versions(conn) == 0
    assert [tuple(row) for row in conn.execute("SELECT * FROM tel_skill_version")] == [
        tuple(row) for row in rows
    ]


def test_a_new_version_is_inserted_by_the_next_run_and_the_old_row_keeps_its_id() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    sync_skill_versions(conn)
    first_id = conn.execute("SELECT id FROM tel_skill_version").fetchone()[0]
    add_plugin_version(conn, PLUGIN, "1.1.0", {SKILL: "6" * 64}, released_at="2026-12-05T00:00:00Z")
    assert sync_skill_versions(conn) == 1
    assert fed(conn) == [
        (QUALIFIED, "1.0.0", SKILL_HASH, FIRST_RELEASED_MS),
        (QUALIFIED, "1.1.0", "6" * 64, "2026-12-05T00:00:00.000Z"),
    ]
    assert (
        conn.execute("SELECT id FROM tel_skill_version WHERE version = '1.0.0'").fetchone()[0]
        == first_id
    )


def test_two_plugins_with_a_skill_of_the_same_name_are_two_keys_with_their_own_hashes() -> None:
    conn = memory_db()
    add_plugin_version(conn, "plug-a", "1.0.0", {"shared": "a" * 64}, plugin_hash="x" * 64)
    add_plugin_version(conn, "plug-b", "1.0.0", {"shared": "b" * 64}, plugin_hash="y" * 64)
    assert sync_skill_versions(conn) == 2
    assert fed(conn) == [
        ("plug-a:shared", "1.0.0", "a" * 64, FIRST_RELEASED_MS),
        ("plug-b:shared", "1.0.0", "b" * 64, FIRST_RELEASED_MS),
    ]


def test_the_rows_are_written_by_released_time_then_skill_key_then_version() -> None:
    plan = (  # (plugin, version, skills, released_at)
        ("plug-a", "v0", ("x",), "2026-12-01T00:00:00Z"),
        ("plug-a", "v1", ("y", "x"), "2026-12-02T00:00:00Z"),
        ("plug-c", "v1", ("a",), "2026-12-02T00:00:00Z"),
        ("plug-b", "v1", ("x",), "2026-12-03T00:00:00Z"),
    )
    expected = [
        ("plug-a:x", "v0"),
        ("plug-a:x", "v1"),
        ("plug-a:y", "v1"),
        ("plug-c:a", "v1"),
        ("plug-b:x", "v1"),
    ]
    for rows in (plan, tuple(reversed(plan))):
        conn = memory_db()
        for plugin, version, skills, released_at in rows:
            add_plugin_version(
                conn,
                plugin,
                version,
                {skill: f"{plugin}-{skill}-{version}" for skill in skills},
                released_at=released_at,
            )
        assert sync_skill_versions(conn) == 5
        assert fed_in_write_order(conn) == expected


# --- the version measure reads the fed rows -----------------------------------------------------


def latest_version(conn: sqlite3.Connection) -> object:
    return compute_measures(conn, QUALIFIED, WINDOW_END).data["latest_version"]


def test_measure_10_reads_the_fed_rows_and_the_latest_release_wins_over_the_name() -> None:
    conn = memory_db()
    assert latest_version(conn) is None  # nothing fed yet
    add_plugin_version(
        conn, PLUGIN, "9.0.0", {SKILL: SKILL_HASH}, released_at="2026-01-01T00:00:00Z"
    )
    add_plugin_version(
        conn, PLUGIN, "10.0.0", {SKILL: "6" * 64}, released_at="2026-02-01T00:00:00Z"
    )
    sync_skill_versions(conn)
    assert latest_version(conn) == "10.0.0"  # "9.0.0" is the greater name, "10.0.0" the later one


def test_two_releases_in_one_second_order_by_time_whether_or_not_they_carry_milliseconds() -> None:
    conn = memory_db()
    add_plugin_version(
        conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH}, released_at="2026-12-01T10:00:00Z"
    )
    add_plugin_version(
        conn, PLUGIN, "1.1.0", {SKILL: "6" * 64}, released_at="2026-12-01T10:00:00.500Z"
    )
    sync_skill_versions(conn)
    # as stored text, ".500Z" sorts before "Z"; the millisecond form puts 1.1.0 half a second later
    assert latest_version(conn) == "1.1.0"


# --- bad rows -----------------------------------------------------------------------------------


def test_a_row_whose_time_does_not_parse_is_skipped_and_fed_once_it_is_repaired(
    capsys: pytest.CaptureFixture[str],
) -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    add_plugin_version(conn, PLUGIN, "bad", {SKILL: "6" * 64}, released_at="no-such-time-9f3")
    assert sync_skill_versions(conn) == 1
    assert [(row[0], row[1]) for row in fed(conn)] == [(QUALIFIED, "1.0.0")]
    conn.execute(
        "UPDATE mk_plugin_versions SET first_released_at = '2026-12-02T00:00:00Z'"
        " WHERE version = 'bad'"
    )
    conn.commit()
    assert sync_skill_versions(conn) == 1
    assert [(row[0], row[1]) for row in fed(conn)] == [(QUALIFIED, "1.0.0"), (QUALIFIED, "bad")]
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err == ""


# --- one transaction, failures ------------------------------------------------------------------


def test_a_refused_write_rolls_back_the_earlier_rows_and_a_rerun_finishes_the_job() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "v1", {SKILL: SKILL_HASH}, released_at="2026-12-01T00:00:00Z")
    add_plugin_version(conn, PLUGIN, "v2", {SKILL: "6" * 64}, released_at="2026-12-02T00:00:00Z")
    add_plugin_version(conn, PLUGIN, "v-bad", {SKILL: "7" * 64}, released_at="2026-12-03T00:00:00Z")
    conn.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON tel_skill_version WHEN NEW.version = 'v-bad'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="refused"):
        sync_skill_versions(conn)
    assert fed(conn) == []  # v1 and v2 were written first and are undone
    assert not conn.in_transaction
    conn.execute("DROP TRIGGER refuse")
    assert sync_skill_versions(conn) == 3
    assert [row[1] for row in fed(conn)] == ["v-bad", "v1", "v2"]


def test_a_connection_that_is_already_in_a_transaction_is_a_value_error() -> None:
    conn = memory_db()
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    conn.execute("BEGIN")
    with pytest.raises(ValueError, match="already in a transaction"):
        sync_skill_versions(conn)
    conn.rollback()
    assert fed(conn) == []


def test_a_database_that_is_busy_is_a_store_busy_and_nothing_is_fed(tmp_path: Path) -> None:
    path = tmp_path / "t.db"
    conn = open_db(path)
    add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    conn.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(StoreBusy):
            sync_skill_versions(conn)
        holder.execute("ROLLBACK")
    assert fed(conn) == []
    assert sync_skill_versions(conn) == 1
    conn.close()


def test_the_database_files_stay_0600_after_a_sync(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    names = [db.name, f"{db.name}-wal", f"{db.name}-shm"]
    with umask(0):
        conn = open_db(db)
        conn.execute("PRAGMA journal_mode=WAL").fetchone()
        add_plugin_version(conn, PLUGIN, "1.0.0", {SKILL: SKILL_HASH})
    try:
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077, name  # teeth
        assert sync_skill_versions(conn) == 1
        for name in names:
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600, name
    finally:
        conn.close()


# --- IC-07: the pipeline never imports the marketplace or the supply chain ----------------------


def is_forbidden(name: str) -> bool:
    return any(name == root or name.startswith(f"{root}.") for root in FORBIDDEN_ROOTS)


def absolute_module(node: ast.ImportFrom, package: str) -> str:
    """The dotted module a `from` statement names; a relative one is resolved against `package`."""
    if node.level == 0:
        return node.module or ""
    parts = package.split(".")
    base = parts[: max(len(parts) - (node.level - 1), 0)]
    return ".".join([*base, *([node.module] if node.module else [])])


def forbidden_imports(source: str, package: str = "yakiire.telemetry") -> list[str]:
    """The forbidden modules a source imports: statements, `from yakiire import market`, dynamic."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names if is_forbidden(alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = absolute_module(node, package)
            names = [module, *(f"{module}.{alias.name}" for alias in node.names)]
            found.extend(name for name in names if is_forbidden(name))
        elif isinstance(node, ast.Call):
            callee = node.func
            called = callee.attr if isinstance(callee, ast.Attribute) else getattr(callee, "id", "")
            if called in {"import_module", "__import__"}:
                found.extend(
                    arg.value
                    for arg in node.args
                    if isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and is_forbidden(arg.value)
                )
    return found


@pytest.mark.parametrize(
    "source",
    [
        "import yakiire.market",
        "import yakiire.market.index as idx",
        "import os, yakiire.supplychain",
        "from yakiire.market import tiers",
        "from yakiire.supplychain.scan import run",
        "from yakiire import market",
        "from yakiire import supplychain as chain",
        "from .. import market",
        "from ..market import tiers",
        "import importlib\nimportlib.import_module('yakiire.market.tiers')",
        "__import__('yakiire.supplychain')",
    ],
)
def test_the_import_scanner_finds_every_way_of_importing_the_forbidden_packages(
    source: str,
) -> None:
    assert forbidden_imports(source)


@pytest.mark.parametrize(
    "source",
    [
        "from yakiire.telemetry import store_feeds",
        "from yakiire.core import clock",
        "import yakiire.marketing",
        "from . import store",
        "from .. import core",
        "import importlib\nimportlib.import_module('yakiire.core.db')",
        "x = 'yakiire.market'",
    ],
)
def test_the_import_scanner_passes_every_other_import(source: str) -> None:
    assert forbidden_imports(source) == []


def test_none_of_the_six_m2_modules_imports_the_marketplace_or_the_supply_chain() -> None:
    for name in M2_MODULES:
        path = SOURCE_DIR / f"{name}.py"
        assert path.is_file(), name
        assert forbidden_imports(path.read_text(encoding="utf-8")) == [], name
