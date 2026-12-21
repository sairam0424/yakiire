"""The projection row writers (`yakiire.market.sync_rows`), checked against the real DDL.

What is pinned here, against this file's own copy of S02 4.4 and D11:

- for the fixture index (two plugins, two skills, one area) every column of the five tables, the
  counts of plugins and skills coming from the index, `published_at` taken from the index and
  `ingested_at` from the injected clock, the ids consumed in (plugin, version) and name order;
- every hash column holds bare lowercase hex whichever form the caller passed, and a malformed
  digest is refused before a row is written;
- `find_hash_conflicts` reports EVERY stored (plugin, version) with another hash, sorted, compares
  the version as well as the plugin, and is empty when nothing differs;
- a published row is immutable: an equal re-insert keeps `first_release_id`, a conflicting index
  is refused with no row and no id used, a skill row is kept as stored;
- the tier CHECK, the foreign keys and `PRAGMA foreign_key_check` of the DDL are what refuses a
  bad row, and nothing here commits (a rollback removes every row, an id failure included);
- `upsert_areas` reports a new area or a changed reviewer list only, by name, keeps the area id,
  leaves an unchanged row alone, and updates a title change silently.

Mutation check, each turns the named tests red: the `sha256:` prefix kept in a hash column (the
bare-hex tests), `INSERT OR REPLACE` for a version (the equal re-insert and the mixed tests),
`find_hash_conflicts` keyed on the plugin only (the sorted-conflicts test, which holds a new
version of a stored plugin), only the first conflict returned (the same test), `published_at`
written from `now` (the release-row test) and `is_new` reported for an unchanged area (the
unchanged-area test).
"""

import dataclasses
import re
import sqlite3
from collections.abc import Iterator
from typing import Any, Final

import pytest

from tests.market.support import fixtures, m3db, m3world
from yakiire.market import sync_rows
from yakiire.market.area import AreaSpec
from yakiire.market.errors import VersionContentConflict
from yakiire.market.index import IndexPlugin, MarketIndex
from yakiire.market.index_read import IndexReadError
from yakiire.market.sync_rows import AreaChange, HashConflict

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = m3world.FIXED_NOW
LATER: Final = "2026-12-22T10:00:00Z"
COMMIT: Final = "fedcba9876543210fedcba9876543210fedcba98"
OTHER_COMMIT: Final = "00112233445566778899aabbccddeeff00112233"
DIGEST: Final = "ab" * 32
BARE_HEX: Final = re.compile(r"[0-9a-f]{64}")
HASH_COLUMNS: Final = (
    ("mk_releases", "index_sha256"),
    ("mk_plugin_versions", "content_hash"),
    ("mk_skill_versions", "content_hash"),
)
DATA_REVIEWERS: Final = ("@acme/data-team", "@alice")


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    yield connection
    connection.close()


def fetch(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    return [dict(row) for row in conn.execute(sql, params)]


def versioned(name: str, version: str, digit: str, **fields: Any) -> IndexPlugin:
    """A plugin whose hash is 64 times `digit`, so a test can say which hash it means."""
    return m3world.make_plugin(name, version=version, content_hash="sha256:" + digit * 64, **fields)


def project(
    conn: sqlite3.Connection,
    index: MarketIndex,
    ids: m3world.FakeIds,
    *,
    now: str = NOW,
) -> str:
    """The four release writers in the order the sync calls them; returns the release id."""
    release_id = ids()
    sync_rows.insert_release(
        conn,
        index,
        release_id=release_id,
        release_commit=COMMIT,
        index_sha256="sha256:" + DIGEST,
        now=now,
    )
    sync_rows.upsert_plugin_versions(conn, index, release_id=release_id, new_id=ids)
    sync_rows.insert_release_entries(conn, index, release_id=release_id)
    sync_rows.upsert_skill_versions(conn, index)
    return release_id


def area(
    name: str = "data", title: str = "Data", reviewers: tuple[str, ...] = DATA_REVIEWERS
) -> AreaSpec:
    return AreaSpec(name=name, title=title, reviewers=reviewers, description=None)


# --- the rows of the fixture index ------------------------------------------------------------


def test_release_row_takes_published_at_from_the_index(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    release_id = project(conn, index, m3world.FakeIds())
    row = fetch(conn, "SELECT published_at, ingested_at FROM mk_releases")[0]
    assert row["published_at"] != row["ingested_at"]
    assert fetch(conn, "SELECT * FROM mk_releases") == [
        {
            "release_id": release_id,
            "marketplace": m3world.MARKETPLACE_NAME,
            "source_commit": index.source_commit,
            "release_commit": COMMIT,
            "index_sha256": DIGEST,
            "published_at": m3world.DEFAULT_GENERATED_AT,
            "ingested_at": NOW,
            "plugin_count": 2,
            "skill_count": 2,
        }
    ]


def test_release_counts_come_from_the_index(conn: sqlite3.Connection) -> None:
    many = tuple(m3world.make_skill("wide", f"skill-{number}") for number in range(3))
    index = m3world.make_index(
        plugins=[m3world.make_plugin("wide", skills=many), m3world.make_plugin("bare", skills=())]
    )
    project(conn, index, m3world.FakeIds())
    row = fetch(conn, "SELECT plugin_count, skill_count FROM mk_releases")[0]
    assert (row["plugin_count"], row["skill_count"]) == (2, 3)
    assert len(fetch(conn, "SELECT * FROM mk_release_entries")) == 2
    assert len(fetch(conn, "SELECT * FROM mk_skill_versions")) == 3


def test_release_commit_may_be_absent(conn: sqlite3.Connection) -> None:
    sync_rows.insert_release(
        conn,
        m3world.make_index(),
        release_id="r1",
        release_commit=None,
        index_sha256=DIGEST,
        now=NOW,
    )
    assert fetch(conn, "SELECT release_commit FROM mk_releases") == [{"release_commit": None}]


def test_version_rows_and_id_order(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    index = m3world.make_index()
    release_id = project(conn, index, ids)
    rows = fetch(conn, "SELECT * FROM mk_plugin_versions ORDER BY plugin_version_id")
    assert ids.calls == 3
    assert [(row["plugin"], row["version"]) for row in rows] == [
        ("data-analyst", "0.3.0"),
        ("pr-tools", "1.0.0"),
    ]
    assert [row["has_scripts"] for row in rows] == [1, 0]
    by_name = {plugin.name: plugin for plugin in index.plugins}
    for row in rows:
        plugin = by_name[row["plugin"]]
        assert row["content_hash"] == plugin.content_hash.removeprefix("sha256:")
        assert row["tag"] == plugin.tag
        assert row["first_release_id"] == release_id
        assert row["first_released_at"] == index.generated_at
        assert row["skill_count"] == len(plugin.skills)
        assert row["listing_chars"] == plugin.listing_chars


def test_entry_rows_hold_tier_area_and_path(conn: sqlite3.Connection) -> None:
    release_id = project(conn, m3world.make_index(), m3world.FakeIds())
    assert fetch(conn, "SELECT * FROM mk_release_entries ORDER BY plugin") == [
        {
            "release_id": release_id,
            "plugin": "data-analyst",
            "version": "0.3.0",
            "tier": "domain",
            "area": "data",
            "path": "plugins/domain/data/data-analyst",
        },
        {
            "release_id": release_id,
            "plugin": "pr-tools",
            "version": "1.0.0",
            "tier": "always-on",
            "area": None,
            "path": "plugins/always-on/pr-tools",
        },
    ]


def test_skill_rows_hold_the_skill_columns(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    project(conn, index, m3world.FakeIds())
    rows = fetch(conn, "SELECT * FROM mk_skill_versions ORDER BY plugin")
    assert [(row["plugin"], row["version"], row["skill"]) for row in rows] == [
        ("data-analyst", "0.3.0", "run-query"),
        ("pr-tools", "1.0.0", "review-pr"),
    ]
    query = rows[0]
    source = index.plugins[0].skills[0]
    assert query["qualified"] == "data-analyst:run-query"
    assert query["content_hash"] == source.content_hash.removeprefix("sha256:")
    assert query["description_chars"] == len(source.description)
    assert (query["listing_chars"], query["lines"], query["has_scripts"]) == (90, 5, 1)
    assert rows[1]["has_scripts"] == 0


def test_description_chars_counts_characters_not_bytes(conn: sqlite3.Connection) -> None:
    skill = m3world.make_skill("accents", "demo", description="\u00e9" * 5)
    index = m3world.make_index(plugins=[m3world.make_plugin("accents", skills=[skill])])
    project(conn, index, m3world.FakeIds())
    rows = fetch(conn, "SELECT description_chars FROM mk_skill_versions")
    assert rows == [{"description_chars": 5}]


# --- hashes are stored bare -------------------------------------------------------------------


@pytest.mark.parametrize(("table", "column"), HASH_COLUMNS)
def test_every_hash_column_is_bare_lowercase_hex(
    conn: sqlite3.Connection, table: str, column: str
) -> None:
    project(conn, m3world.make_index(), m3world.FakeIds())
    values = [row[column] for row in fetch(conn, f"SELECT {column} FROM {table}")]
    assert len(values) >= 1
    assert all(BARE_HEX.fullmatch(value) for value in values)


def test_a_bare_or_prefixed_digest_gives_the_same_row(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    for number, digest in enumerate((DIGEST, "sha256:" + DIGEST)):
        sync_rows.insert_release(
            conn,
            dataclasses.replace(index, source_commit=f"{number}" * 40),
            release_id=f"r{number}",
            release_commit=None,
            index_sha256=digest,
            now=NOW,
        )
    stored = [row["index_sha256"] for row in fetch(conn, "SELECT index_sha256 FROM mk_releases")]
    assert stored == [DIGEST, DIGEST]


@pytest.mark.parametrize("digest", ["AB" * 32, "ab" * 31, "sha256:sha256:" + DIGEST, ""])
def test_a_malformed_digest_is_refused_before_a_row_is_written(
    conn: sqlite3.Connection, digest: str
) -> None:
    before = m3db.table_rows(conn)
    with pytest.raises(IndexReadError):
        sync_rows.insert_release(
            conn,
            m3world.make_index(),
            release_id="r1",
            release_commit=None,
            index_sha256=digest,
            now=NOW,
        )
    assert m3db.table_rows(conn) == before


def test_release_exists_tells_marketplace_and_commit_apart(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    assert not sync_rows.release_exists(conn, index.marketplace, index.source_commit)
    project(conn, index, m3world.FakeIds())
    assert sync_rows.release_exists(conn, index.marketplace, index.source_commit)
    assert not sync_rows.release_exists(conn, "other-market", index.source_commit)
    assert not sync_rows.release_exists(conn, index.marketplace, OTHER_COMMIT)


# --- hash conflicts ---------------------------------------------------------------------------


def test_no_conflict_in_an_empty_database_or_for_equal_hashes(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    assert sync_rows.find_hash_conflicts(conn, index) == ()
    project(conn, index, m3world.FakeIds())
    assert sync_rows.find_hash_conflicts(conn, index) == ()


def test_one_conflict_names_both_hashes_bare(conn: sqlite3.Connection) -> None:
    stored = m3world.make_index(plugins=[versioned("alpha", "1.0.0", "a")])
    project(conn, stored, m3world.FakeIds())
    changed = m3world.make_index(plugins=[versioned("alpha", "1.0.0", "b")])
    assert sync_rows.find_hash_conflicts(conn, changed) == (
        HashConflict(
            plugin="alpha", version="1.0.0", expected_hash="a" * 64, observed_hash="b" * 64
        ),
    )


def test_every_conflict_is_reported_sorted_and_a_new_version_is_not_one(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    release_id = ids()
    sync_rows.insert_release(
        conn,
        m3world.make_index(),
        release_id=release_id,
        release_commit=None,
        index_sha256=DIGEST,
        now=NOW,
    )
    stored = m3world.make_index(
        plugins=[
            versioned("zeta", "1.0.0", "a"),
            versioned("alpha", "2.0.0", "b"),
            versioned("alpha", "1.0.0", "c"),
        ]
    )
    sync_rows.upsert_plugin_versions(conn, stored, release_id=release_id, new_id=ids)
    candidate = m3world.make_index(
        plugins=[
            versioned("zeta", "1.0.0", "1"),
            versioned("alpha", "3.0.0", "2"),
            versioned("alpha", "2.0.0", "3"),
            versioned("alpha", "1.0.0", "4"),
            versioned("beta", "1.0.0", "5"),
        ]
    )
    assert sync_rows.find_hash_conflicts(conn, candidate) == (
        HashConflict("alpha", "1.0.0", "c" * 64, "4" * 64),
        HashConflict("alpha", "2.0.0", "b" * 64, "3" * 64),
        HashConflict("zeta", "1.0.0", "a" * 64, "1" * 64),
    )


# --- published rows are immutable -------------------------------------------------------------


def test_versions_are_inserted_sorted_by_plugin_and_version(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    index = m3world.make_index(
        plugins=[
            versioned("beta", "1.0.0", "1"),
            versioned("alpha", "2.0.0", "2"),
            versioned("alpha", "1.0.0", "3"),
        ]
    )
    release_id = ids()
    sync_rows.insert_release(
        conn, index, release_id=release_id, release_commit=None, index_sha256=DIGEST, now=NOW
    )
    inserted = sync_rows.upsert_plugin_versions(conn, index, release_id=release_id, new_id=ids)
    expected = (("alpha", "1.0.0"), ("alpha", "2.0.0"), ("beta", "1.0.0"))
    assert inserted == expected
    rows = fetch(conn, "SELECT plugin, version FROM mk_plugin_versions ORDER BY plugin_version_id")
    assert tuple((row["plugin"], row["version"]) for row in rows) == expected
    assert ids.calls == 4


def test_an_equal_re_insert_keeps_first_release_id(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    first = m3world.make_index()
    first_release = project(conn, first, ids)
    before = fetch(conn, "SELECT * FROM mk_plugin_versions ORDER BY plugin")
    second = dataclasses.replace(
        first, source_commit=OTHER_COMMIT, generated_at="2026-12-21T00:00:00Z"
    )
    second_release = ids()
    sync_rows.insert_release(
        conn, second, release_id=second_release, release_commit=None, index_sha256=DIGEST, now=LATER
    )
    inserted = sync_rows.upsert_plugin_versions(conn, second, release_id=second_release, new_id=ids)
    assert inserted == ()
    assert fetch(conn, "SELECT * FROM mk_plugin_versions ORDER BY plugin") == before
    assert {row["first_release_id"] for row in before} == {first_release}
    assert ids.calls == 4


def test_only_the_missing_version_is_inserted_and_the_old_one_stays(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    first_release = project(conn, m3world.make_index(plugins=[versioned("old", "1.0.0", "a")]), ids)
    second = m3world.make_index(
        plugins=[versioned("old", "1.0.0", "a"), versioned("fresh", "1.0.0", "b")],
        source_commit=OTHER_COMMIT,
        generated_at="2026-12-21T00:00:00Z",
    )
    second_release = project(conn, second, ids)
    rows = fetch(conn, "SELECT * FROM mk_plugin_versions ORDER BY plugin")
    assert [(row["plugin"], row["first_release_id"]) for row in rows] == [
        ("fresh", second_release),
        ("old", first_release),
    ]
    assert rows[0]["first_released_at"] == second.generated_at
    assert rows[1]["first_released_at"] == m3world.DEFAULT_GENERATED_AT
    assert len(fetch(conn, "SELECT * FROM mk_release_entries")) == 3


def test_a_conflicting_index_is_refused_with_no_row_and_no_id(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    project(conn, m3world.make_index(plugins=[versioned("old", "1.0.0", "a")]), ids)
    before, calls = m3db.table_rows(conn), ids.calls
    changed = m3world.make_index(
        plugins=[versioned("old", "1.0.0", "b"), versioned("fresh", "1.0.0", "c")],
        source_commit=OTHER_COMMIT,
    )
    with pytest.raises(VersionContentConflict):
        sync_rows.upsert_plugin_versions(conn, changed, release_id="r2", new_id=ids)
    assert m3db.table_rows(conn) == before
    assert ids.calls == calls


def test_a_stored_skill_row_is_kept_as_it_was(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    first = m3world.make_index()
    project(conn, first, ids)
    before = fetch(conn, "SELECT * FROM mk_skill_versions ORDER BY plugin")
    rewritten = m3world.make_skill("pr-tools", "review-pr", description="Changed.", lines=99)
    changed = m3world.make_index(
        plugins=[
            dataclasses.replace(first.plugins[1], skills=(rewritten,)),
            first.plugins[0],
        ]
    )
    sync_rows.upsert_skill_versions(conn, changed)
    sync_rows.upsert_skill_versions(conn, changed)
    assert fetch(conn, "SELECT * FROM mk_skill_versions ORDER BY plugin") == before


# --- the constraints of the DDL do the refusing -----------------------------------------------


def test_the_tier_check_of_the_ddl_refuses_an_unknown_tier(conn: sqlite3.Connection) -> None:
    index = m3world.make_index(plugins=[m3world.make_plugin("odd", tier="bogus")])
    release_id = "r1"
    sync_rows.insert_release(
        conn, index, release_id=release_id, release_commit=None, index_sha256=DIGEST, now=NOW
    )
    sync_rows.upsert_plugin_versions(conn, index, release_id=release_id, new_id=m3world.FakeIds())
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        sync_rows.insert_release_entries(conn, index, release_id=release_id)
    assert fetch(conn, "SELECT * FROM mk_release_entries") == []


def test_entries_need_their_release_and_their_version(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        sync_rows.insert_release_entries(conn, index, release_id="missing")
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        sync_rows.upsert_skill_versions(conn, index)
    assert m3db.table_rows(conn)["mk_skill_versions"] == ()


def test_two_releases_leave_no_foreign_key_violation(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    first = m3world.make_index()
    project(conn, first, ids)
    project(conn, dataclasses.replace(first, source_commit=OTHER_COMMIT), ids)
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert len(fetch(conn, "SELECT * FROM mk_releases")) == 2
    assert len(fetch(conn, "SELECT * FROM mk_release_entries")) == 4
    assert len(fetch(conn, "SELECT * FROM mk_plugin_versions")) == 2


def test_nothing_commits_so_a_rollback_removes_every_row(conn: sqlite3.Connection) -> None:
    empty = m3db.table_rows(conn)
    project(conn, m3world.make_index(), m3world.FakeIds())
    sync_rows.upsert_areas(conn, [area()], source_commit=COMMIT, now=NOW, new_id=m3world.FakeIds())
    assert conn.in_transaction
    assert m3db.table_rows(conn) != empty
    conn.rollback()
    assert m3db.table_rows(conn) == empty


def test_an_id_failure_leaves_rows_for_the_callers_rollback(conn: sqlite3.Connection) -> None:
    empty = m3db.table_rows(conn)
    ids = m3world.FakeIds(fail_on_call=3)
    index = m3world.make_index()
    release_id = ids()
    sync_rows.insert_release(
        conn, index, release_id=release_id, release_commit=None, index_sha256=DIGEST, now=NOW
    )
    with pytest.raises(m3world.PlannedIdFailure):
        sync_rows.upsert_plugin_versions(conn, index, release_id=release_id, new_id=ids)
    assert len(fetch(conn, "SELECT * FROM mk_plugin_versions")) == 1
    conn.rollback()
    assert m3db.table_rows(conn) == empty


# --- areas ------------------------------------------------------------------------------------


def test_a_new_area_is_written_and_reported(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    changes = sync_rows.upsert_areas(conn, [area()], source_commit=COMMIT, now=NOW, new_id=ids)
    assert changes == (AreaChange(area="data", reviewers_count=2, is_new=True),)
    assert ids.calls == 1
    rows = fetch(conn, "SELECT * FROM mk_areas")
    assert len(rows) == 1
    area_id = rows[0].pop("area_id")
    assert area_id
    assert rows == [
        {
            "name": "data",
            "title": "Data",
            "reviewers_json": '["@acme/data-team","@alice"]',
            "source_commit": COMMIT,
            "updated_at": NOW,
        }
    ]


def test_area_ids_follow_the_names_not_the_input_order(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    changes = sync_rows.upsert_areas(
        conn,
        [area("web"), area("data"), area("ops")],
        source_commit=COMMIT,
        now=NOW,
        new_id=ids,
    )
    assert [change.area for change in changes] == ["data", "ops", "web"]
    assert all(change.is_new for change in changes)
    rows = fetch(conn, "SELECT name FROM mk_areas ORDER BY area_id")
    assert [row["name"] for row in rows] == ["data", "ops", "web"]
    assert ids.calls == 3


def test_an_unchanged_area_is_not_reported_and_not_touched(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    sync_rows.upsert_areas(conn, [area()], source_commit=COMMIT, now=NOW, new_id=ids)
    before = m3db.table_rows(conn)
    again = sync_rows.upsert_areas(
        conn, [area()], source_commit=OTHER_COMMIT, now=LATER, new_id=ids
    )
    assert again == ()
    assert m3db.table_rows(conn) == before
    assert ids.calls == 1


def test_reviewer_changes_are_reported_and_other_changes_are_not(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    sync_rows.upsert_areas(
        conn,
        [area("data"), area("ops"), area("web", title="Web")],
        source_commit=COMMIT,
        now=NOW,
        new_id=ids,
    )
    first = {row["name"]: row for row in fetch(conn, "SELECT * FROM mk_areas")}
    three = (*DATA_REVIEWERS, "@bob")
    changes = sync_rows.upsert_areas(
        conn,
        [area("web", title="Website"), area("ops"), area("ml"), area("data", reviewers=three)],
        source_commit=OTHER_COMMIT,
        now=LATER,
        new_id=ids,
    )
    assert changes == (
        AreaChange(area="data", reviewers_count=3, is_new=False),
        AreaChange(area="ml", reviewers_count=2, is_new=True),
    )
    assert ids.calls == 4
    second = {row["name"]: row for row in fetch(conn, "SELECT * FROM mk_areas")}
    assert second["ops"] == first["ops"]
    assert second["data"]["area_id"] == first["data"]["area_id"]
    assert second["data"]["reviewers_json"] == '["@acme/data-team","@alice","@bob"]'
    assert (second["data"]["source_commit"], second["data"]["updated_at"]) == (OTHER_COMMIT, LATER)
    assert second["web"]["title"] == "Website"
    assert second["web"]["area_id"] == first["web"]["area_id"]
    assert second["web"]["reviewers_json"] == first["web"]["reviewers_json"]


def test_the_result_types_are_frozen() -> None:
    conflict = HashConflict("p", "1", "a" * 64, "b" * 64)
    change = AreaChange("data", 2, is_new=True)
    conflict_field, change_field = "plugin", "is_new"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(conflict, conflict_field, "q")
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(change, change_field, False)
