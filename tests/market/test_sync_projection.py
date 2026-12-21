"""`sync_projection`: one transaction, idempotent, every row and event of a release (S02 4.4).

What is pinned here, against this file's own copy of the unit text:

- the fixture release (always-on `pr-tools`, domain `data-analyst` in area `data`) writes 1 release,
  2 versions, 2 entries, 2 skills, 1 area, 2 initial transitions and 6 events in the order
  release, version (by plugin), tier (by plugin), area; the ids are consumed in the order of
  contract C6 (release, versions, area, transitions, events), asserted as an order and a count,
  never as a literal id;
- a second sync of the same (marketplace, source_commit) is a no-op: `skipped`, no row, no event
  and no id consumed;
- a second release that moves `data-analyst` from domain to core is a graduation that carries the
  digest of its evidence file (bare), writes only the new version, leaves the unchanged plugin's
  `first_release_id` where it was and touches no area; an area-only change is lateral;
- every hash column and every hash in an event is 64 lowercase hex, `PRAGMA foreign_key_check` is
  empty, `areas=None` leaves `mk_areas` untouched and emits no area event;
- an id source that raises on call N, for every N the sync makes, leaves every `mk_*` table
  (`mk_events` included) empty and the connection out of a transaction;
- a connection that is already in a transaction is refused with a `SyncError` (exit code 2), the
  pending write of the caller stays pending, and the same connection syncs after `commit()`.

Mutation check, each turns the named tests red: COMMIT before the events are emitted (the
failing-id test at the event calls), the transitions derived after `insert_release` (the counts
test: no initial transition), no skip of an existing release (the no-op test), the event order
changed (the counts test), the transition `decided_at` taken from the clock (the graduation test).
"""

import re
import sqlite3
from collections.abc import Iterator
from typing import Any, Final

import pytest

from tests.market.support import fixtures, m3db, m3world
from yakiire.market.area import AreaSpec
from yakiire.market.errors import exit_code_of
from yakiire.market.events import (
    CONSUMER_CATALOG,
    EVENT_AREA_CHANGED,
    EVENT_RELEASE_PUBLISHED,
    EVENT_TIER_CHANGED,
    EVENT_VERSION_PUBLISHED,
    StoredEvent,
    emit,
    read_events,
)
from yakiire.market.index import EvidenceRef, MarketIndex, index_sha256
from yakiire.market.index_read import bare_hash
from yakiire.market.sync import SyncError, SyncResult, sync_projection

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = m3world.FIXED_NOW
SECOND_COMMIT: Final = "fedcba9876543210fedcba9876543210fedcba98"
SECOND_GENERATED_AT: Final = "2026-12-21T00:00:00Z"
RELEASE_COMMIT: Final = "00112233445566778899aabbccddeeff00112233"
DIGEST: Final = "ab" * 32
EVIDENCE_PATH: Final = "graduations/data-analyst/2026-12-20-domain-to-core.json"
HEX64: Final = re.compile(r"[0-9a-f]{64}")
# Ids: 1 release, 2 versions, 1 area, 2 transitions, then 6 events.
ID_CALLS: Final = 12
DATA_AREA: Final = AreaSpec(
    name="data", title="Data", reviewers=("@acme/data-team",), description=None
)
COUNTS: Final = {
    "mk_releases": 1,
    "mk_plugin_versions": 2,
    "mk_release_entries": 2,
    "mk_skill_versions": 2,
    "mk_areas": 1,
    "mk_tier_transitions": 2,
    "mk_events": 6,
}


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = m3db.open_memory_db()
    yield db
    db.close()


def _sync(
    conn: sqlite3.Connection,
    ids: m3world.FakeIds,
    index: MarketIndex | None = None,
    *,
    areas: tuple[AreaSpec, ...] | None = (DATA_AREA,),
    release_commit: str | None = RELEASE_COMMIT,
) -> SyncResult:
    return sync_projection(
        conn,
        m3world.make_index() if index is None else index,
        now=NOW,
        new_id=ids,
        release_commit=release_commit,
        areas=areas,
    )


def _count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _events(conn: sqlite3.Connection) -> tuple[StoredEvent, ...]:
    return read_events(conn, CONSUMER_CATALOG, limit=100)


def _column(conn: sqlite3.Connection, sql: str) -> list[Any]:
    return [row[0] for row in conn.execute(sql).fetchall()]


def _graduated_index() -> MarketIndex:
    evidence = EvidenceRef(
        plugin="data-analyst", path=EVIDENCE_PATH, evidence_sha256="sha256:" + DIGEST
    )
    moved = m3world.make_plugin("data-analyst", version="0.4.0", tier="core")
    return m3world.make_index(
        plugins=(m3world.pr_tools(), moved),
        source_commit=SECOND_COMMIT,
        generated_at=SECOND_GENERATED_AT,
        evidence=(evidence,),
    )


def test_fixture_release_projects_every_table_and_event(conn: sqlite3.Connection) -> None:
    index = m3world.make_index()
    result = _sync(conn, m3world.FakeIds(), index)

    assert {table: _count(conn, table) for table in COUNTS} == COUNTS
    assert not result.skipped
    assert (result.versions_added, result.transitions, result.events) == (2, 2, 6)
    release = conn.execute("SELECT * FROM mk_releases").fetchone()
    assert result.release_id == release["release_id"]
    assert release["release_commit"] == RELEASE_COMMIT
    assert release["published_at"] == index.generated_at
    assert release["ingested_at"] == NOW
    assert (release["plugin_count"], release["skill_count"]) == (2, 2)
    names = [event.name for event in _events(conn)]
    assert names == [
        EVENT_RELEASE_PUBLISHED,
        EVENT_VERSION_PUBLISHED,
        EVENT_VERSION_PUBLISHED,
        EVENT_TIER_CHANGED,
        EVENT_TIER_CHANGED,
        EVENT_AREA_CHANGED,
    ]
    versions = [e.payload["plugin"] for e in _events(conn) if e.name == EVENT_VERSION_PUBLISHED]
    tiers = [e.payload for e in _events(conn) if e.name == EVENT_TIER_CHANGED]
    assert versions == ["data-analyst", "pr-tools"]
    assert [(p["plugin"], p["from_tier"], p["kind"]) for p in tiers] == [
        ("data-analyst", None, "initial"),
        ("pr-tools", None, "initial"),
    ]
    decided = _column(conn, "SELECT decided_at FROM mk_tier_transitions")
    assert decided == [index.generated_at] * 2


def test_ids_are_consumed_in_the_order_of_contract_c6(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    result = _sync(conn, ids)

    release = [result.release_id]
    versions = _column(conn, "SELECT plugin_version_id FROM mk_plugin_versions ORDER BY plugin")
    area = _column(conn, "SELECT area_id FROM mk_areas")
    transitions = _column(conn, "SELECT transition_id FROM mk_tier_transitions ORDER BY plugin")
    events = [event.event_id for event in _events(conn)]
    in_call_order = release + versions + area + transitions + events
    assert in_call_order == sorted(in_call_order)
    assert len(set(in_call_order)) == len(in_call_order) == ids.calls == ID_CALLS


def test_a_second_sync_of_the_same_source_commit_is_a_no_op(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    _sync(conn, ids)
    before, calls = m3db.table_rows(conn), ids.calls

    again = _sync(conn, ids)

    assert again == SyncResult(
        release_id=None, skipped=True, versions_added=0, transitions=0, events=0
    )
    assert m3db.table_rows(conn) == before
    assert ids.calls == calls
    assert not conn.in_transaction


def test_a_domain_to_core_release_is_a_graduation_with_the_evidence_digest(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    first = _sync(conn, ids)
    areas_before = m3db.table_rows(conn)["mk_areas"]
    second_index = _graduated_index()

    second = _sync(conn, ids, second_index, areas=None, release_commit=None)

    assert (second.versions_added, second.transitions, second.events) == (1, 1, 3)
    row = conn.execute(
        "SELECT plugin, from_tier, to_tier, kind, content_hash, evidence_sha256, decided_at"
        " FROM mk_tier_transitions WHERE release_id = ?",
        (second.release_id,),
    ).fetchone()
    moved = next(p for p in second_index.plugins if p.name == "data-analyst")
    assert tuple(row) == (
        "data-analyst",
        "domain",
        "core",
        "graduation",
        bare_hash(moved.content_hash),
        DIGEST,
        SECOND_GENERATED_AT,
    )
    assert m3db.table_rows(conn)["mk_areas"] == areas_before
    kept = conn.execute(
        "SELECT first_release_id FROM mk_plugin_versions WHERE plugin = 'pr-tools'"
    ).fetchone()
    assert kept[0] == first.release_id
    event = [e for e in _events(conn) if e.name == EVENT_TIER_CHANGED][-1]
    assert event.payload["kind"] == "graduation"
    assert event.payload["evidence_sha256"] == DIGEST
    assert (
        conn.execute(
            "SELECT release_commit FROM mk_releases WHERE release_id = ?", (second.release_id,)
        ).fetchone()[0]
        is None
    )


def test_an_area_only_change_is_lateral(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    _sync(conn, ids)
    moved = m3world.make_plugin("data-analyst", version="0.3.1", tier="domain", area="analytics")
    second_index = m3world.make_index(
        plugins=(m3world.pr_tools(), moved),
        source_commit=SECOND_COMMIT,
        generated_at=SECOND_GENERATED_AT,
    )

    second = _sync(conn, ids, second_index, areas=None)

    assert (second.versions_added, second.transitions) == (1, 1)
    row = conn.execute(
        "SELECT from_tier, to_tier, kind, evidence_sha256 FROM mk_tier_transitions"
        " WHERE release_id = ?",
        (second.release_id,),
    ).fetchone()
    assert tuple(row) == ("domain", "domain", "lateral", None)


def test_every_hash_is_bare_hex_and_every_foreign_key_holds(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    _sync(conn, ids)
    _sync(conn, ids, _graduated_index(), areas=None)

    columns = (
        "SELECT index_sha256 FROM mk_releases",
        "SELECT content_hash FROM mk_plugin_versions",
        "SELECT content_hash FROM mk_skill_versions",
        "SELECT content_hash FROM mk_tier_transitions",
        "SELECT evidence_sha256 FROM mk_tier_transitions WHERE evidence_sha256 IS NOT NULL",
    )
    for sql in columns:
        values = _column(conn, sql)
        assert values, sql
        assert all(HEX64.fullmatch(value) for value in values), sql
    digest = _column(conn, "SELECT index_sha256 FROM mk_releases ORDER BY release_id")[0]
    assert digest == index_sha256(m3world.make_index())
    hash_keys = ("content_hash", "index_sha256", "evidence_sha256")
    for event in _events(conn):
        for key in hash_keys:
            value = event.payload.get(key)
            assert value is None or HEX64.fullmatch(str(value)), (event.name, key)
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_without_areas_mk_areas_is_untouched_and_no_area_event(conn: sqlite3.Connection) -> None:
    result = _sync(conn, m3world.FakeIds(), areas=None)

    assert _count(conn, "mk_areas") == 0
    assert result.events == 5
    assert EVENT_AREA_CHANGED not in [event.name for event in _events(conn)]


def test_the_fixture_sync_makes_the_expected_number_of_id_calls(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    _sync(conn, ids)
    assert ids.calls == ID_CALLS


@pytest.mark.parametrize("call", range(1, ID_CALLS + 1))
def test_a_failing_id_source_leaves_no_row_in_any_mk_table(call: int) -> None:
    db = m3db.open_memory_db()
    try:
        with pytest.raises(m3world.PlannedIdFailure):
            _sync(db, m3world.FakeIds(fail_on_call=call))
        assert all(rows == () for rows in m3db.table_rows(db).values())
        assert not db.in_transaction
    finally:
        db.close()


def test_a_connection_in_a_transaction_is_refused(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    emit(conn, EVENT_AREA_CHANGED, {"area": "data", "reviewers_count": 1}, new_id=ids, now=NOW)
    assert conn.in_transaction
    before, calls = m3db.table_rows(conn), ids.calls

    with pytest.raises(SyncError) as refused:
        _sync(conn, ids)

    assert exit_code_of(refused.value) == 2
    assert m3db.table_rows(conn) == before
    assert ids.calls == calls
    assert conn.in_transaction
    conn.commit()
    assert not _sync(conn, ids).skipped
    assert _count(conn, "mk_releases") == 1
