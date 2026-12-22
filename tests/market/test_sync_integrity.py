"""A conflicting content hash is refused and recorded, never projected (S02 4.4, D11).

What is pinned here, against this file's own copy of the unit text:

- `(pr-tools, 1.0.0)` synced again with another hash raises `VersionContentConflict` (exit code 2)
  and every `mk_*` table except `mk_events` is byte-identical afterwards: no release, no version,
  no entry, no transition, not even the new plugin the same index carries;
- exactly one `market.integrity.violation` is committed, in a transaction of its own after the
  rollback, with the stored hash as `expected_hash` and the index hash as `observed_hash`, both
  bare hex, and the events written before stay in place;
- two conflicting plugins give two events sorted by plugin, and the conflict check consumes no id
  but those of the events (it runs before the release id is taken);
- when the event cannot be recorded (the id source raises) the conflict is still raised, chained
  to the cause, and nothing at all changed; a refused sync leaves the connection usable.

Mutation check, each turns the named tests red: the conflict check skipped (the single-conflict
test: the release is written), the integrity event written inside the rolled back transaction
(the event count of the single-conflict test), only the first conflict recorded (the two-plugin
test), the conflicts recorded unsorted (the two-plugin order), the event recording failure
swallowed (the failing-id test).
"""

import sqlite3
from collections.abc import Iterator
from typing import Final

import pytest

from tests.market.support import fixtures, m3db, m3world
from yakiire.market.errors import VersionContentConflict, exit_code_of
from yakiire.market.events import CONSUMER_CATALOG, EVENT_INTEGRITY, StoredEvent, read_events
from yakiire.market.index import IndexPlugin, MarketIndex
from yakiire.market.index_read import bare_hash
from yakiire.market.sync import sync_projection

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = m3world.FIXED_NOW
SECOND_COMMIT: Final = "fedcba9876543210fedcba9876543210fedcba98"
THIRD_COMMIT: Final = "1111111111111111111111111111111111111111"
OTHER_HASH: Final = "cd" * 32
THIRD_HASH: Final = "ef" * 32


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = m3db.open_memory_db()
    yield db
    db.close()


def _sync(conn: sqlite3.Connection, index: MarketIndex, ids: m3world.FakeIds) -> None:
    sync_projection(conn, index, now=NOW, new_id=ids)


def _changed_pr_tools() -> IndexPlugin:
    return m3world.make_plugin(
        "pr-tools", version="1.0.0", tier="always-on", content_hash=f"sha256:{OTHER_HASH}"
    )


def _changed_data_analyst() -> IndexPlugin:
    return m3world.make_plugin(
        "data-analyst",
        version="0.3.0",
        tier="domain",
        area="data",
        content_hash=f"sha256:{THIRD_HASH}",
    )


def _integrity_events(conn: sqlite3.Connection) -> tuple[StoredEvent, ...]:
    return read_events(conn, CONSUMER_CATALOG, limit=100, names=[EVENT_INTEGRITY])


def _seeded(conn: sqlite3.Connection) -> m3world.FakeIds:
    ids = m3world.FakeIds()
    _sync(conn, m3world.make_index(), ids)
    return ids


def test_a_changed_hash_is_refused_and_recorded_once(conn: sqlite3.Connection) -> None:
    ids = _seeded(conn)
    stored = bare_hash(m3world.pr_tools().content_hash)
    extra = m3world.make_plugin("extra-tools", version="1.0.0", tier="core")
    conflicting = m3world.make_index(
        plugins=(_changed_pr_tools(), m3world.data_analyst(), extra), source_commit=SECOND_COMMIT
    )
    before, calls = m3db.table_rows(conn), ids.calls

    with pytest.raises(VersionContentConflict) as refused:
        _sync(conn, conflicting, ids)

    assert exit_code_of(refused.value) == 2
    after = m3db.table_rows(conn)
    assert {t: r for t, r in after.items() if t != "mk_events"} == {
        t: r for t, r in before.items() if t != "mk_events"
    }
    assert after["mk_events"][:-1] == before["mk_events"]
    assert len(after["mk_events"]) == len(before["mk_events"]) + 1
    (event,) = _integrity_events(conn)
    assert dict(event.payload) == {
        "plugin": "pr-tools",
        "version": "1.0.0",
        "expected_hash": stored,
        "observed_hash": OTHER_HASH,
    }
    assert event.created_at == NOW
    assert ids.calls == calls + 1
    assert not conn.in_transaction


def test_two_conflicting_plugins_give_two_events_sorted_by_plugin(
    conn: sqlite3.Connection,
) -> None:
    ids = _seeded(conn)
    conflicting = m3world.make_index(
        plugins=(_changed_pr_tools(), _changed_data_analyst()), source_commit=SECOND_COMMIT
    )
    before, calls = m3db.table_rows(conn), ids.calls

    with pytest.raises(VersionContentConflict):
        _sync(conn, conflicting, ids)

    events = _integrity_events(conn)
    assert [(e.payload["plugin"], e.payload["version"]) for e in events] == [
        ("data-analyst", "0.3.0"),
        ("pr-tools", "1.0.0"),
    ]
    assert [e.payload["observed_hash"] for e in events] == [THIRD_HASH, OTHER_HASH]
    assert [e.payload["expected_hash"] for e in events] == [
        bare_hash(m3world.data_analyst().content_hash),
        bare_hash(m3world.pr_tools().content_hash),
    ]
    assert [e.event_id for e in events] == sorted(e.event_id for e in events)
    after = m3db.table_rows(conn)
    assert after["mk_events"][:-2] == before["mk_events"]
    assert {t: r for t, r in after.items() if t != "mk_events"} == {
        t: r for t, r in before.items() if t != "mk_events"
    }
    assert ids.calls == calls + 2


def test_an_unrecordable_conflict_is_still_raised_with_its_cause(
    conn: sqlite3.Connection,
) -> None:
    _seeded(conn)
    conflicting = m3world.make_index(
        plugins=(_changed_pr_tools(), m3world.data_analyst()), source_commit=SECOND_COMMIT
    )
    before = m3db.table_rows(conn)

    with pytest.raises(VersionContentConflict) as refused:
        _sync(conn, conflicting, m3world.FakeIds(fail_on_call=1))

    assert exit_code_of(refused.value) == 2
    assert isinstance(refused.value.__cause__, m3world.PlannedIdFailure)
    assert m3db.table_rows(conn) == before
    assert not conn.in_transaction


def test_a_refused_sync_leaves_the_connection_usable(conn: sqlite3.Connection) -> None:
    ids = _seeded(conn)
    conflicting = m3world.make_index(
        plugins=(_changed_pr_tools(), m3world.data_analyst()), source_commit=SECOND_COMMIT
    )
    with pytest.raises(VersionContentConflict):
        _sync(conn, conflicting, ids)

    fine = m3world.make_index(
        plugins=(m3world.pr_tools(), m3world.data_analyst()), source_commit=THIRD_COMMIT
    )
    _sync(conn, fine, ids)

    releases = conn.execute("SELECT source_commit FROM mk_releases ORDER BY release_id").fetchall()
    assert [row[0] for row in releases] == [m3world.DEFAULT_SOURCE_COMMIT, THIRD_COMMIT]
