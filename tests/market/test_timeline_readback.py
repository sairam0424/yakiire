"""The timeline read back from the module's own tables (`store_timeline`, S02 5.7).

What is pinned here, against this file's own copy of the unit text:

- after a sync of four releases the three stamps match the stored rows as aware UTC datetimes:
  `first_released_at` is the earliest of any version, `hash_first_seen_at` the earliest version
  that has the given hash (a re-release of the same tree does not restart the soak clock), and
  `tier_entered_at` the `decided_at` of the newest transition that is not lateral;
- a lateral move (area only) leaves `tier_entered_at` where it was, a later graduation moves it;
- the hash may be given bare or with its `sha256:` prefix, an unknown hash gives no
  `hash_first_seen_at`, an unknown plugin gives an all-None timeline with no weeks, not an error;
- `weekly_quality` is the last N stored scores of that plugin only, ascending by week, with the
  provisional flag as a bool and a blocked composite as None; `weeks` below 1 raises `StoreError`;
- a read writes nothing and leaves the connection out of a transaction;
- `apply_timeline` replaces only the fields the timeline holds, keeps every other field and the
  evidence's own weeks when the timeline has none, and never changes its input;
- `current_plugins` lists the plugins of the newest release by name, hashes bare.

Mutation check, each turns the named tests red: tier_entered_at over every transition (the lateral
test), hash_first_seen_at without the hash (the stamps test), the weeks newest first (the order
tests), every stored row read instead of the last N (the last-N test), `apply_timeline` writing a
None over a field (the partial and empty tests).
"""

import hashlib
import sqlite3
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, m3db, m3world
from yakiire.market.errors import exit_code_of
from yakiire.market.gate_models import GateEvidence, QualityScore, WeeklyQuality
from yakiire.market.index import TIMESTAMP_FORMAT, IndexPlugin
from yakiire.market.index_read import bare_hash
from yakiire.market.signals import parse_gate_evidence
from yakiire.market.store import StoreError, record_quality_score
from yakiire.market.store_timeline import (
    CurrentPlugin,
    Timeline,
    apply_timeline,
    current_plugins,
    read_timeline,
)
from yakiire.market.sync import sync_projection

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "data-analyst"
FIRST_RELEASE: Final = "2026-11-01T00:00:00Z"
SECOND_RELEASE: Final = "2026-11-10T00:00:00Z"
THIRD_RELEASE: Final = "2026-11-20T00:00:00Z"
LATERAL_RELEASE: Final = "2026-12-01T00:00:00Z"
GRADUATION_RELEASE: Final = "2026-12-10T00:00:00Z"
COMPUTED_AT: Final = "2026-12-21T09:00:00Z"
OLD_HASH: Final = "sha256:" + hashlib.sha256(b"old tree").hexdigest()
NEW_HASH: Final = "sha256:" + hashlib.sha256(b"new tree").hexdigest()
STORE_EXIT: Final = 2


def _at(text: str) -> datetime:
    return datetime.strptime(text, TIMESTAMP_FORMAT).replace(tzinfo=UTC)


def _analyst(version: str, content_hash: str, *, tier: str = "domain") -> IndexPlugin:
    area = "data" if tier == "domain" else None
    return m3world.make_plugin(
        PLUGIN, version=version, tier=tier, area=area, content_hash=content_hash
    )


def _moved_area() -> IndexPlugin:
    return m3world.make_plugin(
        PLUGIN, version="1.2.0", tier="domain", area="analytics", content_hash=NEW_HASH
    )


def _sync(
    conn: sqlite3.Connection,
    ids: m3world.FakeIds,
    plugin: IndexPlugin,
    number: int,
    generated_at: str,
) -> None:
    index = m3world.make_index(
        plugins=(m3world.pr_tools(), plugin),
        source_commit=f"{number:040x}",
        generated_at=generated_at,
    )
    sync_projection(conn, index, now=m3world.FIXED_NOW, new_id=ids)


@pytest.fixture
def world() -> Iterator[tuple[sqlite3.Connection, m3world.FakeIds]]:
    """Four releases: 1.0.0 (old tree), 1.1.0 and 1.2.0 (new tree), then an area-only move."""
    conn = m3db.open_memory_db()
    ids = m3world.FakeIds()
    _sync(conn, ids, _analyst("1.0.0", OLD_HASH), 1, FIRST_RELEASE)
    _sync(conn, ids, _analyst("1.1.0", NEW_HASH), 2, SECOND_RELEASE)
    _sync(conn, ids, _analyst("1.2.0", NEW_HASH), 3, THIRD_RELEASE)
    _sync(conn, ids, _moved_area(), 4, LATERAL_RELEASE)
    try:
        yield conn, ids
    finally:
        conn.close()


def _evidence() -> GateEvidence:
    return parse_gate_evidence(
        (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    )


def _score(composite: float | None, *, provisional: bool = False) -> QualityScore:
    return QualityScore(
        composite=composite,
        provisional=provisional,
        components={"lint": 1.0},
        weights={"lint": 1.0},
    )


def _store_week(
    conn: sqlite3.Connection, ids: m3world.FakeIds, plugin: str, week: date, score: QualityScore
) -> None:
    record_quality_score(
        conn,
        plugin=plugin,
        version="1.2.0",
        content_hash=NEW_HASH,
        week_start=week,
        score=score,
        computed_at=COMPUTED_AT,
        new_id=ids,
    )


def test_the_three_stamps_match_the_stored_rows_as_utc_datetimes(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, _ = world

    tl = read_timeline(conn, PLUGIN, NEW_HASH)

    stored_first = conn.execute(
        "SELECT first_released_at FROM mk_plugin_versions WHERE plugin = ? AND version = ?",
        (PLUGIN, "1.0.0"),
    ).fetchone()[0]
    stored_seen = conn.execute(
        "SELECT first_released_at FROM mk_plugin_versions WHERE plugin = ? AND version = ?",
        (PLUGIN, "1.1.0"),
    ).fetchone()[0]
    stored_entered = conn.execute(
        "SELECT decided_at FROM mk_tier_transitions WHERE plugin = ? AND kind = 'initial'",
        (PLUGIN,),
    ).fetchone()[0]
    assert tl.first_released_at == _at(stored_first) == _at(FIRST_RELEASE)
    assert tl.hash_first_seen_at == _at(stored_seen) == _at(SECOND_RELEASE)
    assert tl.tier_entered_at == _at(stored_entered) == _at(FIRST_RELEASE)
    for stamp in (tl.first_released_at, tl.hash_first_seen_at, tl.tier_entered_at):
        assert stamp is not None
        assert stamp.utcoffset() == timedelta(0)
    assert tl.weekly_quality == ()


def test_a_lateral_move_does_not_move_tier_entered_at_but_a_graduation_does(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, ids = world
    lateral = conn.execute(
        "SELECT decided_at FROM mk_tier_transitions WHERE plugin = ? AND kind = 'lateral'",
        (PLUGIN,),
    ).fetchall()
    assert [row[0] for row in lateral] == [LATERAL_RELEASE]
    assert read_timeline(conn, PLUGIN, NEW_HASH).tier_entered_at == _at(FIRST_RELEASE)

    _sync(conn, ids, _analyst("1.2.0", NEW_HASH, tier="core"), 5, GRADUATION_RELEASE)

    tl = read_timeline(conn, PLUGIN, NEW_HASH)
    kinds = [
        row[0]
        for row in conn.execute(
            "SELECT kind FROM mk_tier_transitions WHERE plugin = ? ORDER BY release_id", (PLUGIN,)
        )
    ]
    assert kinds == ["initial", "lateral", "graduation"]
    assert tl.tier_entered_at == _at(GRADUATION_RELEASE)
    assert tl.first_released_at == _at(FIRST_RELEASE)


def test_the_hash_may_carry_its_prefix_and_an_unknown_hash_has_no_first_seen_stamp(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, _ = world

    assert read_timeline(conn, PLUGIN, bare_hash(NEW_HASH)) == read_timeline(conn, PLUGIN, NEW_HASH)
    other = read_timeline(conn, PLUGIN, "sha256:" + hashlib.sha256(b"never").hexdigest())

    assert other.hash_first_seen_at is None
    assert other.first_released_at == _at(FIRST_RELEASE)
    assert other.tier_entered_at == _at(FIRST_RELEASE)


def test_an_unknown_plugin_gives_an_all_none_timeline_not_an_error(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, _ = world

    assert read_timeline(conn, "no-such-plugin", NEW_HASH) == Timeline(None, None, None, ())
    assert read_timeline(m3db.open_memory_db(), PLUGIN, NEW_HASH) == Timeline(None, None, None, ())


def test_two_weekly_scores_come_back_ascending_with_a_bool_provisional(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, ids = world
    _store_week(conn, ids, PLUGIN, date(2026, 12, 14), _score(0.9))
    _store_week(conn, ids, PLUGIN, date(2026, 12, 7), _score(None, provisional=True))

    weeks = read_timeline(conn, PLUGIN, NEW_HASH).weekly_quality

    assert weeks == (
        WeeklyQuality(date(2026, 12, 7), None, True),
        WeeklyQuality(date(2026, 12, 14), 0.9, False),
    )
    assert all(type(week.provisional) is bool for week in weeks)
    assert all(type(week.week_start) is date for week in weeks)


def test_only_the_last_n_weeks_of_this_plugin_are_read_and_a_read_writes_nothing(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, ids = world
    for week, composite in (
        (date(2026, 12, 14), 0.9),
        (date(2026, 11, 30), 0.6),
        (date(2026, 12, 7), 0.7),
    ):
        _store_week(conn, ids, PLUGIN, week, _score(composite))
    _store_week(conn, ids, "pr-tools", date(2026, 12, 14), _score(0.1))
    conn.commit()
    before = m3db.table_rows(conn)

    last_two = read_timeline(conn, PLUGIN, NEW_HASH, weeks=2).weekly_quality
    everything = read_timeline(conn, PLUGIN, NEW_HASH).weekly_quality

    assert [week.week_start for week in last_two] == [date(2026, 12, 7), date(2026, 12, 14)]
    assert [week.week_start for week in everything] == [
        date(2026, 11, 30),
        date(2026, 12, 7),
        date(2026, 12, 14),
    ]
    assert all(week.composite != 0.1 for week in everything)
    assert m3db.table_rows(conn) == before
    assert conn.in_transaction is False


@pytest.mark.parametrize("weeks", [0, -1, True])
def test_weeks_below_one_is_a_store_error(
    world: tuple[sqlite3.Connection, m3world.FakeIds], weeks: int
) -> None:
    conn, _ = world

    with pytest.raises(StoreError) as caught:
        read_timeline(conn, PLUGIN, NEW_HASH, weeks=weeks)

    assert exit_code_of(caught.value) == STORE_EXIT


def test_apply_timeline_replaces_only_the_fields_the_timeline_holds() -> None:
    held = (WeeklyQuality(date(2026, 12, 7), 0.7, False),)
    ev = replace(_evidence(), weekly_quality=held)
    seen = datetime(2026, 12, 2, tzinfo=UTC)

    nothing = apply_timeline(ev, Timeline(None, None, None, ()))
    partial = apply_timeline(ev, Timeline(None, seen, None, ()))

    assert nothing == ev
    assert partial.hash_first_seen_at == seen
    assert replace(partial, hash_first_seen_at=ev.hash_first_seen_at) == ev
    assert partial.weekly_quality == held


def test_apply_timeline_with_every_field_keeps_all_the_other_evidence() -> None:
    ev = replace(_evidence(), weekly_quality=(WeeklyQuality(date(2026, 11, 30), 0.1, True),))
    tl = Timeline(
        first_released_at=datetime(2026, 10, 1, tzinfo=UTC),
        hash_first_seen_at=datetime(2026, 10, 2, tzinfo=UTC),
        tier_entered_at=datetime(2026, 10, 3, tzinfo=UTC),
        weekly_quality=(WeeklyQuality(date(2026, 12, 7), 0.8, False),),
    )

    result = apply_timeline(ev, tl)

    assert result is not ev
    assert (result.first_released_at, result.hash_first_seen_at, result.tier_entered_at) == (
        tl.first_released_at,
        tl.hash_first_seen_at,
        tl.tier_entered_at,
    )
    assert result.weekly_quality == tl.weekly_quality
    restored = replace(
        result,
        first_released_at=ev.first_released_at,
        hash_first_seen_at=ev.hash_first_seen_at,
        tier_entered_at=ev.tier_entered_at,
        weekly_quality=ev.weekly_quality,
    )
    assert restored == ev
    assert ev.weekly_quality[0].week_start == date(2026, 11, 30)


def test_current_plugins_lists_the_newest_release_by_name_with_bare_hashes(
    world: tuple[sqlite3.Connection, m3world.FakeIds],
) -> None:
    conn, _ = world
    pr_tools = m3world.pr_tools()

    assert current_plugins(conn, m3world.MARKETPLACE_NAME) == (
        CurrentPlugin(PLUGIN, "1.2.0", bare_hash(NEW_HASH), "domain", "analytics"),
        CurrentPlugin(
            "pr-tools", pr_tools.version, bare_hash(pr_tools.content_hash), "always-on", None
        ),
    )
    assert current_plugins(conn, "other-marketplace") == ()
    assert current_plugins(m3db.open_memory_db(), m3world.MARKETPLACE_NAME) == ()
