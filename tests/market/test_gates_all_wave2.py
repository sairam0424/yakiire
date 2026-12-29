"""`score_week` and `gates_scan`: the wave-2 behaviour of `score` and `gates --all` (OD-W2-32 A).

What is pinned here, against this file's own copy of the unit text:

- with `NullSignalSource` both raise `SignalsUnavailable` (exit 2) naming S05, S08, S09 and S12,
  write no row, consume no id and leave the connection out of a transaction;
- with a source built from `signals/data-analyst-pass.json` one row is stored for the Monday of the
  week (a Wednesday is normalised), carrying the stored version and the bare hash; a rerun of the
  same week updates that row (same `score_id`, no id consumed), another week adds a row;
- the score is not committed (a rollback removes it), a naive `now` and evidence for another
  plugin are `StoreError` (exit 2) and write nothing;
- `gates_scan` writes nothing, evaluates the graduation toward the tier above and the demotion
  toward the tier below in plugin order, anchors the evidence of the stored hash to the stored
  tier, and applies the stored timeline (its result differs from the evaluation of the raw fixture);
- the A4 budget of a graduation toward always-on counts the always-on plugins already listed.

Mutation check, each turns the named tests red: `SignalsUnavailable` caught and nothing scored (the
null-source test), the rows written while gathering (the null-source and foreign-evidence tests),
the week not normalised (the first-row test), the update path calling `new_id` or inserting (the
rerun test), a `conn.commit()` in `score_week` (the rollback test), the timeline not applied or the
tier taken from the source (the scan tests).
"""

import sqlite3
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from datetime import UTC, date, datetime
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, m3db, m3world
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import SignalsUnavailable, exit_code_of
from yakiire.market.gate_models import GateEvidence
from yakiire.market.gates import evaluate_gates
from yakiire.market.index import IndexPlugin
from yakiire.market.index_read import bare_hash
from yakiire.market.models import Tier
from yakiire.market.score_run import gates_scan, score_week
from yakiire.market.signals import (
    NULL_SOURCE_ADAPTERS,
    NullSignalSource,
    SignalSource,
    parse_gate_evidence,
)
from yakiire.market.store import StoreError
from yakiire.market.store_timeline import apply_timeline, read_timeline
from yakiire.market.sync import sync_projection

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
LATER: Final = datetime(2026, 12, 21, 9, tzinfo=UTC)
WEDNESDAY: Final = date(2026, 12, 16)
TUESDAY_SAME_WEEK: Final = date(2026, 12, 15)
NEXT_MONDAY: Final = date(2026, 12, 21)
RELEASED_AT: Final = "2026-12-01T00:00:00Z"
STORE_EXIT: Final = 2
ADAPTER_FAMILIES: Final = ("S05", "S08", "S09", "S12")

type World = tuple[sqlite3.Connection, m3world.FakeIds]


def _released_hash(plugin: str, version: str) -> str:
    """The content hash the worlds below store for (plugin, version)."""
    analyst = m3world.data_analyst()
    if plugin == analyst.name:
        return analyst.content_hash
    return m3world.make_plugin(plugin, version=version).content_hash


class FixtureSource:
    """A signal source that answers every (plugin, version) with the fixture evidence.

    The evidence names the content hash the worlds store for the plugin asked about.
    """

    def __init__(self, *, plugin_override: str | None = None) -> None:
        self.asked: list[tuple[str, str]] = []
        self._plugin_override = plugin_override
        self.base: GateEvidence = parse_gate_evidence(
            (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
        )

    def gate_evidence(self, plugin: str, version: str, *, now: datetime) -> GateEvidence:
        self.asked.append((plugin, version))
        named = self._plugin_override or plugin
        content = _released_hash(plugin, version)
        return replace(self.base, plugin=named, version=version, content_hash=content)


def _world(plugins: Sequence[IndexPlugin]) -> World:
    conn = m3db.open_memory_db()
    ids = m3world.FakeIds()
    index = m3world.make_index(plugins=plugins, generated_at=RELEASED_AT)
    sync_projection(conn, index, now=m3world.FIXED_NOW, new_id=ids)
    return conn, ids


@pytest.fixture
def analyst_world() -> Iterator[World]:
    conn, ids = _world((m3world.data_analyst(),))
    try:
        yield conn, ids
    finally:
        conn.close()


@pytest.fixture
def three_tier_world() -> Iterator[World]:
    conn, ids = _world(
        (
            m3world.make_plugin("alpha", tier="domain", area="data"),
            m3world.make_plugin("bravo", tier="core"),
            m3world.make_plugin("charlie", tier="always-on"),
        )
    )
    try:
        yield conn, ids
    finally:
        conn.close()


@pytest.fixture
def cfg() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


def _score_call(
    conn: sqlite3.Connection,
    config: MarketConfig,
    source: SignalSource,
    ids: m3world.FakeIds,
    *,
    week: date = WEDNESDAY,
    now: datetime = NOW,
) -> Callable[[], object]:
    return lambda: score_week(conn, config, source, week_start=week, now=now, new_id=ids)


def _scores(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM mk_quality_scores ORDER BY rowid").fetchall()


@pytest.mark.parametrize("which", ["score", "scan"])
def test_the_null_source_names_the_four_adapters_and_writes_nothing(
    analyst_world: World, cfg: MarketConfig, which: str
) -> None:
    conn, ids = analyst_world
    before = m3db.table_rows(conn)
    consumed = ids.calls
    call: Callable[[], object] = (
        _score_call(conn, cfg, NullSignalSource(), ids)
        if which == "score"
        else lambda: gates_scan(conn, cfg, NullSignalSource(), now=NOW)
    )

    with pytest.raises(SignalsUnavailable) as caught:
        call()

    assert caught.value.adapters == NULL_SOURCE_ADAPTERS
    for family in ADAPTER_FAMILIES:
        assert family in str(caught.value)
    assert exit_code_of(caught.value) == STORE_EXIT
    assert m3db.table_rows(conn) == before
    assert ids.calls == consumed
    assert conn.in_transaction is False


def test_the_fixture_source_stores_one_row_for_the_monday_of_the_week(
    analyst_world: World, cfg: MarketConfig
) -> None:
    conn, ids = analyst_world
    source = FixtureSource()
    plugin = m3world.data_analyst()

    scores = score_week(conn, cfg, source, week_start=WEDNESDAY, now=NOW, new_id=ids)

    (row,) = _scores(conn)
    assert source.asked == [(plugin.name, plugin.version)]
    assert (row["plugin"], row["version"], row["week_start"]) == (
        plugin.name,
        plugin.version,
        "2026-12-14",
    )
    assert row["content_hash"] == bare_hash(plugin.content_hash)
    assert row["computed_at"] == "2026-12-20T00:00:00Z"
    assert len(scores) == 1
    assert scores[0].composite == pytest.approx(0.8076, abs=5e-5)
    assert row["composite"] == pytest.approx(0.8076, abs=5e-5)
    assert row["provisional"] == int(scores[0].provisional)


def test_a_rerun_of_the_same_week_updates_the_row_and_another_week_adds_one(
    analyst_world: World, cfg: MarketConfig
) -> None:
    conn, ids = analyst_world
    source = FixtureSource()
    score_week(conn, cfg, source, week_start=WEDNESDAY, now=NOW, new_id=ids)
    (first,) = _scores(conn)
    consumed = ids.calls

    again = score_week(conn, cfg, source, week_start=TUESDAY_SAME_WEEK, now=LATER, new_id=ids)

    (second,) = _scores(conn)
    assert second["score_id"] == first["score_id"]
    assert second["computed_at"] == "2026-12-21T09:00:00Z"
    assert second["composite"] == again[0].composite
    assert ids.calls == consumed

    score_week(conn, cfg, source, week_start=NEXT_MONDAY, now=LATER, new_id=ids)

    assert [row["week_start"] for row in _scores(conn)] == ["2026-12-14", "2026-12-21"]
    assert ids.calls == consumed + 1


def test_the_score_is_not_committed_so_a_rollback_removes_it(
    analyst_world: World, cfg: MarketConfig
) -> None:
    conn, ids = analyst_world

    score_week(conn, cfg, FixtureSource(), week_start=WEDNESDAY, now=NOW, new_id=ids)

    assert conn.in_transaction is True
    conn.rollback()
    assert _scores(conn) == []


def test_evidence_for_another_plugin_and_a_naive_now_write_nothing(
    analyst_world: World, cfg: MarketConfig
) -> None:
    conn, ids = analyst_world
    before = m3db.table_rows(conn)
    consumed = ids.calls
    foreign = FixtureSource(plugin_override="someone-else")
    naive_source = FixtureSource()

    with pytest.raises(StoreError) as foreign_error:
        score_week(conn, cfg, foreign, week_start=WEDNESDAY, now=NOW, new_id=ids)
    with pytest.raises(StoreError) as naive_error:
        score_week(
            conn, cfg, naive_source, week_start=WEDNESDAY, now=datetime(2026, 12, 20), new_id=ids
        )
    with pytest.raises(StoreError):
        gates_scan(conn, cfg, naive_source, now=datetime(2026, 12, 20))

    assert exit_code_of(foreign_error.value) == STORE_EXIT
    assert exit_code_of(naive_error.value) == STORE_EXIT
    assert naive_source.asked == []
    assert m3db.table_rows(conn) == before
    assert ids.calls == consumed


def test_the_scan_of_a_domain_plugin_is_the_core_graduation_over_the_stored_timeline(
    analyst_world: World, cfg: MarketConfig
) -> None:
    conn, _ = analyst_world
    source = FixtureSource()
    plugin = m3world.data_analyst()
    before = m3db.table_rows(conn)

    (result,) = gates_scan(conn, cfg, source, now=NOW)

    anchored = replace(
        source.base,
        version=plugin.version,
        content_hash=plugin.content_hash,
        current_tier=Tier.DOMAIN,
    )
    stored = apply_timeline(anchored, read_timeline(conn, plugin.name, plugin.content_hash))
    assert (result.kind, result.target) == ("graduation", Tier.CORE)
    assert result == evaluate_gates(Tier.CORE, stored, cfg, now=NOW)
    assert result.rows != evaluate_gates(Tier.CORE, source.base, cfg, now=NOW).rows
    assert m3db.table_rows(conn) == before
    assert conn.in_transaction is False


def test_the_scan_walks_the_plugins_in_order_and_counts_the_always_on_budget(
    three_tier_world: World, cfg: MarketConfig
) -> None:
    conn, _ = three_tier_world
    before = m3db.table_rows(conn)

    results = gates_scan(conn, cfg, FixtureSource(), now=NOW)

    assert [(result.kind, result.target) for result in results] == [
        ("graduation", Tier.CORE),
        ("graduation", Tier.ALWAYS_ON),
        ("demotion", Tier.DOMAIN),
        ("demotion", Tier.CORE),
    ]
    (budget_row,) = [row for row in results[1].rows if row.id == "A4"]
    assert budget_row.passed is True
    assert dict(budget_row.observed) == {"skills_total": 2, "chars_total": 80}
    assert m3db.table_rows(conn) == before
