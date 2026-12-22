"""Tier transition derivation (`yakiire.market.sync_transitions`) and the newest-release rule.

What is pinned here, against this file's own copy of S02 4.4 and of the critic ruling on "newest":

- a plugin the prior release does not know (or any plugin when there is no prior release) is
  `initial` with `from_tier None` and no evidence; a plugin missing from the new index (retired)
  gives no row; an unchanged plugin gives no row; the rows are sorted by plugin, one per plugin;
- every move between the three tiers is a graduation when the rank goes up (domain 1, core 2,
  always-on 3) and a demotion when it goes down, also when the area changes with the tier; a
  graduation or demotion carries the BARE digest of the evidence file of that move, and `None`
  when the index lists none, lists one for another plugin, or one for another move;
- the same tier with another area is `lateral` (`from_tier == to_tier`, no evidence);
- of several evidence files for one move the greatest path (the latest date) wins, whatever the
  order of the refs in the index; the result does not depend on the order of the plugins either;
- a plugin listed twice and a tier outside the three are an `IndexReadError` (exit code 2) that
  names no value; `TIER_RANK` is read-only and the result types are frozen;
- `prior_entries` reads the entries of the NEWEST stored release of the marketplace: newest is the
  ingest order (`release_id`), so a release whose source commit is OLDER than the one stored
  before it (`published_at` runs backwards) still is the prior; another marketplace is ignored;
  nothing is written and nothing is committed.

Mutation check, each turns the named tests red: the rank comparison swapped (the six-move table),
an area change on a tier change treated as lateral (the table, whose domain moves change area),
`evidence_for` taking the first path (the three-refs tests), a row for an unchanged plugin (the
unchanged test), `from_tier` of an initial set to `domain` (the initial tests), `prior_entries`
reading the oldest release (the two-release test) or the release with the latest `published_at`
(the out-of-order test).
"""

import dataclasses
import sqlite3
from collections.abc import Iterator, Sequence
from typing import Any, Final, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures, m3db, m3world
from yakiire.market import sync_rows
from yakiire.market.errors import exit_code_of
from yakiire.market.index import EvidenceRef, IndexPlugin, MarketIndex
from yakiire.market.index_read import IndexReadError
from yakiire.market.sync_transitions import (
    TIER_RANK,
    PriorEntry,
    Transition,
    TransitionKind,
    derive_transitions,
    evidence_for,
    prior_entries,
)

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = m3world.FIXED_NOW
DIGEST: Final = "ab" * 32
HASH_PREFIX: Final = "sha256:"
MOVES: Final[list[tuple[str, str, TransitionKind]]] = [
    ("domain", "core", "graduation"),
    ("core", "always-on", "graduation"),
    ("domain", "always-on", "graduation"),
    ("core", "domain", "demotion"),
    ("always-on", "core", "demotion"),
    ("always-on", "domain", "demotion"),
]


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    yield connection
    connection.close()


def area_of(tier: str) -> str | None:
    """A domain plugin lives in an area, the others in none."""
    return "data" if tier == "domain" else None


def plug(name: str, tier: str, area: str | None = None, version: str = "1.0.0") -> IndexPlugin:
    return m3world.make_plugin(name, version=version, tier=tier, area=area)


def ref(plugin: str, date: str, from_tier: str, to_tier: str, digit: str) -> EvidenceRef:
    """An evidence ref at `graduations/<plugin>/<date>-<from>-to-<to>.json`, hash `digit` x 64."""
    return EvidenceRef(
        plugin=plugin,
        path=f"graduations/{plugin}/{date}-{from_tier}-to-{to_tier}.json",
        evidence_sha256=HASH_PREFIX + digit * 64,
    )


def bare(plugin: IndexPlugin) -> str:
    return plugin.content_hash.removeprefix(HASH_PREFIX)


def index_of(plugins: Sequence[IndexPlugin], evidence: Sequence[EvidenceRef] = ()) -> MarketIndex:
    return m3world.make_index(plugins=plugins, evidence=evidence)


# --- first sight, retirement, no change -------------------------------------------------------


def test_with_no_prior_release_every_plugin_is_initial() -> None:
    index = m3world.make_index()
    data_analyst, pr_tools = index.plugins
    assert derive_transitions({}, index) == (
        Transition("data-analyst", None, "domain", "initial", bare(data_analyst), None),
        Transition("pr-tools", None, "always-on", "initial", bare(pr_tools), None),
    )


def test_a_plugin_the_prior_release_does_not_know_is_initial_beside_a_known_one() -> None:
    kept, fresh = plug("kept", "core"), plug("fresh", "domain", "data")
    result = derive_transitions({"kept": PriorEntry("core", None)}, index_of([kept, fresh]))
    assert result == (Transition("fresh", None, "domain", "initial", bare(fresh), None),)


def test_an_initial_row_carries_no_evidence_even_when_the_index_lists_some() -> None:
    fresh = plug("fresh", "core")
    index = index_of([fresh], [ref("fresh", "2026-12-01", "domain", "core", "7")])
    assert derive_transitions({}, index)[0].evidence_sha256 is None


def test_an_unchanged_plugin_gives_no_row() -> None:
    same, moved = plug("same", "domain", "data"), plug("moved", "core")
    prior = {"same": PriorEntry("domain", "data"), "moved": PriorEntry("domain", "data")}
    result = derive_transitions(prior, index_of([same, moved]))
    assert [row.plugin for row in result] == ["moved"]


def test_an_index_equal_to_the_prior_release_gives_no_row() -> None:
    index = m3world.make_index()
    prior = {p.name: PriorEntry(p.tier, p.area) for p in index.plugins}
    assert derive_transitions(prior, index) == ()


def test_a_retired_plugin_gives_no_row() -> None:
    alive = plug("alive", "core")
    prior = {"alive": PriorEntry("core", None), "retired": PriorEntry("domain", "data")}
    assert derive_transitions(prior, index_of([alive])) == ()


# --- graduation and demotion ------------------------------------------------------------------


@pytest.mark.parametrize(("from_tier", "to_tier", "kind"), MOVES)
def test_a_tier_move_is_a_graduation_or_a_demotion_with_its_evidence(
    from_tier: str, to_tier: str, kind: TransitionKind
) -> None:
    moved = plug("alpha", to_tier, area_of(to_tier))
    index = index_of([moved], [ref("alpha", "2026-12-01", from_tier, to_tier, "7")])
    prior = {"alpha": PriorEntry(from_tier, area_of(from_tier))}
    assert derive_transitions(prior, index) == (
        Transition("alpha", from_tier, to_tier, kind, bare(moved), "7" * 64),
    )


@pytest.mark.parametrize(("from_tier", "to_tier", "kind"), MOVES)
def test_a_move_without_a_matching_ref_carries_no_evidence(
    from_tier: str, to_tier: str, kind: TransitionKind
) -> None:
    moved = plug("alpha", to_tier, area_of(to_tier))
    other_move = ref("alpha", "2026-12-01", to_tier, from_tier, "7")
    other_plugin = ref("beta", "2026-12-02", from_tier, to_tier, "8")
    prior = {"alpha": PriorEntry(from_tier, area_of(from_tier))}
    result = derive_transitions(prior, index_of([moved], [other_move, other_plugin]))
    assert result == (Transition("alpha", from_tier, to_tier, kind, bare(moved), None),)


def test_the_evidence_digest_is_bare_and_the_content_hash_is_bare() -> None:
    moved = m3world.make_plugin("alpha", tier="core", content_hash=HASH_PREFIX + "5" * 64)
    index = index_of([moved], [ref("alpha", "2026-12-01", "domain", "core", "7")])
    (row,) = derive_transitions({"alpha": PriorEntry("domain", "data")}, index)
    assert (row.content_hash, row.evidence_sha256) == ("5" * 64, "7" * 64)


# --- lateral ----------------------------------------------------------------------------------


def test_an_area_change_inside_one_tier_is_lateral_without_evidence() -> None:
    moved = plug("alpha", "domain", "ops")
    stray = ref("alpha", "2026-12-01", "domain", "core", "7")
    result = derive_transitions({"alpha": PriorEntry("domain", "data")}, index_of([moved], [stray]))
    assert result == (Transition("alpha", "domain", "domain", "lateral", bare(moved), None),)


# --- the evidence of a move -------------------------------------------------------------------


def three_refs() -> list[EvidenceRef]:
    return [
        ref("alpha", "2026-10-20", "domain", "core", "1"),
        ref("alpha", "2026-12-05", "domain", "core", "2"),
        ref("alpha", "2026-11-01", "domain", "core", "3"),
    ]


def test_of_several_refs_for_one_move_the_latest_date_wins() -> None:
    index = index_of([plug("alpha", "core")], three_refs())
    assert evidence_for(index, "alpha", "domain", "core") == "2" * 64


def test_the_latest_ref_wins_whatever_the_order_of_the_refs() -> None:
    index = index_of([plug("alpha", "core")], three_refs())
    for refs in (index.evidence, tuple(reversed(index.evidence))):
        shuffled = dataclasses.replace(index, evidence=refs)
        assert evidence_for(shuffled, "alpha", "domain", "core") == "2" * 64


def test_a_graduation_after_a_demotion_points_at_the_newest_graduation() -> None:
    refs = [
        ref("alpha", "2026-09-01", "domain", "core", "1"),
        ref("alpha", "2026-10-01", "core", "domain", "2"),
        ref("alpha", "2026-11-01", "domain", "core", "3"),
    ]
    index = index_of([plug("alpha", "core")], refs)
    assert evidence_for(index, "alpha", "domain", "core") == "3" * 64
    assert evidence_for(index, "alpha", "core", "domain") == "2" * 64


def test_evidence_for_returns_none_without_a_matching_ref() -> None:
    refs = [ref("alpha", "2026-12-01", "domain", "core", "1")]
    index = index_of([plug("alpha", "core")], refs)
    assert evidence_for(index, "alpha", "core", "always-on") is None
    assert evidence_for(index, "beta", "domain", "core") is None
    assert evidence_for(index_of([plug("alpha", "core")]), "alpha", "domain", "core") is None


def test_a_ref_whose_name_does_not_end_with_the_move_is_not_a_match() -> None:
    odd = EvidenceRef("alpha", "graduations/alpha/0.3.0.json", HASH_PREFIX + "1" * 64)
    index = index_of([plug("alpha", "core")], [odd])
    assert evidence_for(index, "alpha", "domain", "core") is None


# --- order, size and refusals -----------------------------------------------------------------


def test_rows_are_sorted_by_plugin_and_there_is_one_per_plugin() -> None:
    plugins = [plug(name, "core") for name in ("zeta", "alpha", "mid")]
    result = derive_transitions({}, index_of(plugins))
    assert [row.plugin for row in result] == ["alpha", "mid", "zeta"]


BASE_PLUGINS: Final = (
    plug("a-new", "core"),
    plug("b-grad", "core"),
    plug("c-demote", "domain", "data"),
    plug("d-lateral", "domain", "ops"),
    plug("e-same", "always-on"),
)
BASE_PRIOR: Final = {
    "b-grad": PriorEntry("domain", "data"),
    "c-demote": PriorEntry("always-on", None),
    "d-lateral": PriorEntry("domain", "data"),
    "e-same": PriorEntry("always-on", None),
    "f-retired": PriorEntry("core", None),
}
BASE_EVIDENCE: Final = (
    ref("b-grad", "2026-11-01", "domain", "core", "1"),
    ref("b-grad", "2026-12-01", "domain", "core", "2"),
    ref("c-demote", "2026-12-02", "always-on", "domain", "3"),
)
BASE_INDEX: Final = index_of(BASE_PLUGINS, BASE_EVIDENCE)
BASE_RESULT: Final = derive_transitions(BASE_PRIOR, BASE_INDEX)


def test_the_base_world_gives_the_four_kinds_and_no_row_for_the_unchanged_or_the_retired() -> None:
    assert [(row.plugin, row.kind) for row in BASE_RESULT] == [
        ("a-new", "initial"),
        ("b-grad", "graduation"),
        ("c-demote", "demotion"),
        ("d-lateral", "lateral"),
    ]
    assert [row.evidence_sha256 for row in BASE_RESULT] == [None, "2" * 64, "3" * 64, None]


@settings(max_examples=60, deadline=None)
@given(
    plugin_order=st.permutations(range(len(BASE_PLUGINS))),
    evidence_order=st.permutations(range(len(BASE_EVIDENCE))),
)
def test_the_result_does_not_depend_on_the_order_of_the_index(
    plugin_order: list[int], evidence_order: list[int]
) -> None:
    shuffled = dataclasses.replace(
        BASE_INDEX,
        plugins=tuple(BASE_PLUGINS[position] for position in plugin_order),
        evidence=tuple(BASE_EVIDENCE[position] for position in evidence_order),
    )
    assert derive_transitions(BASE_PRIOR, shuffled) == BASE_RESULT


def test_a_plugin_listed_twice_is_refused_without_naming_it() -> None:
    twice = dataclasses.replace(
        m3world.make_index(), plugins=(plug("dup", "core"), plug("dup", "core", version="2.0.0"))
    )
    with pytest.raises(IndexReadError) as caught:
        derive_transitions({}, twice)
    assert exit_code_of(caught.value) == 2
    assert "dup" not in str(caught.value)


def test_a_tier_outside_the_three_is_refused_without_naming_it() -> None:
    index = index_of([plug("alpha", "core")])
    with pytest.raises(IndexReadError) as caught:
        derive_transitions({"alpha": PriorEntry("platinum", None)}, index)
    assert exit_code_of(caught.value) == 2
    assert "platinum" not in str(caught.value)


def test_the_rank_table_and_the_result_types_are_fixed() -> None:
    assert dict(TIER_RANK) == {"always-on": 3, "core": 2, "domain": 1}
    with pytest.raises(TypeError):
        cast(dict[str, int], TIER_RANK)["core"] = 9
    entry = PriorEntry("core", None)
    row = Transition("a", None, "core", "initial", "0" * 64, None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast(Any, entry).tier = "domain"
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast(Any, row).to_tier = "domain"


# --- the prior release in the database --------------------------------------------------------

FIRST_COMMIT: Final = "1111111111111111111111111111111111111111"
SECOND_COMMIT: Final = "2222222222222222222222222222222222222222"
THIRD_COMMIT: Final = "3333333333333333333333333333333333333333"
OLD_TIME: Final = "2026-12-01T00:00:00Z"
NEW_TIME: Final = "2026-12-20T00:00:00Z"


def store(conn: sqlite3.Connection, index: MarketIndex, ids: m3world.FakeIds) -> str:
    """The writers of the sync that `prior_entries` reads back; returns the release id."""
    release_id = ids()
    sync_rows.insert_release(
        conn,
        index,
        release_id=release_id,
        release_commit=None,
        index_sha256=HASH_PREFIX + DIGEST,
        now=NOW,
    )
    sync_rows.upsert_plugin_versions(conn, index, release_id=release_id, new_id=ids)
    sync_rows.insert_release_entries(conn, index, release_id=release_id)
    return release_id


def release(
    plugins: Sequence[IndexPlugin],
    commit: str,
    generated_at: str = NEW_TIME,
    marketplace: str = m3world.MARKETPLACE_NAME,
) -> MarketIndex:
    return m3world.make_index(
        plugins=plugins, source_commit=commit, generated_at=generated_at, marketplace=marketplace
    )


def test_an_empty_database_has_no_prior_release(conn: sqlite3.Connection) -> None:
    assert prior_entries(conn, m3world.MARKETPLACE_NAME) == {}
    assert sync_rows.newest_release_id(conn, m3world.MARKETPLACE_NAME) is None


def test_prior_entries_hold_tier_and_area_of_the_stored_release(conn: sqlite3.Connection) -> None:
    index = release([plug("core-one", "core"), plug("dom", "domain", "data")], FIRST_COMMIT)
    store(conn, index, m3world.FakeIds())
    assert prior_entries(conn, m3world.MARKETPLACE_NAME) == {
        "core-one": PriorEntry("core", None),
        "dom": PriorEntry("domain", "data"),
    }


def test_prior_entries_read_the_newest_of_two_stored_releases(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    store(conn, release([plug("alpha", "domain", "data"), plug("old", "core")], FIRST_COMMIT), ids)
    later = [plug("alpha", "core", version="1.1.0"), plug("beta", "domain", "ops")]
    second = store(conn, release(later, SECOND_COMMIT), ids)
    assert sync_rows.newest_release_id(conn, m3world.MARKETPLACE_NAME) == second
    assert prior_entries(conn, m3world.MARKETPLACE_NAME) == {
        "alpha": PriorEntry("core", None),
        "beta": PriorEntry("domain", "ops"),
    }


def test_newest_means_ingest_order_not_the_time_of_the_source_commit(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    store(conn, release([plug("alpha", "core")], FIRST_COMMIT, generated_at=NEW_TIME), ids)
    last = store(
        conn, release([plug("alpha", "always-on")], SECOND_COMMIT, generated_at=OLD_TIME), ids
    )
    assert sync_rows.newest_release_id(conn, m3world.MARKETPLACE_NAME) == last
    assert prior_entries(conn, m3world.MARKETPLACE_NAME) == {"alpha": PriorEntry("always-on", None)}


def test_another_marketplace_never_leaks_into_the_prior(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    store(conn, release([plug("alpha", "core")], FIRST_COMMIT), ids)
    other = release([plug("alpha", "domain", "data")], SECOND_COMMIT, marketplace="other-skills")
    store(conn, other, ids)
    assert prior_entries(conn, m3world.MARKETPLACE_NAME) == {"alpha": PriorEntry("core", None)}
    assert prior_entries(conn, "other-skills") == {"alpha": PriorEntry("domain", "data")}
    assert prior_entries(conn, "unknown") == {}


def test_reading_the_prior_changes_nothing(conn: sqlite3.Connection) -> None:
    store(conn, release([plug("alpha", "core")], FIRST_COMMIT), m3world.FakeIds())
    before = m3db.table_rows(conn)
    prior_entries(conn, m3world.MARKETPLACE_NAME)
    assert m3db.table_rows(conn) == before


def test_the_stored_prior_and_a_new_index_give_the_graduation(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    store(conn, release([plug("alpha", "domain", "data"), plug("keep", "core")], FIRST_COMMIT), ids)
    moved = plug("alpha", "core", version="1.1.0")
    index = m3world.make_index(
        plugins=[moved, plug("keep", "core")],
        source_commit=SECOND_COMMIT,
        evidence=[ref("alpha", "2026-12-20", "domain", "core", "9")],
    )
    result = derive_transitions(prior_entries(conn, index.marketplace), index)
    assert result == (Transition("alpha", "domain", "core", "graduation", bare(moved), "9" * 64),)
