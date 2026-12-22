"""The weekly quality score store (`yakiire.market.store.record_quality_score`, `monday_of`).

What is pinned here, against this file's own copy of S02 4.2 and 4.4 (OD-W2-32 A):

- the `data-analyst-pass` fixture scores 0.8076; it is stored once with its parts as canonical
  JSON, the hashes BARE, `provisional` as 0/1 and the version, the week and the time as given;
- one row per (plugin, week): a second call of the same week updates the same row, keeps its
  `score_id`, consumes no id and returns False; another week or another plugin is another row;
- a composite of None is SQL NULL (never 0), a composite of 0.0 stays 0.0, a provisional score
  keeps its composite, a None component stays `null` in the JSON;
- `week_start` must be a Monday date: every other weekday and a datetime raise `StoreError`
  (exit 2), and `monday_of` maps every day of a week to its Monday, over a year boundary too;
- a refused call writes nothing, consumes no id and names a key, never the value it refused;
- nothing commits: a rollback removes the row.

Mutation check, each turns the named tests red: INSERT OR REPLACE for the score (the score_id
and the id-count tests), composite None stored as 0.0 (the NULL test), the Monday check removed
(the weekday tests), the hash stored with its prefix (the bare-hash test), a `conn.commit()` in
the function (the rollback test), the update branch calling `new_id` (the id-count test).
"""

import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, m3db, m3world
from yakiire.core.canonical_json import canonical_json
from yakiire.market.config_load import load_config
from yakiire.market.errors import MarketError, exit_code_of
from yakiire.market.gate_models import QualityScore
from yakiire.market.quality import compute_quality
from yakiire.market.signals import parse_gate_evidence
from yakiire.market.store import StoreError, monday_of, record_quality_score

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
STAMP: Final = "2026-12-21T09:00:00Z"
LATER: Final = "2026-12-22T09:00:00Z"
MONDAY: Final = date(2026, 12, 14)
HASH: Final = "ab" * 32
OTHER_HASH: Final = "cd" * 32
MARKET_EXIT: Final = 2
SCORE_TABLE: Final = "mk_quality_scores"


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    try:
        yield connection
    finally:
        connection.close()


def _fixture_score() -> QualityScore:
    evidence = parse_gate_evidence(
        (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    )
    return compute_quality(evidence, load_config(oracles.FIXTURE_ROOT), now=NOW)


def _score(composite: float | None = 0.5, *, provisional: bool = False) -> QualityScore:
    return QualityScore(
        composite=composite,
        provisional=provisional,
        components={"lint": 1.0, "eval": None, "usage": 0.25},
        weights={"lint": 0.5, "eval": 0.25, "usage": 0.25},
    )


def _store(
    conn: sqlite3.Connection,
    ids: m3world.FakeIds,
    score: QualityScore,
    **overrides: Any,
) -> bool:
    arguments: dict[str, Any] = {
        "plugin": "data-analyst",
        "version": "1.2.0",
        "content_hash": HASH,
        "week_start": MONDAY,
        "score": score,
        "computed_at": STAMP,
        "new_id": ids,
    }
    arguments.update(overrides)
    return record_quality_score(conn, **arguments)


def _rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(f"SELECT * FROM {SCORE_TABLE} ORDER BY rowid").fetchall()


def test_spec_the_fixture_score_is_stored_as_one_row_with_its_parts() -> None:
    score = _fixture_score()
    conn = m3db.open_memory_db()
    ids = m3world.FakeIds()

    assert _store(conn, ids, score) is True

    (row,) = _rows(conn)
    assert row["composite"] == pytest.approx(0.8076, abs=5e-5)
    assert row["provisional"] == 0
    assert (row["plugin"], row["version"], row["week_start"]) == (
        "data-analyst",
        "1.2.0",
        "2026-12-14",
    )
    assert (row["computed_at"], row["content_hash"]) == (STAMP, HASH)
    assert row["components_json"] == canonical_json(dict(score.components)).decode()
    assert row["weights_json"] == canonical_json(dict(score.weights)).decode()
    assert ids.calls == 1
    assert row["score_id"] == m3world.ID_PREFIX + "0" * 19 + "1"
    conn.close()


def test_the_same_week_twice_is_one_row_updated_in_place_with_the_same_score_id(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    assert _store(conn, ids, _score(0.5)) is True
    (first,) = _rows(conn)

    second = _store(
        conn, ids, _score(0.9), version="1.3.0", content_hash=OTHER_HASH, computed_at=LATER
    )

    assert second is False
    (row,) = _rows(conn)
    assert row["score_id"] == first["score_id"]
    assert (row["composite"], row["version"], row["content_hash"], row["computed_at"]) == (
        0.9,
        "1.3.0",
        OTHER_HASH,
        LATER,
    )
    assert ids.calls == 1


def test_another_week_or_another_plugin_is_another_row(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    assert _store(conn, ids, _score()) is True
    assert _store(conn, ids, _score(), week_start=MONDAY + timedelta(days=7)) is True
    assert _store(conn, ids, _score(), plugin="pr-tools") is True

    assert [row["plugin"] for row in _rows(conn)] == ["data-analyst", "data-analyst", "pr-tools"]
    assert len({row["score_id"] for row in _rows(conn)}) == 3
    assert ids.calls == 3


def test_a_provisional_score_keeps_its_composite_and_stores_provisional_one(
    conn: sqlite3.Connection,
) -> None:
    _store(conn, m3world.FakeIds(), _score(0.64, provisional=True))

    (row,) = _rows(conn)
    assert (row["composite"], row["provisional"]) == (0.64, 1)


def test_a_missing_composite_is_sql_null_and_a_missing_component_stays_null_in_json(
    conn: sqlite3.Connection,
) -> None:
    _store(conn, m3world.FakeIds(), _score(None))

    (row,) = _rows(conn)
    assert row["composite"] is None
    assert conn.execute(f"SELECT typeof(composite) FROM {SCORE_TABLE}").fetchone()[0] == "null"
    assert row["components_json"] == '{"eval":null,"lint":1.0,"usage":0.25}'


def test_a_composite_of_zero_is_stored_as_zero_and_not_as_null(conn: sqlite3.Connection) -> None:
    _store(conn, m3world.FakeIds(), _score(0.0))

    (row,) = _rows(conn)
    assert row["composite"] == 0.0
    assert conn.execute(f"SELECT typeof(composite) FROM {SCORE_TABLE}").fetchone()[0] == "real"


@pytest.mark.parametrize("offset", [1, 2, 3, 4, 5, 6])
def test_a_week_start_that_is_not_a_monday_is_refused_with_nothing_written(
    conn: sqlite3.Connection, offset: int
) -> None:
    ids = m3world.FakeIds()
    day = MONDAY + timedelta(days=offset)

    with pytest.raises(StoreError, match="week_start") as raised:
        _store(conn, ids, _score(), week_start=day)

    assert exit_code_of(raised.value) == MARKET_EXIT
    assert day.isoformat() not in str(raised.value)
    assert _rows(conn) == []
    assert ids.calls == 0


def test_a_datetime_is_not_a_week_start(conn: sqlite3.Connection) -> None:
    with pytest.raises(StoreError, match="week_start"):
        _store(conn, m3world.FakeIds(), _score(), week_start=datetime(2026, 12, 14, tzinfo=UTC))
    assert _rows(conn) == []


def test_monday_of_maps_every_day_of_a_week_to_its_monday() -> None:
    for offset in range(7):
        assert monday_of(MONDAY + timedelta(days=offset)) == MONDAY
    assert monday_of(date(2027, 1, 1)) == date(2026, 12, 28)
    assert monday_of(date(2026, 12, 28)) == date(2026, 12, 28)
    assert monday_of(date(2027, 1, 3)) == date(2026, 12, 28)
    assert monday_of(date(2027, 1, 4)) == date(2027, 1, 4)


def test_monday_of_refuses_a_datetime() -> None:
    moment: Any = datetime(2026, 12, 16, tzinfo=UTC)
    with pytest.raises(StoreError):
        monday_of(moment)


def test_the_helper_makes_any_day_storable(conn: sqlite3.Connection) -> None:
    day = date(2026, 12, 19)
    assert _store(conn, m3world.FakeIds(), _score(), week_start=monday_of(day)) is True
    assert _rows(conn)[0]["week_start"] == "2026-12-14"


@pytest.mark.parametrize("composite", [1.0001, -0.0001, float("nan"), float("inf")])
def test_a_composite_outside_zero_to_one_is_refused(
    conn: sqlite3.Connection, composite: float
) -> None:
    ids = m3world.FakeIds()
    with pytest.raises(StoreError, match="composite"):
        _store(conn, ids, _score(composite))
    assert _rows(conn) == []
    assert ids.calls == 0


def test_a_component_that_json_cannot_hold_is_refused(conn: sqlite3.Connection) -> None:
    bad = QualityScore(0.5, False, {"lint": float("nan")}, {"lint": 1.0})
    with pytest.raises(StoreError, match="components"):
        _store(conn, m3world.FakeIds(), bad)
    assert _rows(conn) == []


def test_hashes_are_stored_bare_even_when_given_with_the_prefix(conn: sqlite3.Connection) -> None:
    _store(conn, m3world.FakeIds(), _score(), content_hash="sha256:" + HASH)

    assert _rows(conn)[0]["content_hash"] == HASH
    assert "sha256" not in "".join(str(value) for value in tuple(_rows(conn)[0]))


@pytest.mark.parametrize(
    "bad", ["", "sha256:", HASH.upper(), HASH[:-1], HASH + "0", "sha256:sha256:" + HASH, "zz" * 32]
)
def test_a_hash_that_is_not_sixty_four_lowercase_hex_is_refused_without_its_value(
    conn: sqlite3.Connection, bad: str
) -> None:
    with pytest.raises(StoreError, match="content_hash") as raised:
        _store(conn, m3world.FakeIds(), _score(), content_hash=bad)
    assert bad not in str(raised.value) or bad == ""
    assert _rows(conn) == []


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("plugin", ""),
        ("plugin", "a b"),
        ("plugin", "../x"),
        ("version", ""),
        ("version", "1 2"),
        ("computed_at", "2026-12-21"),
        ("computed_at", "2026-13-21T09:00:00Z"),
        ("computed_at", "2026-12-21T09:00:00Z\n"),
    ],
)
def test_a_name_or_a_stamp_that_is_not_valid_is_refused_with_nothing_written(
    conn: sqlite3.Connection, key: str, value: str
) -> None:
    ids = m3world.FakeIds()
    with pytest.raises(StoreError, match=key):
        _store(conn, ids, _score(), **{key: value})
    assert _rows(conn) == []
    assert ids.calls == 0


def test_a_bad_id_source_is_refused_before_a_row_is_written(conn: sqlite3.Connection) -> None:
    with pytest.raises(StoreError, match="id"):
        _store(conn, m3world.FakeIds(), _score(), new_id=lambda: "")
    assert _rows(conn) == []


def test_every_store_error_is_a_market_error_with_exit_code_two() -> None:
    assert issubclass(StoreError, MarketError)
    assert exit_code_of(StoreError("x")) == MARKET_EXIT


def test_the_call_does_not_commit_so_a_rollback_removes_the_row() -> None:
    conn = m3db.open_memory_db()
    before = m3db.table_rows(conn)

    _store(conn, m3world.FakeIds(), _score())
    assert conn.in_transaction
    conn.rollback()

    assert m3db.table_rows(conn) == before
    conn.close()


def test_only_the_score_table_changes(conn: sqlite3.Connection) -> None:
    before = m3db.table_rows(conn)
    _store(conn, m3world.FakeIds(), _score())
    after = m3db.table_rows(conn)

    changed = {name for name in before if before[name] != after[name]}
    assert changed == {SCORE_TABLE}
