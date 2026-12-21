"""S05 measures, part 5 (M2 unit U14): `store_measures`, `rebuild_daily` and `get_measures`.

The expected daily rows of the T5 data are typed by hand from the T5 table of spec 5.6 (see
`measure_support`), every other expected value is written out next to its case, and none is
computed by the code under test. Rows are written by plain SQL that commits, so no connection is
inside a transaction when a writer is called; no guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping, MutableMapping
from typing import Final, cast

import pytest

from tests.telemetry.pipeline.measure_support import (
    T5_AGENT,
    T5_WINDOW_END,
    build_t5,
    insert_invocation,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.ids import is_ulid
from yakiire.telemetry.inv_write import transaction
from yakiire.telemetry.measures import (
    SkillMeasures,
    compute_measures,
    get_measures,
    rebuild_daily,
    store_measures,
)

NOW: Final[str] = "2026-11-26T12:00:00Z"
NOW_MS: Final[str] = "2026-11-26T12:00:00.000Z"
LATER: Final[str] = "2026-11-27T08:30:15.250Z"

# (invocations, users, cost_sum_micros, cost_n, error_inv, latency_sum_ms, latency_n) per
# (day, skill) of the T5 table; every T5 row has the agent claude-code, so the agent row equals
# the '*' row. Typed by hand from the table, never computed.
T5_DAILY: Final[
    Mapping[tuple[str, str], tuple[int, int, int | None, int, int, int | None, int]]
] = {
    ("2026-11-20", "alpha"): (1, 1, 100, 1, 0, 1000, 1),
    ("2026-11-20", "beta"): (1, 1, 50, 1, 0, 500, 1),
    ("2026-11-22", "alpha"): (1, 1, 200, 1, 0, 2000, 1),
    ("2026-11-22", "beta"): (1, 1, 60, 1, 0, 600, 1),
    ("2026-11-24", "beta"): (1, 1, 70, 1, 0, 700, 1),
    ("2026-11-25", "alpha"): (3, 2, 1200, 3, 2, 12000, 3),
    ("2026-11-25", "beta"): (1, 1, 90, 1, 0, 900, 1),
}
T5_DAYS: Final[tuple[str, ...]] = tuple(sorted({day for day, _ in T5_DAILY}))
DailyRow = tuple[int, int, int | None, int, int, int | None, int]


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def t5(db: sqlite3.Connection) -> sqlite3.Connection:
    build_t5(db)
    return db


def _windows(conn: sqlite3.Connection) -> list[tuple[object, ...]]:
    rows = conn.execute(
        "SELECT id, window_end, window_days, skill_key, agent, team, measures_json, quality,"
        " built_at FROM tel_measure_window ORDER BY window_end, window_days, skill_key, agent, team"
    ).fetchall()
    return [tuple(row) for row in rows]


def _daily(conn: sqlite3.Connection) -> dict[tuple[str, str, str], DailyRow]:
    rows = conn.execute(
        "SELECT day, skill_key, agent, invocations, users, cost_sum_micros, cost_n, error_inv,"
        " latency_sum_ms, latency_n FROM tel_measure_daily"
    ).fetchall()
    return {
        (row[0], row[1], row[2]): (row[3], row[4], row[5], row[6], row[7], row[8], row[9])
        for row in rows
    }


def _daily_ids(conn: sqlite3.Connection) -> dict[tuple[str, str, str], str]:
    rows = conn.execute("SELECT day, skill_key, agent, id FROM tel_measure_daily").fetchall()
    return {(row[0], row[1], row[2]): row[3] for row in rows}


def _count(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute("SELECT COUNT(*) FROM " + table).fetchone()
    return int(row[0])


def _alpha(conn: sqlite3.Connection, window_end: str = T5_WINDOW_END) -> SkillMeasures:
    return compute_measures(conn, "alpha", window_end)


def _add(
    conn: sqlite3.Connection,
    key: str,
    day: str = "2026-11-20",
    *,
    user_key: str | None = "U1",
    agent: str = T5_AGENT,
    quality: str = "full",
    is_eval: int = 0,
    name_redacted: int = 0,
    cost_inv_micros: int | None = None,
    latency_ms: int | None = None,
    error_count: int | None = None,
) -> None:
    """One row of alpha in its own session; every argument but the key has a counted default."""
    insert_invocation(
        conn,
        key,
        skill_key="alpha",
        user_key=user_key,
        session_id="S-" + key,
        day=day,
        agent=agent,
        quality=quality,
        is_eval=is_eval,
        name_redacted=name_redacted,
        cost_inv_micros=cost_inv_micros,
        latency_ms=latency_ms,
        error_count=error_count,
    )


# --- store_measures -------------------------------------------------------------------------


def test_store_measures_inserts_one_row_with_its_identity(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    t5.commit()
    rows = _windows(t5)
    assert len(rows) == 1
    row_id, window_end, window_days, skill, agent, team, _, quality, built_at = rows[0]
    assert is_ulid(str(row_id))
    assert (window_end, window_days, skill, agent, team) == (T5_WINDOW_END, 28, "alpha", "*", "*")
    assert (quality, built_at) == ("full", NOW_MS)


def test_store_measures_writes_the_as_dict_payload(t5: sqlite3.Connection) -> None:
    measures = _alpha(t5)
    store_measures(t5, measures, now=NOW)
    stored = json.loads(str(_windows(t5)[0][6]))
    assert stored == measures.as_dict()
    assert stored["invocations"] == 5
    assert stored["skill_key"] == "alpha"


def test_measures_json_is_canonical_text(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    text = str(_windows(t5)[0][6])
    key_lists: list[list[str]] = []

    def collect(pairs: list[tuple[str, object]]) -> dict[str, object]:
        key_lists.append([key for key, _ in pairs])
        return dict(pairs)

    parsed = json.loads(text, object_pairs_hook=collect)
    assert key_lists
    assert all(keys == sorted(keys) for keys in key_lists)
    assert text == json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    assert ", " not in text
    assert ": " not in text


def test_store_measures_twice_keeps_one_row_and_its_id(t5: sqlite3.Connection) -> None:
    measures = _alpha(t5)
    store_measures(t5, measures, now=NOW)
    first = _windows(t5)
    store_measures(t5, measures, now=LATER)
    second = _windows(t5)
    assert len(first) == len(second) == 1
    assert second[0][0] == first[0][0]
    assert first[0][8] == NOW_MS
    assert second[0][8] == LATER
    assert first[0][:8] == second[0][:8]


def test_store_measures_with_the_same_now_changes_nothing(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    first = _windows(t5)
    store_measures(t5, _alpha(t5), now=NOW)
    assert _windows(t5) == first


def test_store_measures_update_replaces_measures_and_quality(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    before = _windows(t5)[0]
    _add(t5, "late", "2026-11-26", user_key="U3", quality="hook_only", cost_inv_micros=10)
    store_measures(t5, _alpha(t5), now=LATER)
    after = _windows(t5)
    assert len(after) == 1
    assert after[0][0] == before[0]
    assert json.loads(str(after[0][6]))["invocations"] == 6
    assert json.loads(str(before[6]))["invocations"] == 5
    assert after[0][7] == "hook_only"


def test_the_window_key_includes_agent_team_length_end_and_skill(t5: sqlite3.Connection) -> None:
    variants = (
        compute_measures(t5, "alpha", "2026-11-26"),
        compute_measures(t5, "alpha", "2026-11-26", agent=T5_AGENT),
        compute_measures(t5, "alpha", "2026-11-26", team="T1"),
        compute_measures(t5, "alpha", "2026-11-26", window_days=7),
        compute_measures(t5, "alpha", "2026-11-25"),
        compute_measures(t5, "beta", "2026-11-26"),
    )
    for measures in variants:
        store_measures(t5, measures, now=NOW)
    assert _count(t5, "tel_measure_window") == 6
    for measures in variants:
        store_measures(t5, measures, now=LATER)
    rows = _windows(t5)
    assert len(rows) == 6
    assert len({row[0] for row in rows}) == 6
    assert {(row[1], row[2], row[3], row[4], row[5]) for row in rows} == {
        ("2026-11-26", 28, "alpha", "*", "*"),
        ("2026-11-26", 28, "alpha", T5_AGENT, "*"),
        ("2026-11-26", 28, "alpha", "*", "T1"),
        ("2026-11-26", 7, "alpha", "*", "*"),
        ("2026-11-25", 28, "alpha", "*", "*"),
        ("2026-11-26", 28, "beta", "*", "*"),
    }


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_store_measures_refuses_a_non_finite_number(db: sqlite3.Connection, bad: float) -> None:
    measures = SkillMeasures("alpha", "2026-11-26", 28, "*", "*", "full", {"cost_mean_micros": bad})
    with pytest.raises(ValueError):
        store_measures(db, measures, now=NOW)
    assert _count(db, "tel_measure_window") == 0


@pytest.mark.parametrize("bad", ["", "yesterday", "2026-11-26", "2026-11-26T25:00:00Z"])
def test_store_measures_refuses_a_bad_now(t5: sqlite3.Connection, bad: str) -> None:
    with pytest.raises(ValueError):
        store_measures(t5, _alpha(t5), now=bad)
    assert _count(t5, "tel_measure_window") == 0


def test_store_measures_runs_inside_the_callers_transaction(t5: sqlite3.Connection) -> None:
    measures = _alpha(t5)
    with pytest.raises(RuntimeError), transaction(t5):
        store_measures(t5, measures, now=NOW)
        raise RuntimeError("the caller fails after the write")
    assert _count(t5, "tel_measure_window") == 0
    with transaction(t5):
        store_measures(t5, measures, now=NOW)
    assert _count(t5, "tel_measure_window") == 1


def test_store_measures_does_not_commit(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    t5.rollback()
    assert _count(t5, "tel_measure_window") == 0


# --- rebuild_daily --------------------------------------------------------------------------


def test_rebuild_daily_t5_rows_match_the_hand_typed_table(t5: sqlite3.Connection) -> None:
    written = rebuild_daily(t5, T5_DAYS)
    expected: dict[tuple[str, str, str], DailyRow] = {}
    for (day, skill), row in T5_DAILY.items():
        expected[(day, skill, "*")] = row
        expected[(day, skill, T5_AGENT)] = row
    assert _daily(t5) == expected
    assert written == len(expected) == 14


def test_rebuild_daily_users_are_distinct_users_not_invocations(t5: sqlite3.Connection) -> None:
    rebuild_daily(t5, ["2026-11-25"])
    row = _daily(t5)[("2026-11-25", "alpha", "*")]
    assert row[0] == 3
    assert row[1] == 2


def test_rebuild_daily_star_users_are_counted_over_every_agent(db: sqlite3.Connection) -> None:
    _add(db, "a1", agent="claude-code", cost_inv_micros=10)
    _add(db, "a2", agent="codex", cost_inv_micros=30)
    _add(db, "a3", agent="codex", user_key="U2", cost_inv_micros=50)
    assert rebuild_daily(db, ["2026-11-20"]) == 3
    assert _daily(db) == {
        ("2026-11-20", "alpha", "*"): (3, 2, 90, 3, 0, None, 0),
        ("2026-11-20", "alpha", "claude-code"): (1, 1, 10, 1, 0, None, 0),
        ("2026-11-20", "alpha", "codex"): (2, 2, 80, 2, 0, None, 0),
    }


def test_rebuild_daily_skips_null_users_costs_and_latencies(db: sqlite3.Connection) -> None:
    _add(db, "n1", user_key=None)
    _add(db, "n2", cost_inv_micros=40, latency_ms=400, error_count=1)
    _add(db, "n3", "2026-11-21", user_key=None)
    rebuild_daily(db, ["2026-11-20", "2026-11-21"])
    assert _daily(db)[("2026-11-20", "alpha", "*")] == (2, 1, 40, 1, 1, 400, 1)
    assert _daily(db)[("2026-11-21", "alpha", "*")] == (1, 0, None, 0, 0, None, 0)


def test_rebuild_daily_error_inv_counts_rows_with_an_error_not_errors(
    db: sqlite3.Connection,
) -> None:
    _add(db, "e0", error_count=0)
    _add(db, "e1", error_count=1)
    _add(db, "e5", error_count=5)
    _add(db, "en", error_count=None)
    rebuild_daily(db, ["2026-11-20"])
    assert _daily(db)[("2026-11-20", "alpha", "*")][:5] == (4, 1, None, 0, 2)


def test_rebuild_daily_leaves_eval_and_redacted_rows_out(db: sqlite3.Connection) -> None:
    _add(db, "ev", is_eval=1, cost_inv_micros=999)
    _add(db, "rd", name_redacted=1, cost_inv_micros=999)
    assert rebuild_daily(db, ["2026-11-20"]) == 0
    assert _count(db, "tel_measure_daily") == 0
    _add(db, "ok", cost_inv_micros=7)
    assert rebuild_daily(db, ["2026-11-20"]) == 2
    assert _daily(db)[("2026-11-20", "alpha", "*")] == (1, 1, 7, 1, 0, None, 0)


def test_rebuild_daily_drops_the_rows_of_a_day_without_invocations(t5: sqlite3.Connection) -> None:
    rebuild_daily(t5, T5_DAYS)
    t5.execute("DELETE FROM tel_invocation WHERE day = '2026-11-22'")
    t5.execute("DELETE FROM tel_invocation WHERE inv_key = 'i8'")
    t5.commit()
    rebuild_daily(t5, T5_DAYS)
    keys = set(_daily(t5))
    assert not {key for key in keys if key[0] == "2026-11-22"}
    assert ("2026-11-25", "beta", "*") not in keys
    assert ("2026-11-25", "beta", T5_AGENT) not in keys
    assert ("2026-11-25", "alpha", "*") in keys
    assert ("2026-11-20", "beta", T5_AGENT) in keys
    assert len(keys) == 14 - 4 - 2


def test_rebuild_daily_drops_an_agent_row_when_only_that_agent_vanishes(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", agent="claude-code")
    _add(db, "a2", agent="codex")
    rebuild_daily(db, ["2026-11-20"])
    db.execute("DELETE FROM tel_invocation WHERE inv_key = 'a2'")
    db.commit()
    rebuild_daily(db, ["2026-11-20"])
    assert set(_daily(db)) == {("2026-11-20", "alpha", "*"), ("2026-11-20", "alpha", "claude-code")}


def test_rebuild_daily_does_not_touch_other_days(t5: sqlite3.Connection) -> None:
    rebuild_daily(t5, T5_DAYS)
    t5.execute("UPDATE tel_measure_daily SET invocations = 99 WHERE day = '2026-11-20'")
    t5.execute("DELETE FROM tel_invocation WHERE day = '2026-11-22'")
    t5.commit()
    rebuild_daily(t5, ["2026-11-25"])
    daily = _daily(t5)
    assert daily[("2026-11-20", "alpha", "*")][0] == 99
    assert ("2026-11-22", "alpha", "*") in daily
    assert daily[("2026-11-25", "alpha", "*")] == T5_DAILY[("2026-11-25", "alpha")]


def test_rebuild_daily_twice_changes_nothing_and_keeps_ids(t5: sqlite3.Connection) -> None:
    first_written = rebuild_daily(t5, T5_DAYS)
    rows, ids = _daily(t5), _daily_ids(t5)
    assert rebuild_daily(t5, T5_DAYS) == first_written
    assert _daily(t5) == rows
    assert _daily_ids(t5) == ids
    assert all(is_ulid(row_id) for row_id in ids.values())


def test_rebuild_daily_update_follows_new_data_and_keeps_the_id(t5: sqlite3.Connection) -> None:
    rebuild_daily(t5, ["2026-11-25"])
    ids = _daily_ids(t5)
    _add(t5, "late", "2026-11-25", user_key="U3", cost_inv_micros=1)
    rebuild_daily(t5, ["2026-11-25"])
    assert _daily(t5)[("2026-11-25", "alpha", "*")] == (4, 3, 1201, 4, 2, 12000, 3)
    assert _daily_ids(t5) == ids


@pytest.mark.parametrize(
    "bad",
    [
        "2026-13-01",
        "2026-02-30",
        "20261120",
        "2026-11-2",
        "",
        "2026-11-20T00:00:00Z",
        " 2026-11-20",
    ],
)
def test_rebuild_daily_refuses_a_bad_day_before_any_write(t5: sqlite3.Connection, bad: str) -> None:
    with pytest.raises(ValueError):
        rebuild_daily(t5, ["2026-11-20", bad])
    assert _count(t5, "tel_measure_daily") == 0


def test_rebuild_daily_with_no_days_writes_nothing(t5: sqlite3.Connection) -> None:
    assert rebuild_daily(t5, []) == 0
    assert _count(t5, "tel_measure_daily") == 0


def test_rebuild_daily_counts_a_repeated_day_once(t5: sqlite3.Connection) -> None:
    assert rebuild_daily(t5, ["2026-11-25", "2026-11-25"]) == 4
    assert rebuild_daily(t5, ("2026-11-25",)) == 4


def test_rebuild_daily_does_not_commit(t5: sqlite3.Connection) -> None:
    rebuild_daily(t5, T5_DAYS)
    t5.rollback()
    assert _count(t5, "tel_measure_daily") == 0


# --- get_measures ---------------------------------------------------------------------------


def test_get_measures_without_a_stored_window_is_none(t5: sqlite3.Connection) -> None:
    assert get_measures(t5, "alpha") is None
    store_measures(t5, _alpha(t5), now=NOW)
    assert get_measures(t5, "beta") is None
    assert get_measures(t5, "alpha", 7) is None
    assert get_measures(t5, "") is None


def test_get_measures_picks_the_greatest_window_end(t5: sqlite3.Connection) -> None:
    for window_end in ("2026-11-26", "2026-11-24", "2026-11-25"):
        store_measures(t5, _alpha(t5, window_end), now=NOW)
    found = get_measures(t5, "alpha")
    assert found is not None
    assert found.window_end == "2026-11-26"


def test_get_measures_reads_the_requested_window_length(t5: sqlite3.Connection) -> None:
    store_measures(t5, compute_measures(t5, "alpha", "2026-11-26", window_days=7), now=NOW)
    store_measures(t5, _alpha(t5), now=NOW)
    seven, default = get_measures(t5, "alpha", 7), get_measures(t5, "alpha")
    assert seven is not None and default is not None
    assert (seven.window_days, default.window_days) == (7, 28)


def test_get_measures_ignores_agent_and_team_windows(t5: sqlite3.Connection) -> None:
    store_measures(t5, compute_measures(t5, "alpha", "2026-11-27", agent=T5_AGENT), now=NOW)
    store_measures(t5, compute_measures(t5, "alpha", "2026-11-27", team="T1"), now=NOW)
    assert get_measures(t5, "alpha") is None
    store_measures(t5, _alpha(t5), now=NOW)
    found = get_measures(t5, "alpha")
    assert found is not None
    assert (found.window_end, found.agent, found.team) == (T5_WINDOW_END, "*", "*")


def test_get_measures_round_trips_what_compute_measures_returned(t5: sqlite3.Connection) -> None:
    for skill in ("alpha", "beta"):
        measures = compute_measures(t5, skill, T5_WINDOW_END)
        store_measures(t5, measures, now=NOW)
        assert get_measures(t5, skill) == measures


def test_get_measures_data_has_the_measure_keys_only(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    found = get_measures(t5, "alpha")
    assert found is not None
    assert found.data["invocations"] == 5
    assert not {"skill_key", "window_end", "window_days", "agent", "team", "quality"} & set(
        found.data
    )
    data = cast(MutableMapping[str, object], found.data)
    with pytest.raises(TypeError):
        data["invocations"] = 0


def test_get_measures_takes_identity_and_quality_from_the_row(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    forged = json.loads(str(_windows(t5)[0][6]))
    forged.update(skill_key="zzz", window_end="1999-01-01", window_days=1, agent="x", team="y")
    forged["quality"] = "full"
    t5.execute(
        "UPDATE tel_measure_window SET measures_json = ?, quality = 'hook_only'",
        (json.dumps(forged),),
    )
    t5.commit()
    found = get_measures(t5, "alpha")
    assert found is not None
    assert (found.skill_key, found.window_end, found.window_days) == ("alpha", T5_WINDOW_END, 28)
    assert (found.agent, found.team, found.quality) == ("*", "*", "hook_only")
    assert found.data["invocations"] == 5


@pytest.mark.parametrize(
    "payload",
    ["not json", "", "[1, 2]", '"text"', "null", "42", "[" * 100_000, b"\xff", "{"],
)
def test_get_measures_returns_none_for_a_corrupt_or_non_object_json(
    t5: sqlite3.Connection, payload: str | bytes
) -> None:
    store_measures(t5, _alpha(t5, "2026-11-24"), now=NOW)
    store_measures(t5, _alpha(t5), now=NOW)
    t5.execute(
        "UPDATE tel_measure_window SET measures_json = ? WHERE window_end = ?",
        (payload, T5_WINDOW_END),
    )
    t5.commit()
    assert get_measures(t5, "alpha") is None


def test_get_measures_never_writes_and_begins_no_transaction(t5: sqlite3.Connection) -> None:
    store_measures(t5, _alpha(t5), now=NOW)
    t5.commit()
    changes = t5.total_changes
    assert get_measures(t5, "alpha") is not None
    assert get_measures(t5, "beta") is None
    assert t5.total_changes == changes
    assert not t5.in_transaction
