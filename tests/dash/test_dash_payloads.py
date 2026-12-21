"""S05 pipeline M3, unit U4: the API payload functions of `dash.api` (no HTTP).

The expected values come from the T5 table of the spec (`ALPHA_EXPECTED`, `BETA_EXPECTED`), from
orders worked out by hand for a small synthetic table, and from stored rows written by plain SQL;
none of them is computed by the code under test.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from tests.dash import support
from tests.telemetry.pipeline.measure_support import (
    ALPHA_EXPECTED,
    BETA_EXPECTED,
    BUILT_AT,
    T5_AGENT,
    T5_WINDOW_END,
)
from yakiire.dash.api import (
    API_SCHEMA,
    DEFAULT_LIMIT,
    MAX_LIMIT,
    daily_series,
    health_payload,
    healthz_payload,
    skill_measures_payload,
    skills_payload,
)
from yakiire.telemetry.store import open_store, open_store_readonly

NOW = "2026-11-27T00:00:00.000Z"
HIDDEN_TEXT = "<3"
ALPHA_HIDDEN = (
    "users",
    "retained_users",
    "installs_active",
    "installs_removed",
    "reach",
    "retention_rate",
    "adoption",
)
BETA_HIDDEN = ("users", "retained_users", "reach", "retention_rate")
IDENTITY_KEYS = {"skill_key", "window_end", "window_days", "agent", "team", "quality"}
HOSTILE_KEY = "a'b\"c%_\\x; DROP TABLE tel_batch; --"

# a synthetic table whose rankings were worked out by hand:
# skill -> users, invocations, cost, error rate, errors, retained users, retention rate
_RANK_TABLE: dict[str, tuple[int, int, float | None, float | None, int | None, int, float]] = {
    "s1": (9, 10, 100.0, 0.1, 1, 3, 0.33),
    "s2": (2, 50, 300.0, 0.5, 5, 1, 0.5),
    "s3": (5, 30, None, 0.2, 2, 5, 1.0),
    "s4": (1, 20, 200.0, 0.5, 9, 0, 0.0),
    "s5": (4, 40, 50.0, None, None, 2, 0.5),
}
# the public order of each ranking: a hidden count ranks below every visible one, hidden ties go
# by name, no data goes last; the errors ranking breaks a tied rate by the larger error total
_RANK_ORDERS = {
    "users": ["s1", "s3", "s5", "s2", "s4"],
    "usage": ["s2", "s5", "s3", "s4", "s1"],
    "cost": ["s2", "s4", "s1", "s5", "s3"],
    "errors": ["s4", "s2", "s3", "s1", "s5"],
    "retention": ["s3", "s1", "s2", "s4", "s5"],
}


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


@pytest.fixture
def t5_path(tmp_path: Path) -> Path:
    path, writer = support.make_db(tmp_path)
    writer.close()
    return path


@pytest.fixture
def conn(t5_path: Path) -> Iterator[sqlite3.Connection]:
    reader = open_store_readonly(t5_path)
    try:
        yield reader
    finally:
        reader.close()


@pytest.fixture
def rw(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    """An empty database that the test fills by plain SQL."""
    writer = open_store(tmp_path / "synthetic.db")
    try:
        yield writer
    finally:
        writer.close()


def _put_window(
    db: sqlite3.Connection,
    skill: str,
    data: dict[str, object] | str,
    *,
    days: int = 28,
    agent: str = "*",
) -> None:
    text = data if isinstance(data, str) else json.dumps(data)
    db.execute(
        "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, agent, team,"
        " measures_json, quality, built_at) VALUES (?, ?, ?, ?, ?, '*', ?, 'full', ?)",
        (f"w-{skill}-{days}-{agent}", T5_WINDOW_END, days, skill, agent, text, BUILT_AT),
    )
    db.commit()


def _put_daily(
    db: sqlite3.Connection,
    skill: str,
    day: str,
    *,
    invocations: int,
    cost_sum: int | None,
    cost_n: int,
    error_inv: int,
) -> None:
    db.execute(
        "INSERT INTO tel_measure_daily (id, day, skill_key, agent, invocations, users,"
        " cost_sum_micros, cost_n, error_inv, latency_sum_ms, latency_n)"
        " VALUES (?, ?, ?, '*', ?, 1, ?, ?, ?, NULL, 0)",
        (f"d-{skill}-{day}", day, skill, invocations, cost_sum, cost_n, error_inv),
    )
    db.commit()


def _fill_rank_table(db: sqlite3.Connection) -> None:
    for skill, (users, inv, cost, rate, errors, retained, retention) in _RANK_TABLE.items():
        _put_window(
            db,
            skill,
            {
                "users": users,
                "invocations": inv,
                "usage_excl_nested": inv - 1,
                "cost_mean_micros": cost,
                "error_rate": rate,
                "errors_total": errors,
                "retained_users": retained,
                "retention_rate": retention,
            },
        )


def _skills(payload: dict[str, object]) -> list[dict[str, object]]:
    return cast("list[dict[str, object]]", payload["skills"])


def _measures(conn: sqlite3.Connection, skill: str, **kwargs: Any) -> dict[str, object]:
    payload = skill_measures_payload(conn, skill, **kwargs)
    assert payload is not None
    return payload


def test_the_alpha_payload_applies_the_display_floor(conn: sqlite3.Connection) -> None:
    payload = _measures(conn, "alpha")
    assert payload["schema"] == API_SCHEMA == 1
    for key in ALPHA_HIDDEN:
        assert payload[key] == HIDDEN_TEXT, key
    assert payload["versions"] == [
        {**row, "users": HIDDEN_TEXT}
        for row in cast("list[dict[str, Any]]", ALPHA_EXPECTED["versions"])
    ]
    assert payload["active_users"] == 4
    assert payload["installs_new"] == 3
    assert payload["share_on_latest"] == 0.6
    for key, expected in ALPHA_EXPECTED.items():
        if key not in ALPHA_HIDDEN and key != "versions":
            assert payload[key] == expected, key
    assert payload["skill_key"] == "alpha"
    assert payload["window_end"] == T5_WINDOW_END
    assert (payload["window_days"], payload["agent"], payload["team"]) == (28, "*", "*")
    assert payload["quality"] == "full"


def test_the_beta_payload_applies_the_display_floor(conn: sqlite3.Connection) -> None:
    payload = _measures(conn, "beta")
    for key in BETA_HIDDEN:
        assert payload[key] == HIDDEN_TEXT, key
    assert payload["adoption"] is None
    for key, expected in BETA_EXPECTED.items():
        if key not in BETA_HIDDEN:
            assert payload[key] == expected, key


def test_a_payload_has_every_measure_key_and_the_identity(conn: sqlite3.Connection) -> None:
    payload = _measures(conn, "alpha")
    assert set(ALPHA_EXPECTED) | IDENTITY_KEYS | {"schema"} <= set(payload)


def test_the_window_length_and_agent_are_honoured(conn: sqlite3.Connection) -> None:
    week = _measures(conn, "alpha", days=7)
    assert week["window_days"] == 7
    agent = _measures(conn, "alpha", agent=T5_AGENT)
    assert agent["agent"] == T5_AGENT
    assert skill_measures_payload(conn, "alpha", agent="not-an-agent") is None


def test_an_unknown_skill_has_no_payload(conn: sqlite3.Connection) -> None:
    assert skill_measures_payload(conn, "nope") is None
    assert skill_measures_payload(conn, "") is None


@pytest.mark.parametrize(("by", "order"), sorted(_RANK_ORDERS.items()))
def test_each_ranking_orders_the_public_view(
    rw: sqlite3.Connection, by: str, order: list[str]
) -> None:
    _fill_rank_table(rw)
    payload = skills_payload(rw, by=by)
    rows = _skills(payload)
    assert [row["skill_key"] for row in rows] == order
    assert [row["rank"] for row in rows] == [1, 2, 3, 4, 5]
    assert (payload["by"], payload["days"], payload["window_end"]) == (by, 28, T5_WINDOW_END)
    assert payload["schema"] == API_SCHEMA


def test_a_ranking_row_hides_small_counts_and_keeps_the_rest(rw: sqlite3.Connection) -> None:
    _fill_rank_table(rw)
    rows = {row["skill_key"]: row for row in _skills(skills_payload(rw))}
    assert rows["s1"] == {
        "rank": 1,
        "skill_key": "s1",
        "quality": "full",
        "invocations": 10,
        "usage_excl_nested": 9,
        "users": 9,
        "retention_rate": 0.33,
        "cost_mean_micros": 100.0,
        "error_rate": 0.1,
        "errors_total": 1,
    }
    assert rows["s2"]["users"] == HIDDEN_TEXT
    assert rows["s2"]["retention_rate"] == HIDDEN_TEXT
    assert rows["s2"]["invocations"] == 50
    assert rows["s3"]["cost_mean_micros"] is None
    assert rows["s5"]["error_rate"] is None


def test_the_t5_ranking_hides_every_user_count(conn: sqlite3.Connection) -> None:
    rows = _skills(skills_payload(conn, by="usage"))
    assert [row["skill_key"] for row in rows] == ["alpha", "beta"]
    assert [row["invocations"] for row in rows] == [5, 4]
    assert [row["users"] for row in rows] == [HIDDEN_TEXT, HIDDEN_TEXT]


def test_the_limit_trims_the_ranking(rw: sqlite3.Connection) -> None:
    _fill_rank_table(rw)
    rows = _skills(skills_payload(rw, by="usage", limit=2))
    assert [(row["rank"], row["skill_key"]) for row in rows] == [(1, "s2"), (2, "s5")]
    assert DEFAULT_LIMIT == 50
    assert MAX_LIMIT == 200
    assert len(_skills(skills_payload(rw, limit=MAX_LIMIT))) == 5


def test_the_week_window_and_agent_filter_of_the_ranking(conn: sqlite3.Connection) -> None:
    assert _skills(skills_payload(conn, days=7))
    assert _skills(skills_payload(conn, agent=T5_AGENT))
    assert _skills(skills_payload(conn, agent="not-an-agent")) == []


def test_an_empty_database_ranks_nothing(rw: sqlite3.Connection) -> None:
    payload = skills_payload(rw)
    assert payload["skills"] == []
    assert payload["window_end"] is None
    assert skill_measures_payload(rw, "alpha") is None
    assert daily_series(rw, "alpha", window_end=T5_WINDOW_END, days=7)[0]["invocations"] == 0


@pytest.mark.parametrize(
    "call",
    [
        lambda c: skills_payload(c, by="nope"),
        lambda c: skills_payload(c, by=""),
        lambda c: skills_payload(c, days=14),
        lambda c: skills_payload(c, days=0),
        lambda c: skills_payload(c, days=cast("Any", 28.0)),
        lambda c: skills_payload(c, days=True),
        lambda c: skills_payload(c, limit=0),
        lambda c: skills_payload(c, limit=-1),
        lambda c: skills_payload(c, limit=MAX_LIMIT + 1),
        lambda c: skills_payload(c, limit=True),
        lambda c: skills_payload(c, limit=cast("Any", 2.5)),
        lambda c: skills_payload(c, agent=cast("Any", 5)),
        lambda c: skill_measures_payload(c, "alpha", days=14),
        lambda c: skill_measures_payload(c, "alpha", days=cast("Any", 28.0)),
        lambda c: skill_measures_payload(c, cast("Any", 5)),
        lambda c: daily_series(c, "alpha", window_end=T5_WINDOW_END, days=14),
        lambda c: daily_series(c, "alpha", window_end="2026-11-31"),
        lambda c: daily_series(c, "alpha", window_end="26-11-26"),
        lambda c: daily_series(c, "alpha", window_end="2026-11-26T00:00:00Z"),
        lambda c: daily_series(c, "alpha", window_end=""),
    ],
)
def test_a_bad_argument_is_a_value_error(
    conn: sqlite3.Connection, call: Callable[[sqlite3.Connection], object]
) -> None:
    with pytest.raises(ValueError):
        call(conn)


def test_every_payload_is_json_safe(conn: sqlite3.Connection) -> None:
    payloads: list[object] = [skills_payload(conn, by=by) for by in _RANK_ORDERS]
    payloads += [
        skill_measures_payload(conn, name, days=days)
        for name in ("alpha", "beta")
        for days in (28, 7)
    ]
    payloads += [
        health_payload(conn, now=NOW),
        healthz_payload(),
        daily_series(conn, "alpha", window_end=T5_WINDOW_END),
    ]
    for payload in payloads:
        assert payload is not None
        json.dumps(payload, allow_nan=False)


def test_a_stored_number_that_is_not_finite_becomes_none(rw: sqlite3.Connection) -> None:
    _put_window(
        rw,
        "damaged",
        '{"users": 5, "invocations": 3, "cost_mean_micros": NaN, "error_rate": -Infinity,'
        ' "co_use": [{"skill": "x", "jaccard": Infinity}]}',
    )
    payload = _measures(rw, "damaged")
    assert payload["cost_mean_micros"] is None
    assert payload["error_rate"] is None
    assert payload["co_use"] == [{"skill": "x", "jaccard": None}]
    assert payload["users"] == 5
    json.dumps(payload, allow_nan=False)
    for by in _RANK_ORDERS:
        json.dumps(skills_payload(rw, by=by), allow_nan=False)
    assert _skills(skills_payload(rw))[0]["cost_mean_micros"] is None


def test_a_stored_schema_key_cannot_replace_the_schema_number(rw: sqlite3.Connection) -> None:
    _put_window(rw, "tricky", {"schema": 99, "users": 5, "invocations": 1})
    assert _measures(rw, "tricky")["schema"] == API_SCHEMA


def _fingerprint(path: Path) -> tuple[str, int]:
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns


def test_the_payloads_write_nothing_and_a_write_fails(t5_path: Path) -> None:
    before = _fingerprint(t5_path)
    actions: list[int] = []

    def authorize(action: int, *_rest: Any) -> int:
        actions.append(action)
        return sqlite3.SQLITE_OK

    reader = open_store_readonly(t5_path)
    try:
        reader.set_authorizer(authorize)
        try:
            skills_payload(reader)
            skill_measures_payload(reader, "alpha")
            health_payload(reader, now=NOW)
            healthz_payload()
            daily_series(reader, "alpha", window_end=T5_WINDOW_END)
        finally:
            reader.set_authorizer(None)
        assert actions
        assert set(actions) <= {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
        assert reader.in_transaction is False
        assert reader.total_changes == 0
        with pytest.raises(sqlite3.OperationalError):
            reader.execute("DELETE FROM tel_measure_daily")
    finally:
        reader.close()
    assert _fingerprint(t5_path) == before


ALPHA_DAYS: dict[str, tuple[int, float | None, float | None]] = {
    "2026-11-20": (1, 100.0, 0.0),
    "2026-11-22": (1, 200.0, 0.0),
    "2026-11-25": (3, 400.0, 2 / 3),
}
BETA_DAYS: dict[str, tuple[int, float | None, float | None]] = {
    "2026-11-20": (1, 50.0, 0.0),
    "2026-11-22": (1, 60.0, 0.0),
    "2026-11-24": (1, 70.0, 0.0),
    "2026-11-25": (1, 90.0, 0.0),
}


def _shape(
    series: list[dict[str, object]],
) -> dict[str, tuple[object, object, object]]:
    return {
        str(entry["day"]): (entry["invocations"], entry["cost_mean_micros"], entry["error_rate"])
        for entry in series
    }


def test_the_daily_series_of_t5_alpha(conn: sqlite3.Connection) -> None:
    series = daily_series(conn, "alpha", window_end=T5_WINDOW_END)
    days = [str(entry["day"]) for entry in series]
    assert len(days) == 28
    assert days == sorted(set(days))
    assert (days[0], days[-1]) == ("2026-10-30", "2026-11-26")
    for entry in series:
        assert set(entry) == {"day", "invocations", "cost_mean_micros", "error_rate"}
    shape = _shape(series)
    for day, values in shape.items():
        assert values == ALPHA_DAYS.get(day, (0, None, None)), day


def test_the_daily_series_of_the_week_and_of_beta(conn: sqlite3.Connection) -> None:
    week = daily_series(conn, "beta", window_end=T5_WINDOW_END, days=7)
    assert [entry["day"] for entry in week][0] == "2026-11-20"
    assert len(week) == 7
    for day, values in _shape(week).items():
        assert values == BETA_DAYS.get(day, (0, None, None)), day


def test_the_daily_series_honours_the_agent(conn: sqlite3.Connection) -> None:
    every = daily_series(conn, "alpha", window_end=T5_WINDOW_END)
    assert daily_series(conn, "alpha", window_end=T5_WINDOW_END, agent=T5_AGENT) == every
    other = daily_series(conn, "alpha", window_end=T5_WINDOW_END, agent="not-an-agent")
    assert [entry["invocations"] for entry in other] == [0] * 28
    unknown = daily_series(conn, "nope", window_end=T5_WINDOW_END)
    assert [entry["invocations"] for entry in unknown] == [0] * 28


def test_a_daily_series_never_holds_a_user_count(rw: sqlite3.Connection) -> None:
    _put_daily(rw, "k", "2026-11-26", invocations=2, cost_sum=None, cost_n=0, error_inv=0)
    _put_daily(rw, "k", "2026-11-25", invocations=0, cost_sum=0, cost_n=0, error_inv=0)
    _put_daily(rw, "k", "2026-11-24", invocations=2, cost_sum=10, cost_n=4, error_inv=1)
    series = daily_series(rw, "k", window_end=T5_WINDOW_END, days=7)
    shape = _shape(series)
    assert shape["2026-11-26"] == (2, None, 0.0)
    assert shape["2026-11-25"] == (0, None, None)
    assert shape["2026-11-24"] == (2, 2.5, 0.5)
    assert shape["2026-11-23"] == (0, None, None)
    assert all("users" not in entry for entry in series)
    assert "users" not in json.dumps(series)


def test_a_hostile_skill_key_is_only_data(conn: sqlite3.Connection) -> None:
    assert skill_measures_payload(conn, HOSTILE_KEY) is None
    series = daily_series(conn, HOSTILE_KEY, window_end=T5_WINDOW_END)
    assert [entry["invocations"] for entry in series] == [0] * 28
    assert (
        conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'tel_batch'").fetchone()[0]
        == 1
    )
    assert conn.execute("SELECT COUNT(*) FROM tel_measure_daily").fetchone()[0] > 0
    assert conn.execute("SELECT COUNT(*) FROM tel_measure_window").fetchone()[0] > 0


def test_a_stored_hostile_skill_key_is_found_by_its_exact_name(rw: sqlite3.Connection) -> None:
    _put_window(rw, HOSTILE_KEY, {"users": 5, "invocations": 7})
    _put_daily(rw, HOSTILE_KEY, "2026-11-26", invocations=7, cost_sum=70, cost_n=7, error_inv=0)
    payload = _measures(rw, HOSTILE_KEY)
    assert (payload["skill_key"], payload["invocations"]) == (HOSTILE_KEY, 7)
    series = daily_series(rw, HOSTILE_KEY, window_end=T5_WINDOW_END, days=7)
    assert series[-1] == {
        "day": "2026-11-26",
        "invocations": 7,
        "cost_mean_micros": 10.0,
        "error_rate": 0.0,
    }
    for other in ("a", "%", "a'b", HOSTILE_KEY + " "):
        assert skill_measures_payload(rw, other) is None
        assert daily_series(rw, other, window_end=T5_WINDOW_END, days=7)[-1]["invocations"] == 0
    assert (
        rw.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'tel_batch'").fetchone()[0] == 1
    )
