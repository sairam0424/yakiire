"""S05 pipeline M3, unit U3: `dash.read.leader_rows`, the ranking of the leaderboards."""

from __future__ import annotations

import itertools
import random
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import pytest

from tests.dash import support
from tests.telemetry.pipeline.measure_support import ALPHA_EXPECTED, BETA_EXPECTED
from yakiire.dash.read import LEADER_KEYS, leader_rows, read_windows
from yakiire.telemetry.measure_display import HIDDEN, Surface
from yakiire.telemetry.measures import SkillMeasures

ROW_KEYS = {"rank", "skill_key", "quality", "value", "invocations", "users"}

# Seven skills, named so that the order of the names is not the order of any ranking.
# users, invocations, cost, error rate, errors, retention rate, retained users
_TABLE = {
    "a": (4, 30, 50.0, 0.1, 3, 0.25, 1),
    "b": (9, 10, 400.0, 0.5, 5, 0.9, 8),
    "c": (3, 20, None, 0.5, 9, 1.0, 3),
    "d": (7, 20, 200.0, None, None, None, None),
    "e": (0, 0, 0.0, 0.0, 0, 0.0, 0),
    "f": (2, 40, 300.0, 0.3, 6, 0.5, 1),
    "g": (None, 3, 10.0, 0.2, 1, None, None),
}

# (by, surface) -> the skills in rank order
ORDERS = {
    ("users", "owner"): "bdacfeg",
    ("users", "public"): "bdacefg",
    ("usage", "owner"): "facdbge",
    ("usage", "public"): "facdbge",
    ("cost", "owner"): "bfdagec",
    ("cost", "public"): "bfdagec",
    ("errors", "owner"): "cbfgaed",
    ("errors", "public"): "cbfgaed",
    ("retention", "owner"): "cbfaedg",
    ("retention", "public"): "cbaefdg",
}
VALUES = {
    ("users", "owner"): [9, 7, 4, 3, 2, 0, None],
    ("users", "public"): [9, 7, 4, 3, HIDDEN, HIDDEN, None],
    ("usage", "owner"): [40, 30, 20, 20, 10, 3, 0],
    ("cost", "owner"): [400.0, 300.0, 200.0, 50.0, 10.0, 0.0, None],
    ("errors", "owner"): [0.5, 0.5, 0.3, 0.2, 0.1, 0.0, None],
    ("retention", "owner"): [1.0, 0.9, 0.5, 0.25, 0.0, None, None],
    ("retention", "public"): [1.0, 0.9, HIDDEN, HIDDEN, HIDDEN, None, None],
}


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    _, connection = support.make_db(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


def _m(skill: str, **data: object) -> SkillMeasures:
    return SkillMeasures(
        skill_key=skill,
        window_end="2026-11-26",
        window_days=28,
        agent="*",
        team="*",
        quality="full",
        data=data,
    )


def _from_row(skill: str, row: tuple[object, ...]) -> SkillMeasures:
    users, invocations, cost, error_rate, errors, retention, retained = row
    return _m(
        skill,
        users=users,
        invocations=invocations,
        cost_mean_micros=cost,
        error_rate=error_rate,
        errors_total=errors,
        retention_rate=retention,
        retained_users=retained,
    )


def _table_windows() -> list[SkillMeasures]:
    return [_from_row(skill, row) for skill, row in _TABLE.items()]


def _skills(rows: list[dict[str, object]]) -> str:
    return "".join(str(row["skill_key"]) for row in rows)


def _surface(name: str) -> Surface:
    return cast(Surface, name)


@pytest.mark.parametrize(("by", "surface"), sorted(ORDERS))
def test_the_order_of_each_ranking(by: str, surface: str) -> None:
    rows = leader_rows(_table_windows(), by=by, surface=_surface(surface), limit=50)
    assert _skills(rows) == ORDERS[(by, surface)]
    assert [row["rank"] for row in rows] == [1, 2, 3, 4, 5, 6, 7]


@pytest.mark.parametrize(("by", "surface"), sorted(VALUES))
def test_the_value_of_each_ranking(by: str, surface: str) -> None:
    rows = leader_rows(_table_windows(), by=by, surface=_surface(surface), limit=50)
    assert [row["value"] for row in rows] == VALUES[(by, surface)]


def test_a_row_has_the_documented_fields() -> None:
    rows = leader_rows(_table_windows(), by="users", surface="public", limit=50)
    assert all(set(row) == ROW_KEYS for row in rows)
    assert rows[0] == {
        "rank": 1,
        "skill_key": "b",
        "quality": "full",
        "value": 9,
        "invocations": 10,
        "users": 9,
    }
    hidden = rows[4]
    assert hidden == {
        "rank": 5,
        "skill_key": "e",
        "quality": "full",
        "value": HIDDEN,
        "invocations": 0,
        "users": HIDDEN,
    }


def test_the_owner_surface_shows_exact_counts_and_the_public_one_does_not() -> None:
    owner = leader_rows(_table_windows(), by="users", surface="owner", limit=50)
    public = leader_rows(_table_windows(), by="users", surface="public", limit=50)
    assert {row["skill_key"]: row["users"] for row in owner}["f"] == 2
    assert {row["skill_key"]: row["users"] for row in public}["f"] == HIDDEN


@pytest.mark.parametrize("by", LEADER_KEYS)
def test_a_visible_number_beats_a_hidden_count_beats_no_data(by: str) -> None:
    rows = leader_rows(_table_windows(), by=by, surface="public", limit=50)
    classes = []
    for row in rows:
        value = row["value"]
        classes.append(2 if value is None else 1 if value == HIDDEN else 0)
    assert classes == sorted(classes)


@pytest.mark.parametrize("surface", ["owner", "public"])
@pytest.mark.parametrize("by", LEADER_KEYS)
def test_the_input_order_does_not_change_the_result(by: str, surface: str) -> None:
    base = _table_windows()
    expected = leader_rows(base, by=by, surface=_surface(surface), limit=50)
    for seed in range(30):
        shuffled = list(base)
        random.Random(seed).shuffle(shuffled)
        assert leader_rows(shuffled, by=by, surface=_surface(surface), limit=50) == expected


def test_ties_go_by_skill_key_in_code_point_order() -> None:
    names = ["b", "é", "a", "Z", "B"]
    windows = [_m(name, users=5, invocations=1) for name in names]
    rows = leader_rows(windows, by="users", surface="owner", limit=50)
    assert [row["skill_key"] for row in rows] == ["B", "Z", "a", "b", "é"]
    rows = leader_rows(list(reversed(windows)), by="usage", surface="public", limit=50)
    assert [row["skill_key"] for row in rows] == ["B", "Z", "a", "b", "é"]


@pytest.mark.parametrize(
    ("by", "field", "partner"),
    [("users", "users", "invocations"), ("retention", "retained_users", "users")],
)
def test_hidden_counts_cannot_be_told_apart_by_the_public_order(
    by: str, field: str, partner: str
) -> None:
    names = ["x", "y", "z"]
    reference: list[dict[str, object]] | None = None
    for counts in itertools.permutations([0, 1, 2]):
        for order in itertools.permutations(range(3)):
            windows = [
                _m(
                    names[i],
                    users=counts[i] if field == "users" else 10,
                    retained_users=counts[i] if field == "retained_users" else 10,
                    retention_rate=counts[i] / 10,
                    invocations=5,
                )
                for i in order
            ]
            rows = leader_rows(windows, by=by, surface="public", limit=50)
            assert _skills(rows) == "xyz"
            assert all(row["value"] == HIDDEN for row in rows)
            if reference is None:
                reference = rows
            assert rows == reference, partner


def test_the_t5_database_ranks_like_the_oracle(conn: sqlite3.Connection) -> None:
    windows = read_windows(conn, window_days=28)
    expected = {
        "users": ("owner", ALPHA_EXPECTED["users"], BETA_EXPECTED["users"]),
        "usage": ("owner", ALPHA_EXPECTED["invocations"], BETA_EXPECTED["invocations"]),
        "cost": ("owner", ALPHA_EXPECTED["cost_mean_micros"], BETA_EXPECTED["cost_mean_micros"]),
        "errors": ("owner", ALPHA_EXPECTED["error_rate"], BETA_EXPECTED["error_rate"]),
        "retention": (
            "owner",
            ALPHA_EXPECTED["retention_rate"],
            BETA_EXPECTED["retention_rate"],
        ),
    }
    for by, (surface, alpha, beta) in expected.items():
        rows = leader_rows(windows, by=by, surface=_surface(surface), limit=10)
        assert [(row["skill_key"], row["value"]) for row in rows] == [
            ("alpha", alpha),
            ("beta", beta),
        ]


def test_the_t5_public_surface_hides_the_small_groups(conn: sqlite3.Connection) -> None:
    windows = read_windows(conn, window_days=28)
    for by in ("users", "retention"):
        rows = leader_rows(windows, by=by, surface="public", limit=10)
        assert [(row["skill_key"], row["value"]) for row in rows] == [
            ("alpha", HIDDEN),
            ("beta", HIDDEN),
        ]
    usage = leader_rows(windows, by="usage", surface="public", limit=10)
    assert [row["value"] for row in usage] == [
        ALPHA_EXPECTED["invocations"],
        BETA_EXPECTED["invocations"],
    ]


def test_limit_cuts_the_list_and_ranks_count_from_one() -> None:
    windows = _table_windows()
    rows = leader_rows(windows, by="usage", surface="owner", limit=3)
    assert _skills(rows) == "fac"
    assert [row["rank"] for row in rows] == [1, 2, 3]
    assert len(leader_rows(windows, by="usage", surface="owner", limit=1)) == 1
    assert len(leader_rows(windows, by="usage", surface="owner", limit=500)) == len(_TABLE)
    assert leader_rows([], by="usage", surface="public", limit=5) == []


def test_values_that_are_not_numbers_count_as_no_data() -> None:
    windows = [
        _m("p", users=3),
        _m("q", users=True),
        _m("r", users=float("nan")),
        _m("s", users="many"),
        _m("t"),
        _m("u", users=float("inf")),
        _m("v", users=1),
    ]
    rows = leader_rows(windows, by="users", surface="owner", limit=50)
    assert _skills(rows) == "pvqrstu"
    assert [row["value"] for row in rows] == [3, 1, None, None, None, None, None]


@pytest.mark.parametrize(
    ("by", "surface", "limit"),
    [
        ("trust", "owner", 5),
        ("", "owner", 5),
        ("users", "owner", 0),
        ("users", "owner", -1),
        ("users", "private", 5),
    ],
)
def test_bad_arguments_are_a_value_error(by: str, surface: str, limit: int) -> None:
    with pytest.raises(ValueError):
        leader_rows(_table_windows(), by=by, surface=_surface(surface), limit=limit)
    with pytest.raises(ValueError):
        leader_rows([], by=by, surface=_surface(surface), limit=limit)


def test_the_input_is_not_mutated() -> None:
    windows = _table_windows()
    keys_before = [m.skill_key for m in windows]
    data_before = [m.as_dict() for m in windows]
    for by in LEADER_KEYS:
        for surface in ("owner", "public"):
            leader_rows(windows, by=by, surface=_surface(surface), limit=3)
    assert [m.skill_key for m in windows] == keys_before
    assert [m.as_dict() for m in windows] == data_before
