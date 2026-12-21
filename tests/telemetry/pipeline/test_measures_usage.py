"""S05 measures, part 1 (M2 unit U11): window, `SkillMeasures`, nearest rank, measures 1-4 and 11.

Every expected value is typed by hand from the spec (the T5 oracle in `measure_support`, or a
fraction written out next to the case), never computed by the code under test. Rows are written by
plain SQL, so each test states exactly the data the measure reads. No guard module is imported and
nothing is mocked.
"""

from __future__ import annotations

import dataclasses
import math
import sqlite3
from collections.abc import Iterator, Mapping, MutableMapping, Sequence
from typing import cast

import pytest

from tests.telemetry.pipeline.measure_support import (
    ALPHA_EXPECTED,
    BETA_EXPECTED,
    T5_WINDOW_END,
    build_t5,
    insert_invocation,
    insert_session,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.measures import (
    MIN_GROUP,
    MIN_SUPPORT,
    RETENTION_DAYS,
    RETENTION_WINDOW,
    SkillMeasures,
    make_window,
    measure_agents,
    measure_co_use,
    measure_reach,
    measure_retention,
    measure_usage,
    nearest_rank,
)

USAGE_KEYS = (
    "invocations",
    "inv_agent",
    "inv_user",
    "inv_nested",
    "usage_excl_nested",
    "users",
    "sessions",
)


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def t5(db: sqlite3.Connection) -> sqlite3.Connection:
    build_t5(db)
    return db


def _pick(expected: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    return {key: expected[key] for key in keys}


def _add(
    conn: sqlite3.Connection,
    key: str,
    *,
    skill_key: str = "s",
    user_key: str | None = "U1",
    session_id: str = "S1",
    day: str = "2026-11-20",
    kind: str = "agent",
    agent: str = "claude-code",
    quality: str = "full",
    team_key: str | None = None,
    is_eval: int = 0,
    name_redacted: int = 0,
) -> None:
    """One invocation of skill `s`, user `U1`, session `S1`, on 2026-11-20 unless overridden."""
    insert_invocation(
        conn,
        key,
        skill_key=skill_key,
        user_key=user_key,
        session_id=session_id,
        day=day,
        kind=kind,
        agent=agent,
        quality=quality,
        team_key=team_key,
        is_eval=is_eval,
        name_redacted=name_redacted,
    )


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


# --- nearest_rank ---------------------------------------------------------------------------


def test_constants_match_the_spec() -> None:
    assert (RETENTION_DAYS, RETENTION_WINDOW, MIN_SUPPORT, MIN_GROUP) == (3, 28, 3, 3)


@pytest.mark.parametrize(
    ("values", "q", "expected"),
    [
        ([1, 2, 3, 4, 5], 0.9, 5),  # ceil(4.5) - 1 = 4; a floor would give index 3 and the value 4
        ([1, 2, 3, 4, 5], 0.5, 3),  # ceil(2.5) - 1 = 2
        ([50, 60, 70, 90], 0.5, 60),  # ceil(2) - 1 = 1: an exact product stays at its own rank
        ([50, 60, 70, 90], 0.9, 90),  # ceil(3.6) - 1 = 3
        ([300, 100, 500, 200, 400], 0.9, 500),  # sorted first: [100, 200, 300, 400, 500]
        ([300, 100, 500, 200, 400], 0.5, 300),
        ([4000, 1000, 5000, 3000, 2000], 0.9, 5000),
        ([7, 7, 7], 0.1, 7),
        ([2.5, 1.5], 1.0, 2.5),
    ],
)
def test_nearest_rank_takes_the_ceiling_rank(
    values: list[int | float], q: float, expected: int | float
) -> None:
    assert nearest_rank(values, q) == expected


def test_nearest_rank_of_point_seven_on_ten_values_is_the_seventh() -> None:
    ten = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
    assert nearest_rank(ten, 0.7) == 70  # index 6


@pytest.mark.parametrize(
    ("count", "q", "expected"),
    [
        (100, 0.07, 7),  # 0.07 * 100 is 7.000000000000001: an unrounded ceiling would give 8
        (50, 0.14, 7),  # 0.14 * 50 is 7.000000000000001
        (25, 0.28, 7),  # 0.28 * 25 is 7.000000000000001
    ],
)
def test_nearest_rank_float_noise_does_not_move_the_rank(
    count: int, q: float, expected: int
) -> None:
    assert q * count > expected  # the premise: the product is a hair above the integer rank
    assert nearest_rank(list(range(1, count + 1)), q) == expected


@pytest.mark.parametrize("q", [0.01, 0.25, 0.5, 0.9, 1.0])
def test_nearest_rank_is_a_member_of_the_input(q: float) -> None:
    values = [13, 2, 99, 41, 8, 8, 70]
    assert nearest_rank(values, q) in values


def test_nearest_rank_of_one_is_the_maximum_and_a_tiny_q_the_minimum() -> None:
    values = (30, 10, 20)
    assert nearest_rank(values, 1.0) == 30
    assert nearest_rank(values, 1e-9) == 10


@pytest.mark.parametrize("q", [0.5, 1.0])
def test_nearest_rank_of_no_values_is_none(q: float) -> None:
    assert nearest_rank([], q) is None


@pytest.mark.parametrize("q", [0, 0.0, -0.1, 1.0000001, 2, math.nan, math.inf])
def test_nearest_rank_rejects_q_outside_zero_to_one(q: float) -> None:
    with pytest.raises(ValueError, match=r"\(0, 1\]"):
        nearest_rank([1, 2, 3], q)
    with pytest.raises(ValueError, match=r"\(0, 1\]"):
        nearest_rank([], q)


def test_nearest_rank_rejects_nan_values() -> None:
    with pytest.raises(ValueError, match="NaN"):
        nearest_rank([1.0, math.nan], 0.5)


def test_nearest_rank_leaves_its_input_alone() -> None:
    values = [5, 1, 4, 2, 3]
    assert nearest_rank(values, 0.5) == 3
    assert values == [5, 1, 4, 2, 3]


# --- SkillMeasures --------------------------------------------------------------------------


def _measures(data: Mapping[str, object]) -> SkillMeasures:
    return SkillMeasures("alpha", "2026-11-26", 28, "*", "*", "full", data)


def test_as_dict_is_the_data_plus_the_identity_keys() -> None:
    assert _measures({"users": 2, "co_use": []}).as_dict() == {
        "users": 2,
        "co_use": [],
        "skill_key": "alpha",
        "window_end": "2026-11-26",
        "window_days": 28,
        "agent": "*",
        "team": "*",
        "quality": "full",
    }


def test_data_is_a_read_only_copy() -> None:
    source: dict[str, object] = {"users": 2}
    measures = _measures(source)
    source["users"] = 99
    assert measures.data["users"] == 2
    with pytest.raises(TypeError):
        cast(MutableMapping[str, object], measures.data)["users"] = 5


def test_as_dict_returns_a_new_dict_each_time() -> None:
    measures = _measures({"users": 2})
    first = measures.as_dict()
    first["users"] = 99
    assert measures.as_dict()["users"] == 2


def test_skill_measures_is_frozen() -> None:
    measures = _measures({})
    with pytest.raises(dataclasses.FrozenInstanceError):
        _assign(measures, "quality", "degraded")


# --- the window -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("window_end", "days", "start"),
    [
        ("2026-11-26", 28, "2026-10-30"),
        ("2026-11-26", 1, "2026-11-26"),
        ("2026-01-03", 7, "2025-12-28"),
        ("2028-03-01", 2, "2028-02-29"),
    ],
)
def test_the_window_ends_on_the_given_day_and_starts_days_minus_one_before(
    window_end: str, days: int, start: str
) -> None:
    window = make_window(window_end, days)
    assert (window.start_day, window.end_day) == (start, window_end)
    assert (window.agent, window.team) == ("*", "*")


@pytest.mark.parametrize(
    ("window_end", "days"),
    [
        ("2026-13-01", 28),
        ("2026-02-30", 28),
        ("2026-11-26T00:00:00Z", 28),
        ("2026-11-26 ", 28),
        ("2026-1-3", 28),
        ("", 28),
        ("2026-11-26", 0),
        ("2026-11-26", -3),
        ("1970-01-02", 400),
    ],
)
def test_a_bad_window_is_a_value_error(window_end: str, days: int) -> None:
    with pytest.raises(ValueError):
        make_window(window_end, days)


def test_window_edges_27_days_back_is_inside_and_28_back_is_outside(
    db: sqlite3.Connection,
) -> None:
    _add(db, "k-27", day="2026-10-30", session_id="S27")  # 27 days before the window end
    _add(db, "k-28", day="2026-10-29", session_id="S28")  # 28 days before: one day too early
    _add(db, "k-0", day="2026-11-26", session_id="S0")  # the window end itself
    _add(db, "k+1", day="2026-11-27", session_id="S+1")  # the day after
    usage = measure_usage(db, "s", make_window(T5_WINDOW_END))
    assert (usage["invocations"], usage["sessions"]) == (2, 2)
    one_day = measure_usage(db, "s", make_window("2026-10-29", 1))
    assert one_day["invocations"] == 1


# --- measure 1: usage -----------------------------------------------------------------------


def test_usage_of_alpha_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    usage = measure_usage(t5, "alpha", make_window(T5_WINDOW_END))
    assert usage == _pick(ALPHA_EXPECTED, USAGE_KEYS)
    assert usage["usage_excl_nested"] == 4  # five rows, one of them nested


def test_usage_of_beta_is_read_off_the_t5_table(t5: sqlite3.Connection) -> None:
    # i6 user S1 U1, i7 agent S5 U3, i8 agent S3 U1, i9 user S2 U1
    assert measure_usage(t5, "beta", make_window(T5_WINDOW_END)) == {
        "invocations": BETA_EXPECTED["invocations"],
        "inv_agent": 2,
        "inv_user": 2,
        "inv_nested": 0,
        "usage_excl_nested": 4,
        "users": BETA_EXPECTED["users"],
        "sessions": 4,
    }


def test_a_skill_with_no_rows_has_zero_counts(t5: sqlite3.Connection) -> None:
    assert measure_usage(t5, "gamma", make_window(T5_WINDOW_END)) == dict.fromkeys(USAGE_KEYS, 0)


def test_eval_and_redacted_rows_are_left_out_of_every_count(db: sqlite3.Connection) -> None:
    _add(db, "keep")
    _add(db, "eval", is_eval=1, user_key="U2", session_id="S2")
    _add(db, "redacted", name_redacted=1, user_key="U3", session_id="S3")
    window = make_window(T5_WINDOW_END)
    assert measure_usage(db, "s", window) == {
        "invocations": 1,
        "inv_agent": 1,
        "inv_user": 0,
        "inv_nested": 0,
        "usage_excl_nested": 1,
        "users": 1,
        "sessions": 1,
    }
    assert measure_retention(db, "s", window) == {"retained_users": 0, "retention_rate": 0.0}


def test_a_null_user_key_is_not_a_user_but_is_an_invocation(db: sqlite3.Connection) -> None:
    _add(db, "known")
    _add(db, "unknown", user_key=None, session_id="S2")
    usage = measure_usage(db, "s", make_window(T5_WINDOW_END))
    assert (usage["invocations"], usage["users"], usage["sessions"]) == (2, 1, 2)


def test_an_inferred_row_counts_in_the_total_and_in_no_kind(db: sqlite3.Connection) -> None:
    _add(db, "inf", kind="inferred")
    _add(db, "nest", kind="nested", session_id="S2")
    usage = measure_usage(db, "s", make_window(T5_WINDOW_END))
    assert usage["invocations"] == 2
    assert (usage["inv_agent"], usage["inv_user"], usage["inv_nested"]) == (0, 0, 1)
    assert usage["usage_excl_nested"] == 1


def test_agent_and_team_filters_narrow_the_rows(db: sqlite3.Connection) -> None:
    _add(db, "a1", agent="claude-code", team_key="t1")
    _add(db, "a2", agent="claude-code", team_key="t2", session_id="S2")
    _add(db, "a3", agent="opencode", team_key="t1", session_id="S3")
    _add(db, "a4", agent="opencode", team_key=None, session_id="S4")

    def invocations(agent: str, team: str) -> object:
        return measure_usage(db, "s", make_window(T5_WINDOW_END, agent=agent, team=team))[
            "invocations"
        ]

    assert invocations("*", "*") == 4
    assert invocations("claude-code", "*") == 2
    assert invocations("opencode", "*") == 2
    assert invocations("*", "t1") == 2
    assert invocations("opencode", "t1") == 1
    assert invocations("*", "t3") == 0


def test_a_hostile_skill_key_is_bound_as_a_value(t5: sqlite3.Connection) -> None:
    window = make_window(T5_WINDOW_END)
    usage = measure_usage(t5, "x'; DROP TABLE tel_invocation; --", window)
    assert usage["invocations"] == 0
    assert measure_usage(t5, "alpha", window)["invocations"] == 5


def test_measures_write_nothing(t5: sqlite3.Connection) -> None:
    before = t5.total_changes
    window = make_window(T5_WINDOW_END)
    users = measure_usage(t5, "alpha", window)["users"]
    assert isinstance(users, int)
    measure_retention(t5, "alpha", window)
    measure_reach(t5, window, users)
    measure_co_use(t5, "alpha", window)
    measure_agents(t5, "alpha", window)
    assert t5.total_changes == before
    assert not t5.in_transaction


# --- measure 2: retention -------------------------------------------------------------------


def test_retention_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    window = make_window(T5_WINDOW_END)
    keys = ("retained_users", "retention_rate")
    assert measure_retention(t5, "alpha", window) == _pick(ALPHA_EXPECTED, keys)
    assert measure_retention(t5, "beta", window) == _pick(BETA_EXPECTED, keys)


def test_retention_needs_three_distinct_days_inside_the_window(db: sqlite3.Connection) -> None:
    for number, day in enumerate(("2026-11-20", "2026-11-21", "2026-11-22")):  # U1: 3 days
        _add(db, f"u1-{number}", day=day, session_id=f"A{number}")
    for number, day in enumerate(("2026-11-20", "2026-11-21")):  # U2: 2 days
        _add(db, f"u2-{number}", user_key="U2", day=day, session_id=f"B{number}")
    for number in range(4):  # U3: 4 rows on one day
        _add(db, f"u3-{number}", user_key="U3", session_id=f"C{number}")
    for number, day in enumerate(("2026-10-29", "2026-11-21", "2026-11-22")):  # U4: 1 day is out
        _add(db, f"u4-{number}", user_key="U4", day=day, session_id=f"D{number}")
    _add(db, "null-user", user_key=None, session_id="E1")
    assert measure_retention(db, "s", make_window(T5_WINDOW_END)) == {
        "retained_users": 1,
        "retention_rate": 0.25,  # one of the four users with a key
    }


def test_retention_rate_is_none_when_there_are_no_users(db: sqlite3.Connection) -> None:
    assert measure_retention(db, "s", make_window(T5_WINDOW_END)) == {
        "retained_users": 0,
        "retention_rate": None,
    }
    _add(db, "no-user", user_key=None)
    assert measure_retention(db, "s", make_window(T5_WINDOW_END))["retention_rate"] is None


# --- measure 3: reach -----------------------------------------------------------------------


def test_reach_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    window = make_window(T5_WINDOW_END)
    keys = ("active_users", "reach")
    alpha = measure_reach(t5, window, 2)
    assert alpha == _pick(ALPHA_EXPECTED, keys)
    assert measure_reach(t5, window, 2)["reach"] == BETA_EXPECTED["reach"]
    assert alpha["active_users"] == 4  # S6 (U4) holds no skill and is still an active user


def test_active_users_are_the_non_eval_users_of_sessions_started_in_the_window(
    db: sqlite3.Connection,
) -> None:
    insert_session(db, "A", "U1", "2026-11-20")
    insert_session(db, "A2", "U1", "2026-11-21")  # the same user twice is one user
    insert_session(db, "B", "U2", "2026-11-20", is_eval=1)
    insert_session(db, "C", "U3", "2026-10-29")  # one day before the window
    insert_session(db, "D", None, "2026-11-20")
    insert_session(db, "E", "U4", "2026-10-30", agent="opencode")
    insert_session(db, "F", "U5", "2026-11-26", team_key="t1")
    insert_session(db, "G", "U6", "2026-11-27")  # one day after the window
    window = make_window(T5_WINDOW_END)
    # U1, U4 and U5 are the only non-eval users with a key whose session started in the window
    assert measure_reach(db, window, 2) == {"active_users": 3, "reach": 2 / 3}
    only_claude = make_window(T5_WINDOW_END, agent="claude-code")
    assert measure_reach(db, only_claude, 3)["active_users"] == 2
    only_team = make_window(T5_WINDOW_END, team="t1")
    assert measure_reach(db, only_team, 1) == {"active_users": 1, "reach": 1.0}


def test_reach_is_none_when_there_are_no_active_users(db: sqlite3.Connection) -> None:
    assert measure_reach(db, make_window(T5_WINDOW_END), 0) == {"active_users": 0, "reach": None}


# --- measure 4: co-use ----------------------------------------------------------------------


def test_co_use_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    window = make_window(T5_WINDOW_END)
    assert measure_co_use(t5, "alpha", window) == _pick(ALPHA_EXPECTED, ("co_use",))
    assert measure_co_use(t5, "beta", window) == _pick(BETA_EXPECTED, ("co_use",))
    pair = measure_co_use(t5, "alpha", window)["co_use"]
    assert isinstance(pair, list)
    assert pair[0]["jaccard"] == 3 / 5  # sessions_alpha 4, sessions_beta 4, both 3


def _shared_sessions(db: sqlite3.Connection, skill: str, sessions: Sequence[str]) -> None:
    for session in sessions:
        _add(db, f"{skill}-{session}", skill_key=skill, session_id=session)


def test_co_use_needs_at_least_three_sessions_and_counts_each_session_once(
    db: sqlite3.Connection,
) -> None:
    _shared_sessions(db, "s", ["M1", "M2", "M3", "M4"])
    _shared_sessions(db, "two", ["M1", "M2"])
    _shared_sessions(db, "three", ["M1", "M2", "M3"])
    _add(db, "three-again", skill_key="three", session_id="M1")  # a second row, same session
    _add(db, "s-again", session_id="M1")
    assert measure_co_use(db, "s", make_window(T5_WINDOW_END)) == {
        "co_use": [{"skill": "three", "sessions_both": 3, "jaccard": 3 / 4}]
    }


def test_co_use_leaves_out_eval_rows_and_other_windows(db: sqlite3.Connection) -> None:
    _shared_sessions(db, "s", ["M1", "M2", "M3"])
    for session in ("M1", "M2"):
        _add(db, f"ok-{session}", skill_key="t", session_id=session)
    _add(db, "ev", skill_key="t", session_id="M3", is_eval=1)
    window = make_window(T5_WINDOW_END)
    assert measure_co_use(db, "s", window)["co_use"] == []
    _add(db, "late", skill_key="t", session_id="M3", day="2026-10-29")  # before the window
    assert measure_co_use(db, "s", window)["co_use"] == []


def _co_use_fixture(db: sqlite3.Connection, order: Sequence[str]) -> None:
    sessions = ["M1", "M2", "M3", "M4"]
    shapes = {
        "hi": sessions,  # both 4, jaccard 4/4
        "tie_b": sessions[:3],  # both 3, jaccard 3/4
        "tie_a": sessions[:3],
        **{f"p{n}": [*sessions[:3], *(f"p{n}-x{i}" for i in range(n))] for n in range(1, 10)},
    }
    _shared_sessions(db, "s", sessions)
    for skill in order:
        _shared_sessions(db, skill, shapes[skill])


EXPECTED_CO_USE_ORDER = ["hi", "tie_a", "tie_b", "p1", "p2", "p3", "p4", "p5", "p6", "p7"]


@pytest.mark.parametrize("reverse", [False, True])
def test_co_use_keeps_the_best_ten_ordered_by_count_jaccard_then_name(
    db: sqlite3.Connection, reverse: bool
) -> None:
    names = ["hi", "tie_b", "tie_a", *(f"p{n}" for n in range(1, 10))]
    _co_use_fixture(db, names[::-1] if reverse else names)
    pairs = measure_co_use(db, "s", make_window(T5_WINDOW_END))["co_use"]
    assert isinstance(pairs, list)
    assert [pair["skill"] for pair in pairs] == EXPECTED_CO_USE_ORDER
    assert [pair["sessions_both"] for pair in pairs] == [4, *([3] * 9)]
    # p_n shares 3 sessions of the 3 + n it has with the 4 of s: 3 / (4 + (3 + n) - 3)
    assert [pair["jaccard"] for pair in pairs[:6]] == [1.0, 3 / 4, 3 / 4, 3 / 5, 3 / 6, 3 / 7]


# --- measure 11: agents and coverage --------------------------------------------------------


def test_agents_and_coverage_match_the_t5_oracle(t5: sqlite3.Connection) -> None:
    window = make_window(T5_WINDOW_END)
    assert measure_agents(t5, "alpha", window) == _pick(ALPHA_EXPECTED, ("agents", "coverage"))


def test_agents_count_the_invocations_of_each_agent_and_the_filter_narrows_them(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a1", agent="opencode")
    _add(db, "a2", agent="claude-code", session_id="S2")
    _add(db, "a3", agent="claude-code", session_id="S3")
    both = measure_agents(db, "s", make_window(T5_WINDOW_END))
    agents = both["agents"]
    assert isinstance(agents, dict)
    assert agents == {"claude-code": 2, "opencode": 1}
    assert list(agents) == ["claude-code", "opencode"]
    only = measure_agents(db, "s", make_window(T5_WINDOW_END, agent="opencode"))
    assert only == {"agents": {"opencode": 1}, "coverage": {"opencode": "hook"}}


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([("inferred", "full")], "inferred"),  # all inferred wins over any quality
        ([("inferred", "otel_only"), ("inferred", "hook_only")], "inferred"),
        ([("inferred", "otel_only"), ("agent", "full")], "hook"),
        ([("agent", "full")], "hook"),
        ([("user", "degraded")], "hook"),
        ([("agent", "hook_only")], "hook"),
        ([("agent", "otel_only"), ("agent", "degraded")], "hook"),
        ([("agent", "otel_only")], "otel"),
        ([("agent", "otel_only"), ("inferred", "otel_only")], "otel"),
    ],
)
def test_coverage_is_inferred_hook_or_otel(
    db: sqlite3.Connection, rows: list[tuple[str, str]], expected: str
) -> None:
    for number, (kind, quality) in enumerate(rows):
        _add(db, f"c{number}", kind=kind, quality=quality, session_id=f"S{number}")
    assert measure_agents(db, "s", make_window(T5_WINDOW_END))["coverage"] == {
        "claude-code": expected
    }


def test_a_skill_with_no_rows_has_no_agents(db: sqlite3.Connection) -> None:
    assert measure_agents(db, "s", make_window(T5_WINDOW_END)) == {"agents": {}, "coverage": {}}
