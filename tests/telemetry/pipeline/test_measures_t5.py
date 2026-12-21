"""S05 measures, part 4 (M2 unit U13b): window quality and `compute_measures` (the T5 oracle).

The expected values of the T5 tests are typed by hand from spec 5.6 (`measure_support` holds the
copy), every other expected value is written out next to its case, and none is computed by the
code under test. Rows are written by plain SQL; no guard module is imported and nothing is
mocked. The spec JSON is compared as text, so an integer where the spec has a float (`300.0`) fails.
"""

from __future__ import annotations

import itertools
import json
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from typing import Final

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
from yakiire.telemetry.measures import QUALITY_ORDER, compute_measures, worst_quality

# the four qualities from the best to the worst, typed here so a change of the module's order fails
ORDER: Final[tuple[str, ...]] = ("full", "degraded", "otel_only", "hook_only")

EXPECTED_MEASURE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "invocations",
        "inv_agent",
        "inv_user",
        "inv_nested",
        "usage_excl_nested",
        "users",
        "sessions",
        "retained_users",
        "retention_rate",
        "active_users",
        "reach",
        "co_use",
        "cost_mean_micros",
        "cost_p50_micros",
        "cost_p90_micros",
        "cost_decision_sum_micros",
        "cost_window_sum_micros",
        "cost_tag_sum_micros",
        "ctx_added_mean",
        "ctx_added_p50",
        "ctx_abs_p50",
        "latency_p50_ms",
        "latency_p90_ms",
        "load_p50_ms",
        "errors_total",
        "inv_with_error",
        "error_rate",
        "tools",
        "models",
        "versions",
        "latest_version",
        "share_on_latest",
        "agents",
        "coverage",
        "installs_active",
        "installs_new",
        "installs_removed",
        "adoption",
        "adopters",
    }
)
IDENTITY_KEYS: Final[frozenset[str]] = frozenset(
    {"skill_key", "window_end", "window_days", "agent", "team", "quality"}
)
COUNT_KEYS: Final[tuple[str, ...]] = (
    "invocations",
    "inv_agent",
    "inv_user",
    "inv_nested",
    "usage_excl_nested",
    "users",
    "sessions",
    "retained_users",
    "active_users",
    "inv_with_error",
    "installs_active",
    "installs_new",
    "installs_removed",
)
NONE_KEYS: Final[tuple[str, ...]] = (
    "retention_rate",
    "reach",
    "cost_mean_micros",
    "cost_p50_micros",
    "cost_p90_micros",
    "cost_decision_sum_micros",
    "cost_window_sum_micros",
    "cost_tag_sum_micros",
    "ctx_added_mean",
    "ctx_added_p50",
    "ctx_abs_p50",
    "latency_p50_ms",
    "latency_p90_ms",
    "load_p50_ms",
    "errors_total",
    "error_rate",
    "latest_version",
    "share_on_latest",
    "adoption",
    "adopters",
)
EMPTY_LISTS: Final[tuple[str, ...]] = ("co_use", "versions")
EMPTY_MAPS: Final[tuple[str, ...]] = ("tools", "models", "agents", "coverage")


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def t5(db: sqlite3.Connection) -> sqlite3.Connection:
    build_t5(db)
    return db


def _add(
    conn: sqlite3.Connection,
    key: str,
    *,
    skill: str = "s",
    user: str | None = "U1",
    session: str | None = None,
    day: str = "2026-11-20",
    kind: str = "agent",
    agent: str = "claude-code",
    quality: str = "full",
    team: str | None = None,
    is_eval: int = 0,
    redacted: int = 0,
    cost: int | None = None,
) -> None:
    """One invocation of `skill` (its own session `S-<key>` unless one is named)."""
    insert_invocation(
        conn,
        key,
        skill_key=skill,
        user_key=user,
        session_id=session if session is not None else f"S-{key}",
        day=day,
        kind=kind,
        agent=agent,
        quality=quality,
        team_key=team,
        is_eval=is_eval,
        name_redacted=redacted,
        cost_inv_micros=cost,
    )


def _spec_subset(result: Mapping[str, object], expected: Mapping[str, object]) -> dict[str, object]:
    """The keys of the expected mapping, in its order, taken from the result."""
    return {key: result[key] for key in expected}


def _is_json_value(value: object) -> bool:
    """True for exactly what JSON holds: None, bool, int, float, str, list and dict of those."""
    if value is None or type(value) in (bool, int, float, str):
        return True
    if type(value) is list:
        return all(_is_json_value(item) for item in value)
    if type(value) is dict:
        return all(type(key) is str and _is_json_value(item) for key, item in value.items())
    return False


# --- the T5 oracle ---------------------------------------------------------------------------


def test_alpha_equals_the_spec_json_on_its_asserted_keys(t5: sqlite3.Connection) -> None:
    result = compute_measures(t5, "alpha", T5_WINDOW_END).as_dict()
    subset = _spec_subset(result, ALPHA_EXPECTED)
    assert subset == ALPHA_EXPECTED
    # as text, so 300.0 is not 300 and the order of tools, models and versions counts
    assert json.dumps(subset) == json.dumps(dict(ALPHA_EXPECTED))


def test_beta_equals_its_listed_values(t5: sqlite3.Connection) -> None:
    result = compute_measures(t5, "beta", T5_WINDOW_END).as_dict()
    subset = _spec_subset(result, BETA_EXPECTED)
    assert subset == BETA_EXPECTED
    assert json.dumps(subset) == json.dumps(dict(BETA_EXPECTED))


def test_alpha_adopters_are_the_users_of_the_skill_that_are_installed_users(
    t5: sqlite3.Connection,
) -> None:
    # U1 and U2 use alpha and have it installed; U3 removed it and never used it
    assert compute_measures(t5, "alpha", T5_WINDOW_END).as_dict()["adopters"] == 2


def test_alpha_identity_keys_come_from_the_arguments(t5: sqlite3.Connection) -> None:
    result = compute_measures(t5, "alpha", T5_WINDOW_END)
    assert result.skill_key == "alpha"
    assert result.window_end == T5_WINDOW_END
    assert result.window_days == 28
    assert (result.agent, result.team) == ("*", "*")
    assert result.quality == "full"
    as_dict = result.as_dict()
    assert {key: as_dict[key] for key in IDENTITY_KEYS} == {
        "skill_key": "alpha",
        "window_end": "2026-11-26",
        "window_days": 28,
        "agent": "*",
        "team": "*",
        "quality": "full",
    }


def test_alpha_keys_outside_the_spec_json_follow_the_fixture(t5: sqlite3.Connection) -> None:
    # the T5 rows carry no decision, window or tag cost, no absolute context and no load time
    result = compute_measures(t5, "alpha", T5_WINDOW_END).as_dict()
    for key in (
        "cost_decision_sum_micros",
        "cost_window_sum_micros",
        "cost_tag_sum_micros",
        "ctx_abs_p50",
        "load_p50_ms",
    ):
        assert result[key] is None, key


def test_beta_has_no_install_and_no_release_row(t5: sqlite3.Connection) -> None:
    result = compute_measures(t5, "beta", T5_WINDOW_END).as_dict()
    assert result["installs_active"] == 0
    assert (result["adoption"], result["adopters"]) == (None, None)
    assert result["versions"] == [{"version": "cccc", "invocations": 4, "users": 2}]
    assert (result["latest_version"], result["share_on_latest"]) == (None, None)


def test_every_result_has_the_twelve_groups_and_the_identity_keys_once(
    t5: sqlite3.Connection,
) -> None:
    assert len(EXPECTED_MEASURE_KEYS) == 39
    for skill in ("alpha", "beta", "ghost"):
        result = compute_measures(t5, skill, T5_WINDOW_END)
        assert set(result.data) == EXPECTED_MEASURE_KEYS, skill
        assert set(result.as_dict()) == EXPECTED_MEASURE_KEYS | IDENTITY_KEYS, skill
        assert len(result.as_dict()) == 45, skill


# --- JSON ------------------------------------------------------------------------------------


@pytest.mark.parametrize("skill", ["alpha", "beta", "ghost"])
def test_as_dict_survives_a_json_round_trip(t5: sqlite3.Connection, skill: str) -> None:
    as_dict = compute_measures(t5, skill, T5_WINDOW_END).as_dict()
    text = json.dumps(as_dict, allow_nan=False)
    assert json.loads(text) == as_dict
    assert json.dumps(json.loads(text), allow_nan=False) == text


@pytest.mark.parametrize("skill", ["alpha", "beta", "ghost"])
def test_every_value_is_a_json_type(t5: sqlite3.Connection, skill: str) -> None:
    as_dict = compute_measures(t5, skill, T5_WINDOW_END).as_dict()
    assert all(_is_json_value(value) for value in as_dict.values())
    assert _is_json_value(as_dict)


def test_each_call_returns_new_objects_and_a_caller_edit_leaks_nowhere(
    t5: sqlite3.Connection,
) -> None:
    first = compute_measures(t5, "alpha", T5_WINDOW_END)
    second = compute_measures(t5, "alpha", T5_WINDOW_END)
    assert first == second
    edited = first.as_dict()
    edited["tools"] = {"Edited": 9}
    versions = edited["versions"]
    assert isinstance(versions, list)
    versions.clear()
    assert compute_measures(t5, "alpha", T5_WINDOW_END).as_dict() == second.as_dict()


# --- window quality (D18) --------------------------------------------------------------------


def test_the_module_orders_the_qualities_from_best_to_worst() -> None:
    assert QUALITY_ORDER == ORDER


@pytest.mark.parametrize(
    ("qualities", "expected"),
    [
        (("full",), "full"),
        (("full", "full"), "full"),
        (("full", "degraded"), "degraded"),
        (("degraded", "full"), "degraded"),
        (("degraded", "degraded", "full"), "degraded"),
        (("full", "otel_only"), "otel_only"),
        (("degraded", "otel_only"), "otel_only"),
        (("otel_only", "hook_only"), "hook_only"),
        (("hook_only", "full"), "hook_only"),
        (("hook_only", "hook_only"), "hook_only"),
        (("full", "degraded", "otel_only", "hook_only"), "hook_only"),
        (("hook_only", "otel_only", "degraded", "full"), "hook_only"),
    ],
)
def test_the_window_takes_the_worst_row_quality(
    db: sqlite3.Connection, qualities: Sequence[str], expected: str
) -> None:
    for index, quality in enumerate(qualities):
        _add(db, f"q{index}", quality=quality, day=f"2026-11-{20 + index:02d}")
    assert compute_measures(db, "s", T5_WINDOW_END).quality == expected
    assert compute_measures(db, "s", T5_WINDOW_END).as_dict()["quality"] == expected


def test_the_worst_of_any_order_of_all_four_is_hook_only() -> None:
    for order in itertools.permutations(ORDER):
        assert worst_quality(order) == "hook_only", order


def test_the_worst_of_any_two_qualities_is_the_later_one_of_the_order() -> None:
    for earlier, later in itertools.combinations(ORDER, 2):
        assert worst_quality((earlier, later)) == later
        assert worst_quality((later, earlier)) == later
        assert worst_quality((earlier, earlier)) == earlier


def test_the_worst_of_no_quality_is_full() -> None:
    assert worst_quality(()) == "full"
    assert worst_quality(iter(())) == "full"


def test_an_unknown_quality_is_a_value_error_that_does_not_echo_it() -> None:
    with pytest.raises(ValueError, match="quality") as caught:
        worst_quality(["full", "SECRET-QUALITY-SENTINEL"])
    assert "SECRET-QUALITY-SENTINEL" not in str(caught.value)


def test_an_empty_window_has_quality_full(db: sqlite3.Connection) -> None:
    assert compute_measures(db, "s", T5_WINDOW_END).quality == "full"
    _add(db, "old", quality="hook_only", day="2026-10-29")  # the day before the 28 day window
    assert compute_measures(db, "s", T5_WINDOW_END).quality == "full"
    assert compute_measures(db, "never-seen", T5_WINDOW_END).quality == "full"


def test_quality_reads_only_the_rows_of_the_window_skill_and_measures(
    db: sqlite3.Connection,
) -> None:
    _add(db, "ok", quality="degraded", day="2026-11-20")
    _add(db, "too-old", quality="hook_only", day="2026-10-29")
    _add(db, "too-new", quality="hook_only", day="2026-11-27")
    _add(db, "eval", quality="hook_only", is_eval=1)
    _add(db, "redacted", quality="hook_only", redacted=1)
    _add(db, "other-skill", quality="hook_only", skill="t")
    assert compute_measures(db, "s", T5_WINDOW_END).quality == "degraded"
    assert compute_measures(db, "t", T5_WINDOW_END).quality == "hook_only"


def test_quality_follows_the_agent_and_team_filters(db: sqlite3.Connection) -> None:
    _add(db, "a", agent="claude-code", team="t1", quality="full")
    _add(db, "b", agent="codex", team="t2", quality="hook_only")
    _add(db, "c", agent="codex", team=None, quality="otel_only")
    assert compute_measures(db, "s", T5_WINDOW_END).quality == "hook_only"
    assert compute_measures(db, "s", T5_WINDOW_END, agent="claude-code").quality == "full"
    assert compute_measures(db, "s", T5_WINDOW_END, agent="codex").quality == "hook_only"
    assert compute_measures(db, "s", T5_WINDOW_END, team="t1").quality == "full"
    assert compute_measures(db, "s", T5_WINDOW_END, team="t2").quality == "hook_only"
    both = compute_measures(db, "s", T5_WINDOW_END, agent="codex", team="t1")
    assert both.quality == "full"  # no row passes both filters: an empty window


def test_a_skill_seen_only_without_otel_keeps_its_null_values_and_is_hook_only(
    db: sqlite3.Connection,
) -> None:
    _add(db, "h1", user="U1", day="2026-11-20", kind="agent", quality="hook_only")
    _add(db, "h2", user="U1", day="2026-11-21", kind="user", quality="hook_only")
    _add(db, "h3", user="U2", day="2026-11-22", kind="agent", quality="hook_only")
    result = compute_measures(db, "s", T5_WINDOW_END)
    data = result.as_dict()
    assert result.quality == "hook_only"
    assert [data[key] for key in ("invocations", "inv_agent", "inv_user", "users", "sessions")] == [
        3,
        2,
        1,
        2,
        3,
    ]
    assert (data["retained_users"], data["retention_rate"]) == (0, 0.0)
    assert data["coverage"] == {"claude-code": "hook"}
    for key in ("cost_mean_micros", "cost_p90_micros", "errors_total", "error_rate", "reach"):
        assert data[key] is None, key
    assert (data["tools"], data["models"], data["versions"]) == ({}, {}, [])


# --- a skill with no rows --------------------------------------------------------------------


def test_the_frozen_groups_of_the_empty_result_are_the_whole_key_set() -> None:
    names = set(COUNT_KEYS) | set(NONE_KEYS) | set(EMPTY_LISTS) | set(EMPTY_MAPS)
    assert names == EXPECTED_MEASURE_KEYS
    assert len(COUNT_KEYS) + len(NONE_KEYS) + len(EMPTY_LISTS) + len(EMPTY_MAPS) == 39


def test_a_skill_with_no_rows_has_zero_counts_and_none_for_every_ratio_and_statistic(
    db: sqlite3.Connection,
) -> None:
    result = compute_measures(db, "ghost", T5_WINDOW_END)
    data = result.as_dict()
    assert [data[key] for key in COUNT_KEYS] == [0] * len(COUNT_KEYS)
    assert [data[key] for key in NONE_KEYS] == [None] * len(NONE_KEYS)
    assert [data[key] for key in EMPTY_LISTS] == [[]] * len(EMPTY_LISTS)
    assert [data[key] for key in EMPTY_MAPS] == [{}] * len(EMPTY_MAPS)
    assert result.quality == "full"


def test_an_unused_skill_in_a_busy_database_has_only_one_real_ratio(
    t5: sqlite3.Connection,
) -> None:
    data = compute_measures(t5, "ghost", T5_WINDOW_END).as_dict()
    # the denominator of reach is the 4 active users, not the skill, so 0 of 4 is a real 0.0
    assert (data["active_users"], data["users"], data["reach"]) == (4, 0, 0.0)
    for key in ("retention_rate", "error_rate", "share_on_latest", "adoption", "cost_mean_micros"):
        assert data[key] is None, key
    assert data["co_use"] == []


def test_a_hostile_skill_key_is_a_value_not_sql(t5: sqlite3.Connection) -> None:
    data = compute_measures(t5, "alpha' OR '1'='1", T5_WINDOW_END).as_dict()
    assert data["invocations"] == 0
    assert data["quality"] == "full"
    assert compute_measures(t5, "alpha", T5_WINDOW_END).as_dict()["invocations"] == 5


# --- bad arguments ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("skill_key", "window_end", "window_days"),
    [
        ("", "2026-11-26", 28),
        ("alpha", "2026-13-01", 28),
        ("alpha", "2026-02-30", 28),
        ("alpha", "not-a-day", 28),
        ("alpha", "", 28),
        ("alpha", "20261126", 28),
        ("alpha", "2026-1-5", 28),
        ("alpha", "2026-11-26T00:00:00Z", 28),
        ("alpha", "2026-11-26", 0),
        ("alpha", "2026-11-26", -1),
        ("alpha", "1970-01-10", 28),
    ],
)
def test_a_bad_argument_is_a_value_error_before_any_statement_runs(
    t5: sqlite3.Connection, skill_key: str, window_end: str, window_days: int
) -> None:
    statements: list[str] = []
    t5.set_trace_callback(statements.append)
    try:
        with pytest.raises(ValueError):
            compute_measures(t5, skill_key, window_end, window_days)
    finally:
        t5.set_trace_callback(None)
    assert statements == []
    assert not t5.in_transaction


def test_compute_measures_only_reads_and_opens_no_transaction(t5: sqlite3.Connection) -> None:
    statements: list[str] = []
    changes = t5.total_changes
    t5.set_trace_callback(statements.append)
    try:
        compute_measures(t5, "alpha", T5_WINDOW_END, agent="claude-code", team="*")
    finally:
        t5.set_trace_callback(None)
    assert statements
    assert all(text.lstrip().upper().startswith(("SELECT", "WITH")) for text in statements)
    assert t5.total_changes == changes
    assert not t5.in_transaction


# --- filters, eval rows and the window, end to end -------------------------------------------


def test_the_agent_filter_narrows_every_group(db: sqlite3.Connection) -> None:
    _add(db, "a1", user="U1", agent="claude-code", kind="agent", cost=100, day="2026-11-20")
    _add(db, "a2", user="U2", agent="codex", kind="user", cost=300, day="2026-11-21")
    _add(db, "a3", user="U3", agent="codex", kind="agent", cost=500, day="2026-11-22")
    insert_session(db, "SS1", "U1", "2026-11-20", agent="claude-code")
    insert_session(db, "SS2", "U2", "2026-11-21", agent="codex")
    insert_session(db, "SS3", "U3", "2026-11-22", agent="codex")
    insert_session(db, "SS4", "U4", "2026-11-23", agent="codex")

    everyone = compute_measures(db, "s", T5_WINDOW_END).as_dict()
    assert (everyone["invocations"], everyone["users"], everyone["active_users"]) == (3, 3, 4)
    assert everyone["reach"] == 0.75
    assert everyone["cost_mean_micros"] == 300.0
    assert everyone["agents"] == {"claude-code": 1, "codex": 2}

    codex = compute_measures(db, "s", T5_WINDOW_END, agent="codex")
    data = codex.as_dict()
    assert codex.agent == "codex"
    assert (data["invocations"], data["inv_agent"], data["inv_user"]) == (2, 1, 1)
    assert (data["users"], data["active_users"], data["reach"]) == (2, 3, 2 / 3)
    assert (data["cost_mean_micros"], data["cost_p50_micros"], data["cost_p90_micros"]) == (
        400.0,
        300,
        500,
    )
    assert data["agents"] == {"codex": 2}
    assert data["coverage"] == {"codex": "hook"}

    claude = compute_measures(db, "s", T5_WINDOW_END, agent="claude-code").as_dict()
    assert (claude["invocations"], claude["active_users"], claude["reach"]) == (1, 1, 1.0)
    assert claude["cost_mean_micros"] == 100.0

    nobody = compute_measures(db, "s", T5_WINDOW_END, agent="gemini").as_dict()
    assert (nobody["invocations"], nobody["active_users"], nobody["reach"]) == (0, 0, None)


def test_the_team_filter_narrows_every_group(db: sqlite3.Connection) -> None:
    _add(db, "b1", user="U1", team="t1", cost=100, day="2026-11-20")
    _add(db, "b2", user="U2", team="t2", cost=300, day="2026-11-21")
    _add(db, "b3", user="U3", team=None, cost=500, day="2026-11-22")
    insert_session(db, "SS1", "U1", "2026-11-20", team_key="t1")
    insert_session(db, "SS2", "U2", "2026-11-21", team_key="t2")
    insert_session(db, "SS3", "U3", "2026-11-22", team_key=None)
    insert_session(db, "SS4", "U4", "2026-11-23", team_key="t1")

    everyone = compute_measures(db, "s", T5_WINDOW_END).as_dict()
    assert (everyone["invocations"], everyone["active_users"]) == (3, 4)
    assert everyone["cost_mean_micros"] == 300.0

    first = compute_measures(db, "s", T5_WINDOW_END, team="t1")
    data = first.as_dict()
    assert first.team == "t1"
    assert (data["invocations"], data["users"], data["active_users"], data["reach"]) == (
        1,
        1,
        2,
        0.5,
    )
    assert data["cost_mean_micros"] == 100.0  # the row of t2 and the row without a team are out

    second = compute_measures(db, "s", T5_WINDOW_END, team="t2").as_dict()
    assert (second["invocations"], second["active_users"], second["cost_mean_micros"]) == (
        1,
        1,
        300.0,
    )

    assert compute_measures(db, "s", T5_WINDOW_END, team="nope").as_dict()["invocations"] == 0


def test_eval_and_redacted_rows_and_eval_sessions_count_nowhere(db: sqlite3.Connection) -> None:
    _add(db, "real", user="U1", session="S1", cost=100)
    _add(db, "eval", user="U2", session="S2", cost=900, is_eval=1, quality="hook_only")
    _add(db, "redacted", user="U3", session="S3", cost=700, redacted=1, quality="hook_only")
    insert_session(db, "S1", "U1", "2026-11-20")
    insert_session(db, "S2", "U2", "2026-11-20", is_eval=1)
    insert_session(db, "S3", "U3", "2026-11-20")
    result = compute_measures(db, "s", T5_WINDOW_END)
    data = result.as_dict()
    assert (data["invocations"], data["users"], data["sessions"]) == (1, 1, 1)
    assert data["cost_mean_micros"] == 100.0
    assert (data["active_users"], data["reach"]) == (2, 0.5)  # U1 and U3; the eval session is out
    assert result.quality == "full"


@pytest.mark.parametrize(
    ("window_end", "window_days", "invocations", "sessions"),
    [
        ("2026-11-26", 28, 6, 5),
        ("2026-11-26", 7, 5, 4),
        ("2026-11-26", 5, 4, 3),
        ("2026-11-25", 2, 3, 2),
        ("2026-11-25", 1, 3, 2),
        ("2026-11-19", 1, 1, 1),
        ("2026-11-26", 1, 0, 0),
    ],
)
def test_the_window_length_decides_which_days_count(
    t5: sqlite3.Connection, window_end: str, window_days: int, invocations: int, sessions: int
) -> None:
    # alpha has i1 on 11-20, i2 on 11-22 and i3 to i5 on 11-25; this extra row is on 11-19
    insert_invocation(
        t5,
        "x1",
        skill_key="alpha",
        user_key="U1",
        session_id="S7",
        day="2026-11-19",
        cost_inv_micros=600,
    )
    result = compute_measures(t5, "alpha", window_end, window_days)
    assert result.window_days == window_days
    data = result.as_dict()
    assert (data["invocations"], data["sessions"]) == (invocations, sessions)


def test_a_seven_day_window_keeps_its_first_day_and_drops_the_day_before(
    t5: sqlite3.Connection,
) -> None:
    # 7 days ending 2026-11-26 start on 2026-11-20: i1 (11-20) is inside, so alpha keeps 5 rows
    seven = compute_measures(t5, "alpha", T5_WINDOW_END, 7).as_dict()
    assert seven["invocations"] == 5
    assert seven["cost_mean_micros"] == 300.0
    # 6 days start on 11-21, so i1 is out: i2 to i5 remain with the mean (200+300+400+500) / 4
    six = compute_measures(t5, "alpha", T5_WINDOW_END, 6).as_dict()
    assert six["invocations"] == 4
    assert six["cost_mean_micros"] == 350.0
    assert six["users"] == 2


def test_the_default_window_is_twenty_eight_days(t5: sqlite3.Connection) -> None:
    default = compute_measures(t5, "alpha", T5_WINDOW_END)
    assert default.window_days == 28
    assert default == compute_measures(t5, "alpha", T5_WINDOW_END, 28)
    # 2026-10-30 is the first day of the 28 day window: a row there counts, the day before does not
    insert_invocation(
        t5,
        "edge-in",
        skill_key="alpha",
        user_key="U9",
        session_id="S8",
        day="2026-10-30",
        cost_inv_micros=1,
    )
    insert_invocation(
        t5,
        "edge-out",
        skill_key="alpha",
        user_key="U9",
        session_id="S9",
        day="2026-10-29",
        cost_inv_micros=1,
    )
    assert compute_measures(t5, "alpha", T5_WINDOW_END).as_dict()["invocations"] == 6
