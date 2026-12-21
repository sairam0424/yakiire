"""S05 measures, part 2 (M2 unit U12): cost, context, latency, errors, tools and models (5 to 9).

Every expected value is typed by hand from the spec (the T5 oracle in `measure_support`) or written
out next to its case, never computed by the code under test. Rows are written by plain SQL, so each
test states exactly the data the measure reads. The columns the shared builder does not fill (the
cost parts, `ctx_abs_tokens`, `load_ms`, a raw `tools_json`) are set by `_set`. No guard module is
imported and nothing is mocked.
"""

from __future__ import annotations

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
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.measures import (
    Window,
    make_window,
    measure_context,
    measure_cost,
    measure_errors,
    measure_latency,
    measure_tools,
)

DAY: Final[str] = "2026-11-20"
WINDOW: Final[Window] = make_window(T5_WINDOW_END)

FROZEN_KEYS: Final[frozenset[str]] = frozenset(
    {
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
    }
)
COST_KEYS: Final[tuple[str, ...]] = ("cost_mean_micros", "cost_p50_micros", "cost_p90_micros")
CTX_KEYS: Final[tuple[str, ...]] = ("ctx_added_mean", "ctx_added_p50")
LATENCY_KEYS: Final[tuple[str, ...]] = ("latency_p50_ms", "latency_p90_ms")
ERROR_KEYS: Final[tuple[str, ...]] = ("errors_total", "inv_with_error", "error_rate")
TOOL_KEYS: Final[tuple[str, ...]] = ("tools", "models")

# One fixed statement per settable column, so no SQL text is ever built from a value.
_SET_SQL: Final[Mapping[str, str]] = {
    "cost_inv_micros": "UPDATE tel_invocation SET cost_inv_micros = ? WHERE inv_key = ?",
    "cost_decision_micros": "UPDATE tel_invocation SET cost_decision_micros = ? WHERE inv_key = ?",
    "cost_window_micros": "UPDATE tel_invocation SET cost_window_micros = ? WHERE inv_key = ?",
    "cost_tag_micros": "UPDATE tel_invocation SET cost_tag_micros = ? WHERE inv_key = ?",
    "ctx_added_tokens": "UPDATE tel_invocation SET ctx_added_tokens = ? WHERE inv_key = ?",
    "ctx_abs_tokens": "UPDATE tel_invocation SET ctx_abs_tokens = ? WHERE inv_key = ?",
    "latency_ms": "UPDATE tel_invocation SET latency_ms = ? WHERE inv_key = ?",
    "load_ms": "UPDATE tel_invocation SET load_ms = ? WHERE inv_key = ?",
    "error_count": "UPDATE tel_invocation SET error_count = ? WHERE inv_key = ?",
    "tools_json": "UPDATE tel_invocation SET tools_json = ? WHERE inv_key = ?",
}


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def other_db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def t5(db: sqlite3.Connection) -> sqlite3.Connection:
    build_t5(db)
    return db


def _pick(source: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    return {key: source[key] for key in keys}


def _mapping(value: object) -> dict[str, int]:
    assert isinstance(value, dict)
    return value


def _add(
    conn: sqlite3.Connection,
    key: str,
    *,
    skill_key: str = "s",
    user_key: str | None = "U1",
    session_id: str = "S1",
    day: str = DAY,
    agent: str = "claude-code",
    quality: str = "full",
    team_key: str | None = None,
    is_eval: int = 0,
    name_redacted: int = 0,
    cost: int | None = None,
    latency: int | None = None,
    errors: int | None = None,
    ctx: int | None = None,
    model: str | None = None,
    tools: Mapping[str, int] | None = None,
) -> None:
    """One invocation of skill `s`, user `U1`, session `S1`, on 2026-11-20 unless overridden."""
    insert_invocation(
        conn,
        key,
        skill_key=skill_key,
        user_key=user_key,
        session_id=session_id,
        day=day,
        agent=agent,
        quality=quality,
        team_key=team_key,
        is_eval=is_eval,
        name_redacted=name_redacted,
        cost_inv_micros=cost,
        latency_ms=latency,
        error_count=errors,
        ctx_added_tokens=ctx,
        owner_model=model,
        tools=tools,
    )


def _set(conn: sqlite3.Connection, key: str, column: str, value: object) -> None:
    conn.execute(_SET_SQL[column], (value, key))
    conn.commit()


def _rows(conn: sqlite3.Connection, count: int, *, skill_key: str = "s") -> None:
    """Rows `r0` to `r{count - 1}` of one skill with every measured column NULL."""
    for index in range(count):
        _add(conn, f"r{index}", skill_key=skill_key)


def _column(conn: sqlite3.Connection, column: str, values: Sequence[int | None]) -> None:
    """Set `column` of the rows `r0`, `r1`, ... to the given values (None keeps it NULL)."""
    for index, value in enumerate(values):
        _set(conn, f"r{index}", column, value)


def _parts(
    conn: sqlite3.Connection, skill_key: str, window: Window = WINDOW
) -> list[dict[str, object]]:
    return [
        measure_cost(conn, skill_key, window),
        measure_context(conn, skill_key, window),
        measure_latency(conn, skill_key, window),
        measure_errors(conn, skill_key, window),
        measure_tools(conn, skill_key, window),
    ]


def _all(conn: sqlite3.Connection, skill_key: str, window: Window = WINDOW) -> dict[str, object]:
    merged: dict[str, object] = {}
    for part in _parts(conn, skill_key, window):
        merged.update(part)
    return merged


# --- the T5 oracle ---------------------------------------------------------------------------


def test_cost_of_alpha_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    cost = measure_cost(t5, "alpha", WINDOW)
    assert _pick(cost, COST_KEYS) == _pick(ALPHA_EXPECTED, COST_KEYS)
    assert isinstance(cost["cost_mean_micros"], float)
    # T5 carries no cost parts: every part sum is None, not 0
    assert cost["cost_decision_sum_micros"] is None
    assert cost["cost_window_sum_micros"] is None
    assert cost["cost_tag_sum_micros"] is None


def test_cost_of_beta_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    cost = measure_cost(t5, "beta", WINDOW)
    assert _pick(cost, COST_KEYS) == _pick(BETA_EXPECTED, COST_KEYS)


def test_context_of_alpha_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    context = measure_context(t5, "alpha", WINDOW)
    assert _pick(context, CTX_KEYS) == _pick(ALPHA_EXPECTED, CTX_KEYS)
    assert isinstance(context["ctx_added_mean"], float)
    assert context["ctx_abs_p50"] is None  # T5 leaves ctx_abs_tokens NULL


def test_latency_of_alpha_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    latency = measure_latency(t5, "alpha", WINDOW)
    assert _pick(latency, LATENCY_KEYS) == _pick(ALPHA_EXPECTED, LATENCY_KEYS)
    assert latency["load_p50_ms"] is None  # T5 leaves load_ms NULL


def test_latency_of_beta_matches_the_t5_oracle(t5: sqlite3.Connection) -> None:
    latency = measure_latency(t5, "beta", WINDOW)
    assert latency["latency_p90_ms"] == BETA_EXPECTED["latency_p90_ms"]
    assert latency["latency_p50_ms"] == 600  # sorted 500, 600, 700, 900: rank ceil(2) = 2


def test_errors_of_alpha_match_the_t5_oracle(t5: sqlite3.Connection) -> None:
    errors = measure_errors(t5, "alpha", WINDOW)
    assert _pick(errors, ERROR_KEYS) == _pick(ALPHA_EXPECTED, ERROR_KEYS)


def test_errors_of_beta_are_a_real_zero(t5: sqlite3.Connection) -> None:
    errors = measure_errors(t5, "beta", WINDOW)
    assert errors == {
        "errors_total": 0,
        "inv_with_error": 0,
        "error_rate": BETA_EXPECTED["error_rate"],
    }
    assert errors["error_rate"] == 0.0


def test_tools_and_models_of_alpha_match_the_t5_oracle_in_order(t5: sqlite3.Connection) -> None:
    result = measure_tools(t5, "alpha", WINDOW)
    assert _pick(result, TOOL_KEYS) == _pick(ALPHA_EXPECTED, TOOL_KEYS)
    assert list(_mapping(result["tools"]).items()) == [("Read", 4), ("Bash", 3)]
    assert list(_mapping(result["models"]).items()) == [
        ("claude-haiku-5-5", 4),
        ("claude-sonnet-5-5", 1),
    ]


def test_tools_of_beta_are_empty_and_its_models_are_counted(t5: sqlite3.Connection) -> None:
    result = measure_tools(t5, "beta", WINDOW)
    assert result == {"tools": {}, "models": {"claude-haiku-5-5": 4}}


# --- cost (measure 5) ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "p50", "p90"),
    [
        ([40], 40, 40),  # one row: every percentile is that row
        ([10, 20], 10, 20),  # ceil(1) - 1 = 0 and ceil(1.8) - 1 = 1
        ([100, 200, 300, 400], 200, 400),  # ceil(2) - 1 = 1 and ceil(3.6) - 1 = 3
        ([30, 10, 50, 20, 40], 30, 50),  # sorted first; ceil(2.5) - 1 = 2 and ceil(4.5) - 1 = 4
        ([10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 50, 90),  # ceil(5) - 1 and ceil(9) - 1
    ],
)
def test_cost_percentiles_are_nearest_rank(
    db: sqlite3.Connection, values: list[int], p50: int, p90: int
) -> None:
    _rows(db, len(values))
    _column(db, "cost_inv_micros", values)
    cost = measure_cost(db, "s", WINDOW)
    assert (cost["cost_p50_micros"], cost["cost_p90_micros"]) == (p50, p90)


@pytest.mark.parametrize(
    ("values", "p50", "p90"),
    [
        ([40], 40, 40),
        ([10, 20], 10, 20),
        ([100, 200, 300, 400], 200, 400),
        ([30, 10, 50, 20, 40], 30, 50),
    ],
)
def test_latency_percentiles_are_nearest_rank(
    db: sqlite3.Connection, values: list[int], p50: int, p90: int
) -> None:
    _rows(db, len(values))
    _column(db, "latency_ms", values)
    latency = measure_latency(db, "s", WINDOW)
    assert (latency["latency_p50_ms"], latency["latency_p90_ms"]) == (p50, p90)


def test_cost_mean_is_a_float_over_the_rows_that_carry_a_cost(db: sqlite3.Connection) -> None:
    _rows(db, 4)
    _column(db, "cost_inv_micros", [100, 200, None, None])
    cost = measure_cost(db, "s", WINDOW)
    # n is 2: a NULL cost is neither a row of the mean nor a zero in it (300 / 4 would be 75.0)
    assert cost["cost_mean_micros"] == 150.0
    assert isinstance(cost["cost_mean_micros"], float)
    assert cost["cost_p50_micros"] == 100


def test_cost_mean_of_one_row_is_that_row_as_a_float(db: sqlite3.Connection) -> None:
    _rows(db, 1)
    _column(db, "cost_inv_micros", [40])
    cost = measure_cost(db, "s", WINDOW)
    assert cost["cost_mean_micros"] == 40.0
    assert isinstance(cost["cost_mean_micros"], float)


def test_cost_part_sums_skip_nulls_and_are_none_without_a_value(db: sqlite3.Connection) -> None:
    _rows(db, 3)
    _column(db, "cost_decision_micros", [5, None, 7])
    _column(db, "cost_window_micros", [None, 20, 30])
    cost = measure_cost(db, "s", WINDOW)
    assert cost["cost_decision_sum_micros"] == 12
    assert cost["cost_window_sum_micros"] == 50
    assert cost["cost_tag_sum_micros"] is None  # no row has a tag cost: None, not 0
    assert cost["cost_mean_micros"] is None  # and no row has a total either


def test_a_part_sum_that_adds_up_to_zero_is_zero_not_none(db: sqlite3.Connection) -> None:
    _rows(db, 2)
    _column(db, "cost_tag_micros", [0, 0])
    assert measure_cost(db, "s", WINDOW)["cost_tag_sum_micros"] == 0


# --- context, latency and load (measures 6 and 7) --------------------------------------------


def test_context_skips_nulls_and_reads_each_column_on_its_own(db: sqlite3.Connection) -> None:
    _rows(db, 4)
    _column(db, "ctx_added_tokens", [1000, 2000, None, None])
    _column(db, "ctx_abs_tokens", [300, 100, 200, None])
    context = measure_context(db, "s", WINDOW)
    assert context["ctx_added_mean"] == 1500.0
    assert context["ctx_added_p50"] == 1000  # two values: rank ceil(1) = 1
    assert context["ctx_abs_p50"] == 200  # sorted 100, 200, 300: rank ceil(1.5) = 2


def test_load_is_read_from_load_ms_only(db: sqlite3.Connection) -> None:
    _rows(db, 3)
    _column(db, "load_ms", [30, 10, None])
    _column(db, "latency_ms", [7, 8, 9])
    latency = measure_latency(db, "s", WINDOW)
    assert latency["load_p50_ms"] == 10  # two values: rank ceil(1) = 1
    assert latency["latency_p50_ms"] == 8


# --- errors (measure 8) ----------------------------------------------------------------------


def test_errors_skip_nulls_in_the_sum_but_count_every_row_in_the_rate(
    db: sqlite3.Connection,
) -> None:
    _rows(db, 4)
    _column(db, "error_count", [None, 2, 0, 1])
    errors = measure_errors(db, "s", WINDOW)
    assert errors["errors_total"] == 3  # 2 + 0 + 1
    assert errors["inv_with_error"] == 2  # error_count >= 1
    assert errors["error_rate"] == 0.5  # 2 of 4 invocations, the NULL row included


def test_errors_total_is_not_the_count_of_failing_invocations(db: sqlite3.Connection) -> None:
    _rows(db, 2)
    _column(db, "error_count", [5, 0])
    errors = measure_errors(db, "s", WINDOW)
    assert errors["errors_total"] == 5
    assert errors["inv_with_error"] == 1


def test_error_rate_divides_by_invocations_not_users(db: sqlite3.Connection) -> None:
    for index, count in enumerate([1, 1, 0, 0]):
        _add(db, f"r{index}", user_key="U1", errors=count)
    # one user, four invocations, two of them failing: 2 / 4, where 2 / 1 would be 2.0
    assert measure_errors(db, "s", WINDOW)["error_rate"] == 0.5


def test_errors_with_no_error_data_are_none_not_zero(db: sqlite3.Connection) -> None:
    _add(db, "a", quality="hook_only")
    _add(db, "b", quality="hook_only")
    errors = measure_errors(db, "s", WINDOW)
    assert errors["errors_total"] is None
    assert errors["error_rate"] is None
    assert errors["inv_with_error"] == 0  # a count of nothing is zero


# --- tools and models (measure 9) ------------------------------------------------------------


def test_tools_sum_over_rows_and_ties_are_broken_by_name(db: sqlite3.Connection) -> None:
    _add(db, "a", tools={"Read": 2, "Bash": 1})
    _add(db, "b", tools={"Bash": 1, "Edit": 2})
    _add(db, "c", tools={"Grep": 5})
    tools = _mapping(measure_tools(db, "s", WINDOW)["tools"])
    # Grep 5, then Bash, Edit and Read all at 2 in name order
    assert list(tools.items()) == [("Grep", 5), ("Bash", 2), ("Edit", 2), ("Read", 2)]


def test_models_count_invocations_skip_null_and_break_ties_by_name(db: sqlite3.Connection) -> None:
    for index, model in enumerate(["m-b", "m-b", "m-a", "m-a", "m-c", "m-c", "m-c", None]):
        _add(db, f"r{index}", model=model)
    models = _mapping(measure_tools(db, "s", WINDOW)["models"])
    assert list(models.items()) == [("m-c", 3), ("m-a", 2), ("m-b", 2)]


MALFORMED_TOOLS: Final[tuple[str, ...]] = (
    "not json",
    "",
    "[1, 2]",
    '"Read"',
    "7",
    "null",
    '{"Read": "4"}',
    '{"Read": 1.5}',
    '{"Read": true}',
    '{"Read": null}',
    '{"Read": 0}',
    '{"Read": -2}',
    '{"Read": 1,}',
    '{"Read": NaN}',
    '{"Read": 1, "Bash": "x"}',  # one bad entry: the whole row is skipped, not half of it
    '{"Read": {"n": 1}}',
    "[" * 100_000,  # deeper than the parser's recursion limit
    '{"Read": ' + "9" * 5_000 + "}",  # an integer past the interpreter's digit limit
)


@pytest.mark.parametrize("text", MALFORMED_TOOLS)
def test_a_malformed_tools_json_is_skipped_and_never_raises(
    db: sqlite3.Connection, text: str
) -> None:
    _add(db, "good", tools={"Read": 2})
    _add(db, "bad", model="m")
    _set(db, "bad", "tools_json", text)
    result = measure_tools(db, "s", WINDOW)
    assert result["tools"] == {"Read": 2}
    assert result["models"] == {"m": 1}  # the row itself still counts for its model


def test_a_tools_json_that_is_not_text_is_skipped(db: sqlite3.Connection) -> None:
    _add(db, "good", tools={"Read": 2})
    _add(db, "blob")
    _set(db, "blob", "tools_json", b'{"Read": 9}')
    assert measure_tools(db, "s", WINDOW)["tools"] == {"Read": 2}


def test_a_null_tools_json_is_skipped_and_an_empty_object_adds_nothing(
    db: sqlite3.Connection,
) -> None:
    _add(db, "none", tools=None)
    _add(db, "empty", tools={})
    _add(db, "good", tools={"Read": 1})
    assert measure_tools(db, "s", WINDOW)["tools"] == {"Read": 1}


# --- None, never zero ------------------------------------------------------------------------


def test_a_skill_with_no_otel_rows_has_every_cost_context_and_latency_key_none(
    db: sqlite3.Connection,
) -> None:
    _add(db, "a", quality="hook_only")
    _add(db, "b", quality="hook_only", day="2026-11-21")
    result = _all(db, "s")
    for key in sorted(FROZEN_KEYS - {"inv_with_error", "tools", "models"}):
        assert result[key] is None, key
    assert result["inv_with_error"] == 0
    assert result["tools"] == {}
    assert result["models"] == {}


def test_a_skill_with_no_rows_has_none_for_every_value_and_empty_collections(
    t5: sqlite3.Connection,
) -> None:
    result = _all(t5, "ghost")
    assert {key for key, value in result.items() if value is None} == FROZEN_KEYS - {
        "inv_with_error",
        "tools",
        "models",
    }
    assert result["inv_with_error"] == 0
    assert (result["tools"], result["models"]) == ({}, {})


def test_every_result_carries_every_frozen_key_once(t5: sqlite3.Connection) -> None:
    for skill in ("alpha", "beta", "ghost"):
        parts = _parts(t5, skill)
        keys = [key for part in parts for key in part]
        assert sorted(keys) == sorted(FROZEN_KEYS), skill  # no key twice, none missing


# --- what is counted -------------------------------------------------------------------------


def test_eval_and_redacted_rows_contribute_to_no_measure(db: sqlite3.Connection) -> None:
    _add(db, "real", cost=100, latency=10, errors=1, ctx=50, model="m", tools={"Read": 1})
    for key, flags in (("eval", {"is_eval": 1}), ("redacted", {"name_redacted": 1})):
        _add(
            db,
            key,
            is_eval=flags.get("is_eval", 0),
            name_redacted=flags.get("name_redacted", 0),
            cost=9999,
            latency=9999,
            errors=9,
            ctx=9999,
            model="evil",
            tools={"Bash": 7},
        )
    result = _all(db, "s")
    assert result["cost_mean_micros"] == 100.0
    assert result["cost_p90_micros"] == 100
    assert result["latency_p90_ms"] == 10
    assert result["ctx_added_mean"] == 50.0
    assert (result["errors_total"], result["inv_with_error"], result["error_rate"]) == (1, 1, 1.0)
    assert result["tools"] == {"Read": 1}
    assert result["models"] == {"m": 1}


def test_rows_outside_the_window_are_left_out(db: sqlite3.Connection) -> None:
    # the window is 2026-10-30 to 2026-11-26 inclusive
    _add(db, "before", day="2026-10-29", cost=1000, tools={"Old": 9}, model="old")
    _add(db, "first", day="2026-10-30", cost=10, tools={"Read": 1}, model="m")
    _add(db, "last", day="2026-11-26", cost=20, tools={"Read": 1}, model="m")
    _add(db, "after", day="2026-11-27", cost=1000, tools={"New": 9}, model="new")
    result = _all(db, "s")
    assert result["cost_mean_micros"] == 15.0
    assert result["tools"] == {"Read": 2}
    assert result["models"] == {"m": 2}


def test_agent_and_team_filters_narrow_every_measure(db: sqlite3.Connection) -> None:
    _add(db, "a", agent="claude-code", team_key="t1", cost=100, errors=0, tools={"Read": 1})
    _add(db, "b", agent="codex", team_key="t1", cost=300, errors=2, tools={"Bash": 1})
    _add(db, "c", agent="codex", team_key=None, cost=500, errors=1, tools={"Bash": 4})
    codex = _all(db, "s", make_window(T5_WINDOW_END, agent="codex"))
    assert codex["cost_mean_micros"] == 400.0
    assert codex["errors_total"] == 3
    assert codex["tools"] == {"Bash": 5}
    team = _all(db, "s", make_window(T5_WINDOW_END, team="t1"))
    assert team["cost_mean_micros"] == 200.0  # the row without a team is dropped by a team filter
    assert team["tools"] == {"Read": 1, "Bash": 1}
    both = _all(db, "s", make_window(T5_WINDOW_END, agent="codex", team="t1"))
    assert both["cost_p50_micros"] == 300


def test_each_skill_is_measured_on_its_own_rows(t5: sqlite3.Connection) -> None:
    alpha = _all(t5, "alpha")
    beta = _all(t5, "beta")
    assert alpha["cost_p90_micros"] == 500
    assert beta["cost_p90_micros"] == 90
    assert alpha["tools"] == {"Read": 4, "Bash": 3}
    assert beta["tools"] == {}


# --- purity ----------------------------------------------------------------------------------


def test_the_measures_write_nothing_and_open_no_transaction(t5: sqlite3.Connection) -> None:
    before = t5.total_changes
    _all(t5, "alpha")
    _all(t5, "beta")
    assert t5.total_changes == before
    assert not t5.in_transaction


def test_a_hostile_skill_key_is_bound_as_a_value(t5: sqlite3.Connection) -> None:
    result = _all(t5, "x'; DROP TABLE tel_invocation; --")
    assert result["cost_mean_micros"] is None
    assert _all(t5, "alpha")["cost_p90_micros"] == 500


def test_results_do_not_depend_on_the_insertion_order(
    db: sqlite3.Connection, other_db: sqlite3.Connection
) -> None:
    specs = [
        ("a", 300, 30, 2, "m-b", {"Read": 1, "Bash": 1}),
        ("b", 100, 10, 0, "m-a", {"Bash": 1, "Edit": 1}),
        ("c", 200, 20, 1, "m-b", {"Edit": 1}),
        ("d", 100, 10, 0, "m-a", {"Read": 1}),
    ]
    for key, cost, latency, errors, model, tools in specs:
        _add(db, key, cost=cost, latency=latency, errors=errors, model=model, tools=tools)
    for key, cost, latency, errors, model, tools in reversed(specs):
        _add(other_db, key, cost=cost, latency=latency, errors=errors, model=model, tools=tools)
    forward = _all(db, "s")
    backward = _all(other_db, "s")
    assert forward == backward
    # the ties are broken by name: Bash, Edit and Read all hold 2 calls; m-a and m-b hold 2 rows
    assert list(_mapping(forward["tools"])) == ["Bash", "Edit", "Read"]
    assert list(_mapping(forward["models"])) == ["m-a", "m-b"]


def test_each_call_returns_new_objects(t5: sqlite3.Connection) -> None:
    first = measure_tools(t5, "alpha", WINDOW)
    second = measure_tools(t5, "alpha", WINDOW)
    assert first == second
    assert first is not second
    assert first["tools"] is not second["tools"]
    _mapping(first["tools"])["Read"] = 99
    assert _mapping(measure_tools(t5, "alpha", WINDOW)["tools"])["Read"] == 4
