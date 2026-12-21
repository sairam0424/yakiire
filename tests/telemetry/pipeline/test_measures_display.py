"""S05 measure display (M2 unit U15): the `<3` floor of `present` and the text of `render_text`.

The golden text is the 4.1 example block of the S05 spec, copied byte for byte (the `$` command
line is not part of the output). Every other expected value is typed next to its case; nothing is
computed by the code under test. Rows are written by plain SQL, no guard module is imported and
nothing is mocked.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import unicodedata
from collections.abc import Iterator, Mapping
from typing import Final, cast

import pytest

from tests.telemetry.pipeline.measure_support import ALPHA_EXPECTED, T5_WINDOW_END, build_t5
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.measure_display import Surface, present, render_text
from yakiire.telemetry.measures import SkillMeasures, compute_measures

GOLDEN: Final[str] = "\n".join(
    (
        "alpha  window 2026-10-30..2026-11-26 (28d)  agent *  quality full",
        "usage      5 (agent 3, user 1, nested 1)  users 2",
        "retention  1 of 2 users on >=3 days  rate 0.50",
        "reach      0.50 (2 of 4 active users)",
        "co-use     beta: 3 sessions, jaccard 0.60",
        "cost       mean 300.0 micros  p50 300  p90 500",
        "context    added p50 2400  mean 2400.0",
        "latency    p50 3000 ms  p90 5000 ms",
        "errors     2 of 5 invocations (0.40), 3 total",
        "tools      Read 4, Bash 3        models  claude-haiku-5-5 4, claude-sonnet-5-5 1",
        "versions   bbbb 3 (60%, latest), aaaa 2   agent  claude-code 5 (hook)",
        "installs   active 2, new 3, removed 1, adoption 1.00",
    )
)
GOLDEN_LINES: Final[tuple[str, ...]] = tuple(GOLDEN.split("\n"))

HIDDEN: Final[str] = "<3"
UNSAFE: Final[frozenset[str]] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
COUNT_KEYS: Final[tuple[str, ...]] = (
    "users",
    "retained_users",
    "active_users",
    "installs_active",
    "installs_new",
    "installs_removed",
    "adopters",
)
# what the public view of the T5 alpha row hides (spec 5.6, D-S05-22) and what it keeps
ALPHA_HIDDEN: Final[Mapping[str, object]] = {
    "users": HIDDEN,
    "retained_users": HIDDEN,
    "installs_active": HIDDEN,
    "installs_removed": HIDDEN,
    "reach": HIDDEN,
    "retention_rate": HIDDEN,
    "adoption": HIDDEN,
    "adopters": HIDDEN,
}
ALPHA_PUBLIC_VERSIONS: Final[tuple[Mapping[str, object], ...]] = (
    {"version": "bbbb", "invocations": 3, "users": HIDDEN},
    {"version": "aaaa", "invocations": 2, "users": HIDDEN},
)


@pytest.fixture
def t5() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    build_t5(conn)
    yield conn
    conn.close()


def _alpha_data() -> dict[str, object]:
    """The asserted alpha keys of spec 5.6 plus the keys it leaves out (typed by hand)."""
    return {
        **copy.deepcopy(dict(ALPHA_EXPECTED)),
        "adopters": 2,
        "ctx_abs_p50": None,
        "load_p50_ms": None,
        "cost_decision_sum_micros": None,
        "cost_window_sum_micros": None,
        "cost_tag_sum_micros": None,
    }


def _measures(
    data: Mapping[str, object],
    *,
    skill_key: str = "alpha",
    window_end: str = "2026-11-26",
    window_days: int = 28,
    agent: str = "*",
    team: str = "*",
    quality: str = "full",
) -> SkillMeasures:
    return SkillMeasures(
        skill_key=skill_key,
        window_end=window_end,
        window_days=window_days,
        agent=agent,
        team=team,
        quality=quality,
        data=data,
    )


def _with(**changes: object) -> SkillMeasures:
    """The alpha measures with the given data keys replaced."""
    return _measures({**_alpha_data(), **changes})


def _lines(text: str) -> list[str]:
    return text.split("\n")


def _assert_clean(text: str) -> None:
    """No character that can drive a terminal is left, except the line breaks between lines."""
    assert [ch for ch in text if ch != "\n" and unicodedata.category(ch) in UNSAFE] == []


def _version_users(result: Mapping[str, object]) -> list[object]:
    return [row["users"] for row in cast(list[dict[str, object]], result["versions"])]


# --- the floor of the public view -------------------------------------------------------------


def test_public_alpha_hides_exactly_the_spec_fields_and_changes_nothing_else() -> None:
    m = _measures(_alpha_data())
    expected = {**m.as_dict(), **ALPHA_HIDDEN, "versions": list(ALPHA_PUBLIC_VERSIONS)}
    assert present(m, "public") == expected


def test_public_alpha_keeps_active_users_installs_new_and_share_on_latest() -> None:
    result = present(_measures(_alpha_data()), "public")
    assert result["active_users"] == 4
    assert result["installs_new"] == 3
    assert result["share_on_latest"] == 0.6


def test_public_alpha_from_a_real_window_equals_the_spec_view(t5: sqlite3.Connection) -> None:
    m = compute_measures(t5, "alpha", T5_WINDOW_END)
    result = present(m, "public")
    for key, value in ALPHA_HIDDEN.items():
        assert result[key] == value
    assert _version_users(result) == [HIDDEN, HIDDEN]
    assert (result["active_users"], result["installs_new"], result["share_on_latest"]) == (
        4,
        3,
        0.6,
    )


def test_public_beta_hides_four_fields_and_keeps_adoption_none(t5: sqlite3.Connection) -> None:
    result = present(compute_measures(t5, "beta", T5_WINDOW_END), "public")
    assert [result[k] for k in ("users", "retained_users", "reach", "retention_rate")] == [
        HIDDEN
    ] * 4
    assert result["adoption"] is None
    assert result["adopters"] is None
    assert result["active_users"] == 4
    assert result["invocations"] == 4
    assert result["error_rate"] == 0.0


def test_a_zero_count_is_below_the_floor_too(t5: sqlite3.Connection) -> None:
    # beta has no install event: its three install counts are 0 and print as `<3`
    result = present(compute_measures(t5, "beta", T5_WINDOW_END), "public")
    assert [result[k] for k in ("installs_active", "installs_new", "installs_removed")] == [
        HIDDEN
    ] * 3


def test_owner_view_is_exact_and_equals_as_dict(t5: sqlite3.Connection) -> None:
    m = compute_measures(t5, "alpha", T5_WINDOW_END)
    result = present(m, "owner")
    assert result == m.as_dict()
    assert result["users"] == 2
    assert result["reach"] == 0.5
    assert result["adoption"] == 1.0
    assert _version_users(result) == [2, 1]


@pytest.mark.parametrize("key", COUNT_KEYS)
@pytest.mark.parametrize("value", [0, 1, 2])
def test_a_count_below_three_is_hidden_on_the_public_surface(key: str, value: int) -> None:
    assert present(_with(**{key: value}), "public")[key] == HIDDEN


@pytest.mark.parametrize("key", COUNT_KEYS)
@pytest.mark.parametrize("value", [3, 4, 1000])
def test_a_count_of_three_or_more_stays_visible(key: str, value: int) -> None:
    assert present(_with(**{key: value}), "public")[key] == value


@pytest.mark.parametrize("key", COUNT_KEYS)
def test_the_owner_surface_shows_a_small_count_as_it_is(key: str) -> None:
    assert present(_with(**{key: 1}), "owner")[key] == 1


@pytest.mark.parametrize("key", COUNT_KEYS)
def test_a_none_count_stays_none(key: str) -> None:
    assert present(_with(**{key: None}), "public")[key] is None


@pytest.mark.parametrize(
    ("ratio", "inputs", "is_hidden"),
    [
        ("reach", {"users": 2, "active_users": 10}, True),
        ("reach", {"users": 10, "active_users": 2}, True),
        ("reach", {"users": 3, "active_users": 3}, False),
        ("reach", {"users": 3, "active_users": 4}, False),
        ("retention_rate", {"retained_users": 2, "users": 10}, True),
        ("retention_rate", {"retained_users": 10, "users": 2}, True),
        ("retention_rate", {"retained_users": 3, "users": 3}, False),
        ("adoption", {"adopters": 2, "installs_active": 10}, True),
        ("adoption", {"adopters": 10, "installs_active": 2}, True),
        ("adoption", {"adopters": 3, "installs_active": 3}, False),
    ],
)
def test_a_ratio_is_hidden_when_either_input_count_is_below_three(
    ratio: str, inputs: Mapping[str, int], is_hidden: bool
) -> None:
    result = present(_with(**{ratio: 0.75, **inputs}), "public")
    assert result[ratio] == (HIDDEN if is_hidden else 0.75)


@pytest.mark.parametrize("ratio", ["reach", "retention_rate", "adoption"])
def test_a_none_ratio_stays_none_even_when_its_inputs_are_small(ratio: str) -> None:
    small = {
        "users": 1,
        "retained_users": 1,
        "active_users": 1,
        "adopters": 1,
        "installs_active": 1,
    }
    assert present(_with(**{**small, ratio: None}), "public")[ratio] is None


def test_each_version_row_is_floored_on_its_own_users() -> None:
    versions = [
        {"version": "cc", "invocations": 9, "users": 2},
        {"version": "bb", "invocations": 5, "users": 3},
        {"version": "aa", "invocations": 1, "users": 7},
    ]
    result = present(_with(versions=versions), "public")
    assert result["versions"] == [
        {"version": "cc", "invocations": 9, "users": HIDDEN},
        {"version": "bb", "invocations": 5, "users": 3},
        {"version": "aa", "invocations": 1, "users": 7},
    ]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("invocations", 1),
        ("inv_agent", 1),
        ("inv_user", 1),
        ("inv_nested", 1),
        ("usage_excl_nested", 1),
        ("sessions", 2),
        ("inv_with_error", 1),
        ("errors_total", 1),
        ("error_rate", 0.01),
        ("share_on_latest", 0.1),
        ("cost_mean_micros", 1.0),
        ("latency_p50_ms", 1),
    ],
)
def test_counts_that_are_not_user_counts_and_every_statistic_stay_visible(
    key: str, value: object
) -> None:
    assert present(_with(**{key: value}), "public")[key] == value


def test_co_use_sessions_and_version_invocations_stay_visible_when_small() -> None:
    co_use = [{"skill": "beta", "sessions_both": 3, "jaccard": 0.1}]
    versions = [{"version": "aa", "invocations": 1, "users": 1}]
    result = present(_with(co_use=co_use, versions=versions), "public")
    assert result["co_use"] == co_use
    assert result["versions"] == [{"version": "aa", "invocations": 1, "users": HIDDEN}]


def test_the_public_view_stays_json_serialisable() -> None:
    text = json.dumps(present(_measures(_alpha_data()), "public"), sort_keys=True)
    assert json.loads(text)["users"] == HIDDEN


@pytest.mark.parametrize("surface", ["owner", "public"])
def test_present_never_mutates_its_input(surface: Surface) -> None:
    m = _measures(_alpha_data())
    before = copy.deepcopy(m.as_dict())
    present(m, surface)
    assert m.as_dict() == before
    assert cast(list[dict[str, object]], m.data["versions"])[0]["users"] == 2
    assert m.data["users"] == 2


@pytest.mark.parametrize("surface", ["owner", "public"])
def test_editing_a_result_never_reaches_the_measures(surface: Surface) -> None:
    m = _measures(_alpha_data())
    before = copy.deepcopy(m.as_dict())
    result = present(m, surface)
    cast(list[dict[str, object]], result["versions"])[0]["users"] = 99
    cast(list[dict[str, object]], result["co_use"])[0]["sessions_both"] = 99
    cast(dict[str, int], result["tools"])["Read"] = 99
    assert m.as_dict() == before


@pytest.mark.parametrize("bad", ["admin", "", "Owner", "public "])
def test_an_unknown_surface_is_a_value_error_that_does_not_echo_it(bad: str) -> None:
    with pytest.raises(ValueError, match="surface") as caught:
        present(_measures(_alpha_data()), cast(Surface, bad))
    assert bad == "" or bad not in str(caught.value)


# --- render_text: the 4.1 layout --------------------------------------------------------------


def test_the_alpha_text_equals_the_spec_example_block(t5: sqlite3.Connection) -> None:
    assert render_text(compute_measures(t5, "alpha", T5_WINDOW_END)) == GOLDEN


def test_the_alpha_text_of_hand_built_measures_equals_the_spec_example_block() -> None:
    assert render_text(_measures(_alpha_data())) == GOLDEN


def test_the_text_has_twelve_lines_and_no_trailing_newline() -> None:
    text = render_text(_measures(_alpha_data()))
    assert len(_lines(text)) == 12
    assert not text.endswith("\n")


def test_tools_models_and_agents_print_by_count_then_name_whatever_the_stored_order() -> None:
    # a stored window comes back with sorted keys: the text must still rank by count
    stored = {
        **_alpha_data(),
        "tools": {"Bash": 3, "Read": 4},
        "models": {"claude-haiku-5-5": 4, "claude-sonnet-5-5": 1},
    }
    assert render_text(_measures(stored)) == GOLDEN
    tied = render_text(_measures({**_alpha_data(), "tools": {"b": 1, "a": 1}}))
    assert _lines(tied)[9].startswith("tools      a 1, b 1        models  ")


def test_the_header_names_the_window_the_agent_the_team_and_the_quality() -> None:
    m = _measures(
        _alpha_data(), window_days=7, agent="claude-code", team="platform", quality="degraded"
    )
    assert _lines(render_text(m))[0] == (
        "alpha  window 2026-11-20..2026-11-26 (7d)  agent claude-code  team platform  "
        "quality degraded"
    )


def test_a_skill_that_was_never_seen_prints_zero_counts_and_na_for_every_none(
    t5: sqlite3.Connection,
) -> None:
    assert _lines(render_text(compute_measures(t5, "ghost", T5_WINDOW_END))) == [
        "ghost  window 2026-10-30..2026-11-26 (28d)  agent *  quality full",
        "usage      0 (agent 0, user 0, nested 0)  users 0",
        "retention  0 of 0 users on >=3 days  rate n/a",
        "reach      0.00 (0 of 4 active users)",
        "co-use     none",
        "cost       n/a",
        "context    n/a",
        "latency    n/a",
        "errors     n/a",
        "tools      n/a        models  n/a",
        "versions   n/a   agent  n/a",
        "installs   active 0, new 0, removed 0, adoption n/a",
    ]


def test_measures_with_no_key_at_all_print_na_and_no_zero() -> None:
    text = render_text(_measures({}))
    assert _lines(text) == [
        "alpha  window 2026-10-30..2026-11-26 (28d)  agent *  quality full",
        "usage      n/a (agent n/a, user n/a, nested n/a)  users n/a",
        "retention  n/a of n/a users on >=3 days  rate n/a",
        "reach      n/a (n/a of n/a active users)",
        "co-use     n/a",
        "cost       n/a",
        "context    n/a",
        "latency    n/a",
        "errors     n/a",
        "tools      n/a        models  n/a",
        "versions   n/a   agent  n/a",
        "installs   active n/a, new n/a, removed n/a, adoption n/a",
    ]


def test_a_none_cost_prints_na_not_zero_and_leaves_the_other_lines_alone() -> None:
    none_cost = {**_alpha_data(), "cost_mean_micros": None, "cost_p50_micros": None}
    lines = _lines(render_text(_measures({**none_cost, "cost_p90_micros": None})))
    assert lines[5] == "cost       n/a"
    assert lines[:5] + lines[6:] == [*GOLDEN_LINES[:5], *GOLDEN_LINES[6:]]


def test_one_none_part_prints_na_in_its_own_place_only() -> None:
    lines = _lines(render_text(_with(cost_p50_micros=None, latency_p90_ms=None)))
    assert lines[5] == "cost       mean 300.0 micros  p50 n/a  p90 500"
    assert lines[7] == "latency    p50 3000 ms  p90 n/a ms"


def test_a_stored_window_without_errors_prints_na() -> None:
    lines = _lines(render_text(_with(errors_total=None, error_rate=None, inv_with_error=0)))
    assert lines[8] == "errors     n/a"


def test_several_co_use_pairs_are_joined_and_a_new_latest_version_is_added() -> None:
    co_use = [
        {"skill": "beta", "sessions_both": 3, "jaccard": 0.6},
        {"skill": "gamma", "sessions_both": 3, "jaccard": 0.25},
    ]
    versions = [{"version": "aaaa", "invocations": 2, "users": 1}]
    lines = _lines(
        render_text(
            _with(co_use=co_use, versions=versions, latest_version="bbbb", share_on_latest=0.0)
        )
    )
    assert lines[4] == "co-use     beta: 3 sessions, jaccard 0.60; gamma: 3 sessions, jaccard 0.25"
    assert lines[10] == "versions   aaaa 2, bbbb 0 (0%, latest)   agent  claude-code 5 (hook)"


def test_a_latest_version_without_any_invocation_and_share_prints_na_share() -> None:
    lines = _lines(render_text(_with(versions=[], latest_version="bbbb", share_on_latest=None)))
    assert lines[10] == "versions   bbbb 0 (n/a, latest)   agent  claude-code 5 (hook)"


def test_render_text_is_deterministic_and_never_mutates_its_input() -> None:
    m = _measures(_alpha_data())
    before = copy.deepcopy(m.as_dict())
    assert render_text(m) == render_text(m)
    assert m.as_dict() == before


def test_the_text_shows_exact_small_counts_because_it_is_the_owner_view() -> None:
    assert _lines(render_text(_measures(_alpha_data())))[1].endswith("users 2")
    assert "<3" not in render_text(_measures(_alpha_data()))


@pytest.mark.parametrize(
    ("window_end", "window_days"),
    [("2026-13-01", 28), ("not-a-day", 28), ("", 28), ("2026-11-26", 0)],
)
def test_a_bad_window_is_a_value_error(window_end: str, window_days: int) -> None:
    with pytest.raises(ValueError):
        render_text(_measures(_alpha_data(), window_end=window_end, window_days=window_days))


# --- render_text: database strings are printed through printable (S05-12) ---------------------


def test_a_skill_key_with_escapes_and_a_line_break_is_shown_as_visible_escapes() -> None:
    hostile = "al\x1b[31mpha\x07\r\nforged  line"
    text = render_text(_measures(_alpha_data(), skill_key=hostile))
    assert len(_lines(text)) == 12
    assert _lines(text)[0] == (
        r"al\x1b[31mpha\x07\r\nforged  line  window 2026-10-30..2026-11-26 (28d)  agent *  "
        "quality full"
    )
    _assert_clean(text)


def test_a_real_backslash_in_a_name_is_doubled_so_it_cannot_pose_as_an_escape() -> None:
    text = render_text(_measures(_alpha_data(), skill_key="a\\x1b"))
    assert _lines(text)[0].startswith("a\\\\x1b  window ")


def test_an_agent_filter_and_a_team_with_control_characters_are_neutralised() -> None:
    m = _measures(_alpha_data(), agent="a\x1b]0;pwn\x07", team="t\u202eevil", quality="q\x00")
    header = _lines(render_text(m))[0]
    assert header == (
        r"alpha  window 2026-10-30..2026-11-26 (28d)  agent a\x1b]0;pwn\x07  team t\u202eevil  "
        r"quality q\x00"
    )
    _assert_clean(render_text(m))


def test_tool_and_model_names_with_control_characters_are_neutralised() -> None:
    tools = {"Re\x1bad": 4, "Ba\nsh": 3}
    models = {"mod\x00el": 2}
    text = render_text(_with(tools=tools, models=models))
    assert len(_lines(text)) == 12
    assert _lines(text)[9] == r"tools      Re\x1bad 4, Ba\nsh 3        models  mod\x00el 2"
    _assert_clean(text)


def test_version_and_latest_version_with_control_characters_are_neutralised() -> None:
    versions = [{"version": "v\x1b1", "invocations": 2, "users": 1}]
    text = render_text(_with(versions=versions, latest_version="v\x1b1", share_on_latest=0.5))
    assert _lines(text)[10] == r"versions   v\x1b1 2 (50%, latest)   agent  claude-code 5 (hook)"
    absent = render_text(_with(versions=[], latest_version="v\x07", share_on_latest=0.0))
    assert _lines(absent)[10].startswith(r"versions   v\x07 0 (0%, latest)")
    _assert_clean(text)
    _assert_clean(absent)


def test_agent_ids_and_their_coverage_with_control_characters_are_neutralised() -> None:
    text = render_text(_with(agents={"ag\x07ent": 1}, coverage={"ag\x07ent": "ho\x1bok"}))
    assert _lines(text)[10].endswith(r"agent  ag\x07ent 1 (ho\x1bok)")
    _assert_clean(text)


def test_a_co_use_skill_name_with_control_characters_is_neutralised() -> None:
    co_use = [{"skill": "be\x1b[2Jta\r", "sessions_both": 3, "jaccard": 0.6}]
    text = render_text(_with(co_use=co_use))
    assert _lines(text)[4] == r"co-use     be\x1b[2Jta\r: 3 sessions, jaccard 0.60"
    _assert_clean(text)
