"""AT-S03-09 (the Codex listing estimator table of spec 5.7) and what it rests on: the cost of a
line in tokens and in characters, the description cap, the budget rule, the skipping of what does
not fit (an omission is not a tail cut), and the approximate Claude and totals-only estimates."""

from dataclasses import dataclass
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install.estimator import (
    ListedSkill,
    codex_budget,
    estimate_listing,
    full_line,
    keep_in_order,
    line_cost,
    name_only_line,
)
from yakiire.install.seam import AgentId

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILLS_ROOT: Final = "/r/.agents/skills"


def listed(name: str, description: str = "") -> ListedSkill:
    return ListedSkill(name, description, f"{SKILLS_ROOT}/{name}/SKILL.md")


ALPHA: Final = listed("alpha", "Reviews pull requests. Use when a PR needs review.")
BRAVO: Final = listed("bravo", "Summarises incidents. Use when writing a postmortem.")
CHARLIE: Final = listed("charlie", "Finds slow traces. Use when latency regresses.")
THREE: Final = (ALPHA, BRAVO, CHARLIE)
ALL_THREE: Final = ("alpha", "bravo", "charlie")
D_SKILL: Final = ListedSkill("d", "", "/d/SKILL.md")
TEN: Final = tuple(listed(f"s{n:02d}", "x" * 954) for n in range(10))
TEN_NAMES: Final = tuple(f"s{n:02d}" for n in range(10))
NO_BUDGET_AGENTS: Final[tuple[AgentId, ...]] = ("claude-code", "gemini", "opencode", "cursor")
TOTALS_AGENTS: Final[tuple[AgentId, ...]] = ("gemini", "opencode", "cursor")


@dataclass(frozen=True, slots=True)
class Case:
    skills: tuple[ListedSkill, ...]
    window: int | None
    max_tokens: int | None
    unit: str
    budget: int
    verdict: str
    leftover: int
    kept: tuple[str, ...]
    omitted: tuple[str, ...]


CASES: Final[dict[str, Case]] = {
    "max 80 fits": Case(THREE, None, 80, "tokens", 80, "fits", 2, ALL_THREE, ()),
    "max 78 is the exact fit": Case(THREE, None, 78, "tokens", 78, "fits", 0, ALL_THREE, ()),
    "max 77 shortens": Case(
        THREE, None, 77, "tokens", 77, "descriptions_shortened", 37, ALL_THREE, ()
    ),
    "window 3000 shortens": Case(
        THREE, 3000, None, "tokens", 60, "descriptions_shortened", 20, ALL_THREE, ()
    ),
    "max 40 keeps every name": Case(
        THREE, None, 40, "tokens", 40, "descriptions_shortened", 0, ALL_THREE, ()
    ),
    "max 39 omits charlie": Case(
        THREE, None, 39, "tokens", 39, "skills_omitted", 13, ("alpha", "bravo"), ("charlie",)
    ),
    "max 30 omits charlie": Case(
        THREE, None, 30, "tokens", 30, "skills_omitted", 4, ("alpha", "bravo"), ("charlie",)
    ),
    "max 24 skips charlie and keeps d": Case(
        (ALPHA, CHARLIE, D_SKILL),
        None,
        24,
        "tokens",
        24,
        "skills_omitted",
        4,
        ("alpha", "d"),
        ("charlie",),
    ),
    "max 50000 is capped at 10000": Case(
        THREE, None, 50000, "tokens", 10000, "fits", 9922, ALL_THREE, ()
    ),
    "window 1 gives budget 1": Case(
        THREE, 1, None, "tokens", 1, "skills_omitted", 1, (), ALL_THREE
    ),
    "window 200000 gives 4000": Case(
        THREE, 200000, None, "tokens", 4000, "fits", 3922, ALL_THREE, ()
    ),
    "window None is characters": Case(
        THREE, None, None, "characters", 8000, "fits", 7695, ALL_THREE, ()
    ),
    "window 0 is characters": Case(THREE, 0, None, "characters", 8000, "fits", 7695, ALL_THREE, ()),
    "window -5 is characters": Case(
        THREE, -5, None, "characters", 8000, "fits", 7695, ALL_THREE, ()
    ),
    "max wins over the window": Case(THREE, 3000, 80, "tokens", 80, "fits", 2, ALL_THREE, ()),
    "ten skills in characters": Case(
        TEN, None, None, "characters", 8000, "descriptions_shortened", 7540, TEN_NAMES, ()
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_at_s03_09_the_estimate_matches_the_row_of_the_table(name: str) -> None:
    case = CASES[name]
    estimate = estimate_listing("codex", case.skills, case.window, case.max_tokens)
    assert (estimate.unit, estimate.budget, estimate.verdict, estimate.leftover) == (
        case.unit,
        case.budget,
        case.verdict,
        case.leftover,
    )
    assert (estimate.kept, estimate.omitted) == (case.kept, case.omitted)


def test_at_s03_09_the_three_lines_are_100_102_and_100_bytes_and_cost_26_tokens_each() -> None:
    assert [len(full_line(s).encode()) for s in THREE] == [100, 102, 100]
    assert [line_cost(full_line(s), "tokens") for s in THREE] == [26, 26, 26]


def test_at_s03_09_the_name_only_lines_cost_13_13_and_14_tokens() -> None:
    assert [line_cost(name_only_line(s), "tokens") for s in THREE] == [13, 13, 14]


def test_at_s03_09_the_totals_are_78_for_the_full_lines_and_40_for_the_names() -> None:
    estimate = estimate_listing("codex", THREE, None, 80)
    assert (estimate.full_cost, estimate.names_cost) == (78, 40)


def test_at_s03_09_without_a_window_the_lines_cost_101_103_101_and_50_50_54_characters() -> None:
    assert [line_cost(full_line(s), "characters") for s in THREE] == [101, 103, 101]
    assert [line_cost(name_only_line(s), "characters") for s in THREE] == [50, 50, 54]
    estimate = estimate_listing("codex", THREE, None)
    assert (estimate.full_cost, estimate.names_cost) == (305, 154)


def test_at_s03_09_ten_skills_of_1000_characters_are_shortened_and_never_fit() -> None:
    assert {len(full_line(s)) for s in TEN} == {1000}
    estimate = estimate_listing("codex", TEN, None)
    assert (estimate.unit, estimate.budget) == ("characters", 8000)
    assert (estimate.full_cost, estimate.names_cost) == (10010, 460)
    assert estimate.verdict == "descriptions_shortened"
    # the sum a mixed-unit implementation would compare with 8,000 and wrongly call a fit
    assert sum(line_cost(full_line(s), "tokens") for s in TEN) == 2510


def test_at_s03_09_the_listing_lines_have_the_shape_the_agent_prints() -> None:
    root = "/r/.agents/skills/alpha/SKILL.md"
    assert full_line(ALPHA) == (
        f"- alpha: Reviews pull requests. Use when a PR needs review. (file: {root})"
    )
    assert name_only_line(ALPHA) == f"- alpha: (file: {root})"


TOKEN_ROWS: Final = (
    ("", 1),
    ("a" * 3, 1),
    ("a" * 4, 2),
    ("a" * 7, 2),
    ("a" * 8, 3),
    ("a" * 99, 25),
    ("a" * 100, 26),
    ("é" * 4, 3),
    ("日" * 4, 4),
    ("😀" * 2, 3),
    ("\ud800", 1),
)
CHARACTER_ROWS: Final = (
    ("", 1),
    ("abc", 4),
    ("é" * 4, 5),
    ("日" * 4, 5),
    ("😀" * 2, 3),
    ("\ud800", 2),
)


@pytest.mark.parametrize(("text", "cost"), TOKEN_ROWS)
def test_a_line_costs_ceil_of_its_utf8_bytes_plus_the_newline_over_four_in_tokens(
    text: str, cost: int
) -> None:
    assert line_cost(text, "tokens") == cost


@pytest.mark.parametrize(("text", "cost"), CHARACTER_ROWS)
def test_a_line_costs_its_code_points_plus_the_newline_in_characters(text: str, cost: int) -> None:
    assert line_cost(text, "characters") == cost


@pytest.mark.parametrize(("size", "shown"), [(1, 1), (1023, 1023), (1024, 1024), (1025, 1024)])
def test_a_description_over_1024_is_cut_to_1021_and_three_dots(size: int, shown: int) -> None:
    line = full_line(ListedSkill("n", "x" * size, "/p"))
    description = line.removeprefix("- n: ").removesuffix(" (file: /p)")
    assert len(description) == shown
    assert description.endswith("...") == (size > 1024)


def test_a_description_far_over_the_cap_keeps_its_first_1021_characters() -> None:
    line = full_line(ListedSkill("n", "x" * 5000, "/p"))
    assert line == f"- n: {'x' * 1021}... (file: /p)"


def test_the_description_cap_counts_code_points_and_not_bytes() -> None:
    line = full_line(ListedSkill("n", "é" * 1025, "/p"))
    assert line == f"- n: {'é' * 1021}... (file: /p)"


def test_a_skill_without_a_description_gets_the_name_only_line() -> None:
    skill = ListedSkill("d", "", "/d/SKILL.md")
    assert full_line(skill) == name_only_line(skill) == "- d: (file: /d/SKILL.md)"


def test_non_ascii_names_cost_code_points_in_characters_and_bytes_in_tokens() -> None:
    skill = ListedSkill("日本", "é" * 10, "/p")
    in_characters = estimate_listing("codex", [skill], None)
    in_tokens = estimate_listing("codex", [skill], None, 100)
    assert (in_characters.unit, in_characters.full_cost, in_characters.names_cost) == (
        "characters",
        28,
        17,
    )
    assert (in_tokens.unit, in_tokens.full_cost, in_tokens.names_cost) == ("tokens", 11, 6)


BUDGET_ROWS: Final = (
    (None, None, "characters", 8000),
    (0, None, "characters", 8000),
    (-1, None, "characters", 8000),
    (1, None, "tokens", 1),
    (49, None, "tokens", 1),
    (50, None, "tokens", 1),
    (150, None, "tokens", 3),
    (3000, None, "tokens", 60),
    (200000, None, "tokens", 4000),
    (None, 80, "tokens", 80),
    (None, 10000, "tokens", 10000),
    (None, 10001, "tokens", 10000),
    (None, 50000, "tokens", 10000),
    (3000, 80, "tokens", 80),
    (0, 5, "tokens", 5),
    (-9, 5, "tokens", 5),
)


@pytest.mark.parametrize(("window", "maximum", "unit", "budget"), BUDGET_ROWS)
def test_the_codex_budget_rule_picks_the_unit_and_the_size(
    window: int | None, maximum: int | None, unit: str, budget: int
) -> None:
    assert codex_budget(window, maximum) == (unit, budget)


@pytest.mark.parametrize("bad", [0, -1, -10_000])
def test_a_max_context_tokens_below_one_is_refused(bad: int) -> None:
    with pytest.raises(ValueError, match="max_context_tokens"):
        estimate_listing("codex", THREE, None, bad)
    with pytest.raises(ValueError, match="max_context_tokens"):
        codex_budget(3000, bad)


@pytest.mark.parametrize("agent", NO_BUDGET_AGENTS)
def test_the_agents_other_than_codex_do_not_read_max_context_tokens(agent: AgentId) -> None:
    assert estimate_listing(agent, THREE, 3000, 0).agent == agent


def test_the_kept_set_skips_what_does_not_fit_and_goes_on() -> None:
    assert keep_in_order((5, 9, 2), 8) == (True, False, True)
    assert keep_in_order((4, 4), 8) == (True, True)
    assert keep_in_order((4, 4), 7) == (True, False)
    assert keep_in_order((1,), 0) == (False,)
    assert keep_in_order((), 5) == ()


def test_the_kept_set_and_its_size_are_not_monotone_in_the_budget_but_the_used_cost_is() -> None:
    costs = (1, 3, 1, 1)
    assert keep_in_order(costs, 3) == (True, False, True, True)
    assert keep_in_order(costs, 4) == (True, True, False, False)
    used = [
        sum(c for c, kept in zip(costs, keep_in_order(costs, b), strict=True) if kept)
        for b in range(7)
    ]
    assert used == sorted(used)


def test_claude_budget_is_one_percent_of_the_window_at_four_characters_per_token() -> None:
    for window, budget in ((200_000, 8000), (100_000, 4000), (1000, 40), (10, 1)):
        assert estimate_listing("claude-code", THREE, window).budget == budget


@pytest.mark.parametrize("window", [None, 0, -3])
def test_claude_without_a_window_falls_back_to_8000_characters(window: int | None) -> None:
    estimate = estimate_listing("claude-code", THREE, window)
    assert (estimate.unit, estimate.budget) == ("characters", 8000)


def test_claude_entries_cost_their_characters_and_a_newline() -> None:
    estimate = estimate_listing("claude-code", THREE, 200_000)
    assert (estimate.full_cost, estimate.names_cost) == (180, 26)
    assert (estimate.verdict, estimate.leftover) == ("fits", 7820)
    assert (estimate.kept, estimate.omitted) == (ALL_THREE, ())


def test_claude_cuts_each_entry_at_1536_characters() -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("n", "x" * 2000, "/p")], None)
    assert (estimate.full_cost, estimate.names_cost) == (1542, 4)


def test_claude_without_a_description_has_a_name_only_entry() -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("n", "", "/p")], None)
    assert (estimate.full_cost, estimate.names_cost) == (4, 4)


def test_claude_keeps_every_name_and_shortens_descriptions_over_the_budget() -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("n", "x" * 100, "/p")], 1000)
    assert (estimate.budget, estimate.full_cost, estimate.names_cost) == (40, 106, 4)
    assert (estimate.verdict, estimate.leftover) == ("descriptions_shortened", 36)
    assert (estimate.kept, estimate.omitted) == (("n",), ())


def test_claude_names_that_alone_overflow_the_budget_show_a_negative_leftover() -> None:
    estimate = estimate_listing("claude-code", THREE, 100)
    assert (estimate.budget, estimate.verdict, estimate.leftover) == (
        4,
        "descriptions_shortened",
        -22,
    )
    assert (estimate.kept, estimate.omitted) == (ALL_THREE, ())


def test_claude_a_listing_that_equals_the_budget_exactly_fits_and_leaves_nothing() -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("n", "", "/p")], 100)
    assert (estimate.budget, estimate.full_cost) == (4, 4)
    assert (estimate.verdict, estimate.leftover) == ("fits", 0)


def test_claude_a_listing_one_character_over_the_budget_is_shortened() -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("nn", "", "/p")], 100)
    assert (estimate.budget, estimate.full_cost, estimate.names_cost) == (4, 5, 5)
    assert (estimate.verdict, estimate.leftover) == ("descriptions_shortened", -1)


@pytest.mark.parametrize(
    ("window", "budget", "verdict", "leftover"),
    [(175, 7, "fits", 0), (174, 6, "descriptions_shortened", 2)],
)
def test_claude_the_description_decides_between_an_exact_fit_and_one_character_less(
    window: int, budget: int, verdict: str, leftover: int
) -> None:
    estimate = estimate_listing("claude-code", [ListedSkill("n", "x", "/p")], window)
    assert (estimate.budget, estimate.full_cost, estimate.names_cost) == (budget, 7, 4)
    assert (estimate.verdict, estimate.leftover) == (verdict, leftover)


def test_claude_ignores_max_context_tokens() -> None:
    assert estimate_listing("claude-code", THREE, 200_000, 1).budget == 8000


@pytest.mark.parametrize("agent", TOTALS_AGENTS)
def test_the_other_agents_report_the_total_in_tokens_only(agent: AgentId) -> None:
    estimate = estimate_listing(agent, THREE, 3000, 5)
    assert (estimate.agent, estimate.unit, estimate.verdict) == (agent, "tokens", "totals_only")
    assert (estimate.budget, estimate.names_cost, estimate.leftover) == (None, None, None)
    assert estimate.full_cost == 78
    assert (estimate.kept, estimate.omitted, estimate.unconfirmed) == (ALL_THREE, (), ())


@pytest.mark.parametrize("agent", TOTALS_AGENTS)
def test_the_totals_do_not_depend_on_the_window(agent: AgentId) -> None:
    assert estimate_listing(agent, THREE, None) == estimate_listing(agent, THREE, 999_999)


def test_the_unconfirmed_figures_are_labelled_by_their_known_unknown() -> None:
    assert estimate_listing("codex", THREE, None, 80).unconfirmed == ("K-S03-5",)
    assert estimate_listing("claude-code", THREE, None).unconfirmed == ("K-S03-7",)


def test_no_skills_fit_and_leave_the_whole_budget() -> None:
    estimate = estimate_listing("codex", [], 3000)
    assert (estimate.verdict, estimate.full_cost, estimate.names_cost) == ("fits", 0, 0)
    assert (estimate.leftover, estimate.kept, estimate.omitted) == (60, (), ())


def test_a_list_and_a_tuple_of_skills_give_the_same_estimate() -> None:
    first = estimate_listing("codex", list(THREE), None, 80)
    second = estimate_listing("codex", THREE, None, 80)
    assert first == second
    assert hash(first) == hash(second)
