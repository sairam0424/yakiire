"""AT-S03-09 hypothesis: the Codex estimate equals an independent recomputation, never keeps more
than the budget, never omits what would have fitted at its turn, and does not get worse as the
budget grows. The kept SET and its SIZE are not monotone in the budget (costs 1, 3, 1, 1 keep three
lines at 3 and two at 4); the cost of the kept lines and the verdict are, and those are what the
properties pin."""

from typing import Final

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.install.support import fixtures
from yakiire.install.estimator import ListedSkill, estimate_listing

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PROPERTY: Final = settings(
    max_examples=200,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
RANK: Final = {"skills_omitted": 0, "descriptions_shortened": 1, "fits": 2}
WINDOWS: Final = st.none() | st.integers(-5, 300_000)
MAXIMA: Final = st.none() | st.integers(1, 12_000)


@st.composite
def skill_lists(draw: st.DrawFn) -> tuple[ListedSkill, ...]:
    names = draw(
        st.lists(st.text(alphabet="abcé日", min_size=1, max_size=5), unique=True, max_size=7)
    )
    skills = []
    for name in names:
        description = draw(
            st.just("")
            | st.text(alphabet="xy é日😀.", max_size=40)
            | st.integers(1020, 1030).map(lambda n: "é" * n)
        )
        skills.append(ListedSkill(name, description, f"/r/.agents/skills/{name}/SKILL.md"))
    return tuple(skills)


def ref_cost(line: str, unit: str) -> int:
    if unit == "characters":
        return len(line) + 1
    return -(-(len(line.encode("utf-8")) + 1) // 4)


def ref_lines(skill: ListedSkill) -> tuple[str, str]:
    where = f"(file: {skill.path})"
    short = f"- {skill.name}: {where}"
    text = skill.description
    if len(text) > 1024:
        text = text[:1021] + "..."
    return (f"- {skill.name}: {text} {where}" if text else short), short


def ref_budget(window: int | None, maximum: int | None) -> tuple[str, int]:
    if maximum is not None:
        return "tokens", min(maximum, 10_000)
    if window is not None and window > 0:
        return "tokens", max(1, window * 2 // 100)
    return "characters", 8_000


def ref_estimate(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> tuple[str, int, str, tuple[str, ...]]:
    unit, budget = ref_budget(window, maximum)
    full = sum(ref_cost(ref_lines(s)[0], unit) for s in skills)
    short = [ref_cost(ref_lines(s)[1], unit) for s in skills]
    names = tuple(s.name for s in skills)
    if full <= budget:
        return unit, budget, "fits", names
    if sum(short) <= budget:
        return unit, budget, "descriptions_shortened", names
    kept: list[str] = []
    used = 0
    for name, cost in zip(names, short, strict=True):
        if used + cost <= budget:
            used += cost
            kept.append(name)
    return unit, budget, "skills_omitted", tuple(kept)


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_the_codex_estimate_equals_an_independent_recomputation(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    estimate = estimate_listing("codex", skills, window, maximum)
    unit, budget, verdict, kept = ref_estimate(skills, window, maximum)
    assert (estimate.unit, estimate.budget, estimate.verdict, estimate.kept) == (
        unit,
        budget,
        verdict,
        kept,
    )
    assert estimate.full_cost == sum(ref_cost(ref_lines(s)[0], unit) for s in skills)
    assert estimate.names_cost == sum(ref_cost(ref_lines(s)[1], unit) for s in skills)


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_estimating_twice_gives_the_same_estimate(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    first = estimate_listing("codex", skills, window, maximum)
    assert first == estimate_listing("codex", list(skills), window, maximum)


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_the_kept_lines_fit_and_nothing_omitted_would_have_fitted_at_its_turn(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    estimate = estimate_listing("codex", skills, window, maximum)
    assert estimate.budget is not None
    used = 0
    for skill in skills:
        cost = ref_cost(ref_lines(skill)[1], estimate.unit)
        if skill.name in estimate.kept:
            used += cost
        elif estimate.verdict == "skills_omitted":
            assert used + cost > estimate.budget
    if estimate.verdict == "skills_omitted":
        assert used <= estimate.budget
        assert estimate.leftover == estimate.budget - used


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_kept_and_omitted_split_the_names_in_list_order(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    estimate = estimate_listing("codex", skills, window, maximum)
    names = [s.name for s in skills]
    assert [n for n in names if n in estimate.kept] == list(estimate.kept)
    assert [n for n in names if n in estimate.omitted] == list(estimate.omitted)
    assert sorted(estimate.kept + estimate.omitted) == sorted(names)


@PROPERTY
@given(skills=skill_lists(), low=st.integers(1, 400), high=st.integers(1, 400))
def test_the_kept_cost_and_the_verdict_do_not_shrink_as_the_budget_grows(
    skills: tuple[ListedSkill, ...], low: int, high: int
) -> None:
    low, high = min(low, high), max(low, high)
    small = estimate_listing("codex", skills, None, low)
    large = estimate_listing("codex", skills, None, high)

    def kept_cost(kept: tuple[str, ...]) -> int:
        return sum(ref_cost(ref_lines(s)[1], "tokens") for s in skills if s.name in kept)

    assert kept_cost(small.kept) <= kept_cost(large.kept)
    assert RANK[small.verdict] <= RANK[large.verdict]


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_full_costs_at_least_the_names_and_fits_means_within_budget(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    estimate = estimate_listing("codex", skills, window, maximum)
    assert estimate.budget is not None
    assert estimate.names_cost is not None
    assert estimate.full_cost >= estimate.names_cost
    assert (estimate.verdict == "fits") == (estimate.full_cost <= estimate.budget)
    if estimate.verdict == "descriptions_shortened":
        assert estimate.names_cost <= estimate.budget < estimate.full_cost


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS, maximum=MAXIMA)
def test_the_unit_is_characters_exactly_without_a_max_and_without_a_positive_window(
    skills: tuple[ListedSkill, ...], window: int | None, maximum: int | None
) -> None:
    estimate = estimate_listing("codex", skills, window, maximum)
    expected = "characters" if maximum is None and not (window and window > 0) else "tokens"
    assert estimate.unit == expected


@PROPERTY
@given(skills=skill_lists(), first=WINDOWS, second=WINDOWS)
def test_the_totals_only_agents_do_not_depend_on_the_window(
    skills: tuple[ListedSkill, ...], first: int | None, second: int | None
) -> None:
    one = estimate_listing("gemini", skills, first)
    assert one == estimate_listing("gemini", skills, second)
    assert one.full_cost == sum(ref_cost(ref_lines(s)[0], "tokens") for s in skills)


@PROPERTY
@given(skills=skill_lists(), window=WINDOWS)
def test_claude_keeps_every_name_and_its_verdict_follows_the_full_cost(
    skills: tuple[ListedSkill, ...], window: int | None
) -> None:
    estimate = estimate_listing("claude-code", skills, window)
    assert estimate.budget is not None
    assert estimate.kept == tuple(s.name for s in skills)
    assert estimate.omitted == ()
    assert (estimate.verdict == "fits") == (estimate.full_cost <= estimate.budget)
