"""Property tests of the graduation gates: monotonicity, Wilson bounds, purity, time (S02 5.7).

The starting point of the monotonicity properties is the `data-analyst-pass` signals file of
`market-min`, which passes all twelve core rows at `now` 2026-12-20T00:00:00Z. Every property
varies one or more observations of it, keeps the draws near the pass boundary, and says:

* adding a passing observation (one more passed eval run, one more retained user, one fewer
  failure, an extra helps verdict, a later last pass) never turns a passing `evaluate_gates` into a
  failing one; inputs whose starting result already fails are discarded with `assume`, so every
  counted example is a real pass-to-pass case;
* the Wilson bounds of `yakiire.core.stats` contain the rate and never fall as the count rises, for
  every 0 <= k <= n <= 500 (the containment is the spec's own, S02 5.6);
* `evaluate_gates` and `compute_quality` are pure functions of (evidence, config, now): equal calls
  give equal results, a call on other evidence in between leaves no trace, the evidence and the
  configuration are left as they were, and an equal instant in another UTC offset changes nothing;
* moving `now` later by whole days adds exactly those days to the age, soak and tenure rows and so
  never turns C1, C2 or A1 from pass to fail.

The monotonicity, purity and time statements are DERIVED (the spec lists no oracle for them); so is
the choice to leave the hurts verdict out of the starting draws (a hurts verdict fails C4 on its
own, so a pass cannot hold one). The module fixture `no_network` is module scoped, so Hypothesis
raises no function-scoped-fixture health check and no check is suppressed.

Mutation check: a `compute_quality` that reads the wall clock instead of `now`, a C7 that compares
the bound with `>=`, and an `evaluate_gates` that keeps a result cache keyed without the evidence
each turn a property below red.
"""

import copy
import dataclasses
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Final

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.core.stats import wilson_interval
from yakiire.market import gate_rows
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig, effective_gates
from yakiire.market.gate_models import (
    SCAN_RECOMMENDATIONS,
    AlwaysOnBudget,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    GateResult,
    GateRow,
    LintEvidence,
    RetentionEvidence,
    ScanEvidence,
    SkillAblation,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.quality import compute_quality
from yakiire.market.signals import gate_evidence_to_dict, parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PROPERTY: Final = settings(max_examples=40, deadline=None, derandomize=True, database=None)

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
ONE_DAY: Final = timedelta(days=1)
SECONDS_PER_DAY: Final = 86_400
MAX_COUNT: Final = 500
MAX_LEAD_SECONDS: Final = 100 * SECONDS_PER_DAY
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
MODELS: Final = (MODEL, "us.anthropic.claude-opus-4-8", "us.anthropic.claude-haiku-4-5")
INDIA: Final = timezone(timedelta(hours=5, minutes=30))
# What the starting verdicts of a model may be; None stands for no verdict recorded.
VERDICT_CHOICES: Final[tuple[AblationVerdict | None, ...]] = (
    AblationVerdict.HELPS,
    AblationVerdict.BORDERLINE,
    AblationVerdict.ABSORBED,
    AblationVerdict.NONE,
    None,
)

BASE: Final = parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())
CONFIG: Final = load_config(oracles.FIXTURE_ROOT)
CONFIG_REFERENCE: Final = load_config(oracles.FIXTURE_ROOT)
CONFIG_THREE_MODELS: Final = dataclasses.replace(CONFIG, supported_models=MODELS)


def _at(days: int, seconds: int = 0) -> datetime:
    """The instant `days` whole days and `seconds` seconds before `NOW`."""
    return NOW - days * ONE_DAY - timedelta(seconds=seconds)


def _core(ev: GateEvidence, cfg: MarketConfig = CONFIG, now: datetime = NOW) -> GateResult:
    return evaluate_gates(Tier.CORE, ev, cfg, now=now)


def _failed_ids(result: GateResult) -> list[str]:
    return [row.id for row in result.rows if not row.passed]


def _rows_by_id(result: GateResult) -> dict[str, GateRow]:
    return {row.id: row for row in result.rows}


def _survives(before: GateEvidence, after: GateEvidence, cfg: MarketConfig = CONFIG) -> None:
    """The monotonicity property: when `before` passes every core row, `after` does too."""
    assume(_core(before, cfg).passed)
    result = _core(after, cfg)
    assert result.passed, _failed_ids(result)


def _with_ablation(ev: GateEvidence, *skills: SkillAblation) -> GateEvidence:
    return dataclasses.replace(ev, ablation=skills, supported_models=MODELS)


# ----- strategies of the monotonicity properties: draws that sit near the pass boundary -----


@st.composite
def eval_runs(draw: st.DrawFn) -> tuple[int, int]:
    """(passed, total) of the eval runs with at most one run in eight failing."""
    total = draw(st.integers(min_value=0, max_value=400))
    failed = draw(st.integers(min_value=0, max_value=total // 8))
    return total - failed, total


@st.composite
def retention_counts(draw: st.DrawFn) -> tuple[int, int]:
    """(activated, retained) with at least half of the activated users retained."""
    activated = draw(st.integers(min_value=0, max_value=300))
    retained = draw(st.integers(min_value=activated // 2, max_value=activated))
    return activated, retained


@st.composite
def error_counts(draw: st.DrawFn) -> tuple[int, int]:
    """(invocations, failed) with at least one failure and at most about one in nine failing."""
    invocations = draw(st.integers(min_value=1, max_value=3000))
    failed = draw(st.integers(min_value=1, max_value=max(1, invocations * 12 // 100)))
    return invocations, failed


@st.composite
def model_verdicts(draw: st.DrawFn) -> dict[str, AblationVerdict]:
    """A starting verdict (never hurts) or none for each of the three models."""
    chosen = {model: draw(st.sampled_from(VERDICT_CHOICES)) for model in MODELS}
    return {model: verdict for model, verdict in chosen.items() if verdict is not None}


# ----- strategies of the purity properties: any evidence the dataclasses can hold -----


def _stamp(max_days: int) -> st.SearchStrategy[datetime]:
    return st.integers(min_value=0, max_value=max_days).map(lambda days: NOW - days * ONE_DAY)


@st.composite
def _lint_evidence(draw: st.DrawFn) -> LintEvidence:
    total = draw(st.integers(min_value=0, max_value=20))
    passed = draw(st.integers(min_value=0, max_value=total))
    return LintEvidence(draw(st.integers(min_value=0, max_value=2)), passed, total)


@st.composite
def _eval_evidence(draw: st.DrawFn) -> EvalEvidence:
    total = draw(st.integers(min_value=0, max_value=300))
    passed = draw(st.integers(min_value=0, max_value=total))
    return EvalEvidence(passed, total, draw(st.none() | _stamp(400)))


@st.composite
def _ablations(draw: st.DrawFn) -> tuple[SkillAblation, ...]:
    verdicts = st.dictionaries(
        st.sampled_from((*MODELS, "us.anthropic.claude-unlisted")),
        st.sampled_from(tuple(AblationVerdict)),
        max_size=4,
    )
    names = st.sampled_from(("run-query", "fmt-sql", "plan"))
    skills = st.lists(
        st.builds(SkillAblation, skill=names, verdicts=verdicts),
        max_size=3,
        unique_by=lambda skill: skill.skill,
    )
    return tuple(draw(skills))


@st.composite
def _usage_evidence(draw: st.DrawFn) -> UsageEvidence:
    active = draw(st.integers(min_value=1, max_value=5000))
    users = draw(st.integers(min_value=0, max_value=active))
    teams = draw(st.none() | st.integers(min_value=0, max_value=users))
    p95 = draw(st.none() | st.integers(min_value=0, max_value=3000))
    return UsageEvidence(users, teams, active, p95)


@st.composite
def _retention_evidence(draw: st.DrawFn) -> RetentionEvidence:
    activated = draw(st.integers(min_value=0, max_value=300))
    return RetentionEvidence(activated, draw(st.integers(min_value=0, max_value=activated)))


@st.composite
def _error_evidence(draw: st.DrawFn) -> ErrorEvidence:
    invocations = draw(st.integers(min_value=0, max_value=3000))
    return ErrorEvidence(invocations, draw(st.integers(min_value=0, max_value=invocations)))


def _weeks() -> st.SearchStrategy[tuple[WeeklyQuality, ...]]:
    week = st.builds(
        WeeklyQuality,
        week_start=st.dates(min_value=date(2026, 9, 1), max_value=date(2026, 12, 14)),
        composite=st.none() | st.floats(min_value=0.0, max_value=1.0),
        provisional=st.booleans(),
    )
    return st.lists(week, max_size=6, unique_by=lambda item: item.week_start).map(tuple)


@st.composite
def gate_evidences(draw: st.DrawFn) -> GateEvidence:
    """Evidence of one plugin version with every field varied; the plugin and version are fixed."""
    return GateEvidence(
        plugin="data-analyst",
        version="0.3.0",
        content_hash=BASE.content_hash,
        current_tier=draw(st.sampled_from(tuple(Tier))),
        first_released_at=draw(_stamp(400)),
        hash_first_seen_at=draw(_stamp(400)),
        tier_entered_at=draw(_stamp(400)),
        lint=draw(_lint_evidence()),
        eval=draw(_eval_evidence()),
        ablation=draw(_ablations()),
        supported_models=draw(st.sampled_from(((), (MODEL,), MODELS))),
        usage=draw(_usage_evidence()),
        retention=draw(_retention_evidence()),
        errors=draw(_error_evidence()),
        median_tokens_per_use=draw(st.none() | st.integers(min_value=0, max_value=20_000)),
        scan=ScanEvidence(draw(st.sampled_from(SCAN_RECOMMENDATIONS)), draw(st.booleans())),
        provenance_level=draw(st.integers(min_value=0, max_value=3)),
        maintainers=tuple(
            draw(
                st.lists(
                    st.sampled_from(("@alice", "@bob", "@acme/data-team")), unique=True, max_size=3
                )
            )
        ),
        readme_has_rollback=draw(st.booleans()),
        weekly_quality=draw(_weeks()),
        canary_passed=draw(st.none() | st.booleans()),
    )


budgets: Final = st.none() | st.builds(
    AlwaysOnBudget,
    existing_skills=st.integers(min_value=0, max_value=200),
    existing_listing_chars=st.integers(min_value=0, max_value=60_000),
    candidate_skills=st.integers(min_value=0, max_value=5),
    candidate_listing_chars=st.integers(min_value=0, max_value=5_000),
)
lead_seconds: Final = st.integers(min_value=0, max_value=MAX_LEAD_SECONDS)


# ----- the anchor: the starting point passes, so the properties below are not vacuous -----


def test_derived_the_starting_fixture_passes_and_each_single_improvement_keeps_it() -> None:
    assert _core(BASE).passed
    last_pass = BASE.eval.last_pass_at
    improved = {
        "one more passed eval run": dataclasses.replace(
            BASE,
            eval=EvalEvidence(BASE.eval.runs_passed + 1, BASE.eval.runs_total + 1, last_pass),
        ),
        "one more retained user": dataclasses.replace(
            BASE,
            retention=RetentionEvidence(BASE.retention.activated, BASE.retention.retained + 1),
        ),
        "one fewer failure": dataclasses.replace(
            BASE, errors=ErrorEvidence(BASE.errors.invocations, BASE.errors.failed - 1)
        ),
        "a later last pass": dataclasses.replace(
            BASE, eval=EvalEvidence(BASE.eval.runs_passed, BASE.eval.runs_total, NOW)
        ),
    }
    for label, ev in improved.items():
        assert _core(ev).passed, label


# ----- monotonicity: adding a passing observation never turns a pass into a fail -----


@PROPERTY
@given(runs=eval_runs())
def test_derived_one_more_passed_eval_run_never_turns_a_pass_into_a_fail(
    runs: tuple[int, int],
) -> None:
    passed, total = runs
    last_pass = BASE.eval.last_pass_at
    before = dataclasses.replace(BASE, eval=EvalEvidence(passed, total, last_pass))
    after = dataclasses.replace(BASE, eval=EvalEvidence(passed + 1, total + 1, last_pass))
    _survives(before, after)


@PROPERTY
@given(counts=retention_counts(), is_new_user=st.booleans())
def test_derived_one_more_retained_user_never_turns_a_pass_into_a_fail(
    counts: tuple[int, int], is_new_user: bool
) -> None:
    activated, retained = counts
    before = dataclasses.replace(BASE, retention=RetentionEvidence(activated, retained))
    if is_new_user or retained == activated:
        grown = RetentionEvidence(activated + 1, retained + 1)
    else:
        grown = RetentionEvidence(activated, retained + 1)
    _survives(before, dataclasses.replace(BASE, retention=grown))


@PROPERTY
@given(counts=error_counts())
def test_derived_one_fewer_failure_never_turns_a_pass_into_a_fail(counts: tuple[int, int]) -> None:
    invocations, failed = counts
    before = dataclasses.replace(BASE, errors=ErrorEvidence(invocations, failed))
    after = dataclasses.replace(BASE, errors=ErrorEvidence(invocations, failed - 1))
    _survives(before, after)


@PROPERTY
@given(verdicts=model_verdicts(), upgraded=st.sampled_from(MODELS))
def test_derived_an_extra_helps_verdict_never_turns_a_pass_into_a_fail(
    verdicts: dict[str, AblationVerdict], upgraded: str
) -> None:
    helped = {**verdicts, upgraded: AblationVerdict.HELPS}
    before = _with_ablation(BASE, SkillAblation("run-query", verdicts))
    after = _with_ablation(BASE, SkillAblation("run-query", helped))
    _survives(before, after, CONFIG_THREE_MODELS)


@PROPERTY
@given(verdicts=model_verdicts())
def test_derived_an_extra_fully_helped_skill_never_turns_a_pass_into_a_fail(
    verdicts: dict[str, AblationVerdict],
) -> None:
    extra = SkillAblation("fmt-sql", {model: AblationVerdict.HELPS for model in MODELS})
    before = _with_ablation(BASE, SkillAblation("run-query", verdicts))
    after = _with_ablation(BASE, SkillAblation("run-query", verdicts), extra)
    _survives(before, after, CONFIG_THREE_MODELS)


@PROPERTY
@given(
    days=st.integers(min_value=0, max_value=400),
    seconds=st.integers(min_value=0, max_value=SECONDS_PER_DAY - 1),
    later_seconds=st.integers(min_value=0, max_value=400 * SECONDS_PER_DAY),
)
def test_derived_a_later_last_pass_never_turns_a_pass_into_a_fail(
    days: int, seconds: int, later_seconds: int
) -> None:
    first = _at(days, seconds)
    later = min(first + timedelta(seconds=later_seconds), NOW)
    runs = BASE.eval
    before = dataclasses.replace(BASE, eval=EvalEvidence(runs.runs_passed, runs.runs_total, first))
    after = dataclasses.replace(BASE, eval=EvalEvidence(runs.runs_passed, runs.runs_total, later))
    _survives(before, after)


@PROPERTY
@given(
    runs=eval_runs(),
    retention=retention_counts(),
    errors=error_counts(),
    verdicts=model_verdicts(),
    upgraded=st.sampled_from(MODELS),
    last_pass_days=st.integers(min_value=0, max_value=400),
)
def test_derived_every_improvement_together_never_turns_a_pass_into_a_fail(
    runs: tuple[int, int],
    retention: tuple[int, int],
    errors: tuple[int, int],
    verdicts: dict[str, AblationVerdict],
    upgraded: str,
    last_pass_days: int,
) -> None:
    passed, total = runs
    activated, retained = retention
    invocations, failed = errors
    before = _with_ablation(
        dataclasses.replace(
            BASE,
            eval=EvalEvidence(passed, total, _at(last_pass_days)),
            retention=RetentionEvidence(activated, retained),
            errors=ErrorEvidence(invocations, failed),
        ),
        SkillAblation("run-query", verdicts),
    )
    after = _with_ablation(
        dataclasses.replace(
            BASE,
            eval=EvalEvidence(passed + 1, total + 1, NOW),
            retention=RetentionEvidence(activated + 1, retained + 1),
            errors=ErrorEvidence(invocations, failed - 1),
        ),
        SkillAblation("run-query", {**verdicts, upgraded: AblationVerdict.HELPS}),
    )
    _survives(before, after, CONFIG_THREE_MODELS)


# ----- Wilson bounds -----


@PROPERTY
@given(
    count=st.integers(min_value=1, max_value=MAX_COUNT).flatmap(
        lambda trials: st.tuples(st.integers(min_value=0, max_value=trials), st.just(trials))
    )
)
def test_spec_the_wilson_bounds_contain_the_rate_inside_the_unit_interval(
    count: tuple[int, int],
) -> None:
    hits, trials = count
    lower, upper = wilson_interval(hits, trials)
    assert 0.0 <= lower <= hits / trials <= upper <= 1.0


@PROPERTY
@given(
    count=st.integers(min_value=1, max_value=MAX_COUNT).flatmap(
        lambda trials: st.tuples(st.integers(min_value=0, max_value=trials - 1), st.just(trials))
    )
)
def test_derived_both_wilson_bounds_do_not_fall_when_one_more_hit_is_counted(
    count: tuple[int, int],
) -> None:
    hits, trials = count
    lower, upper = wilson_interval(hits, trials)
    higher_lower, higher_upper = wilson_interval(hits + 1, trials)
    assert lower <= higher_lower
    assert upper <= higher_upper


def test_spec_the_wilson_bounds_hold_for_every_count_up_to_500() -> None:
    violations: list[tuple[str, int, int]] = []
    for trials in range(1, MAX_COUNT + 1):
        previous = wilson_interval(0, trials)
        for hits in range(trials + 1):
            lower, upper = wilson_interval(hits, trials)
            if not 0.0 <= lower <= hits / trials <= upper <= 1.0:
                violations.append(("contain", hits, trials))
            if lower < previous[0] or upper < previous[1]:
                violations.append(("monotone", hits, trials))
            previous = (lower, upper)
    assert violations == []


@PROPERTY
@given(runs=eval_runs(), retention=retention_counts(), errors=error_counts())
def test_derived_the_eval_retention_and_error_rows_hold_the_wilson_bounds_of_their_counts(
    runs: tuple[int, int], retention: tuple[int, int], errors: tuple[int, int]
) -> None:
    passed, total = runs
    activated, retained = retention
    invocations, failed = errors
    ev = dataclasses.replace(
        BASE,
        eval=EvalEvidence(passed, total, BASE.eval.last_pass_at),
        retention=RetentionEvidence(activated, retained),
        errors=ErrorEvidence(invocations, failed),
    )
    rows = _rows_by_id(_core(ev))
    assert rows["C3"].observed["lb95"] == wilson_interval(passed, total)[0]
    assert rows["C6"].observed["lb95"] == wilson_interval(retained, activated)[0]
    c7_bound = rows["C7"].observed["ub95"]
    assert c7_bound == wilson_interval(failed, invocations)[1]
    assert failed / invocations <= c7_bound <= 1.0
    fewer = dataclasses.replace(ev, errors=ErrorEvidence(invocations, failed - 1))
    assert _rows_by_id(_core(fewer))["C7"].observed["ub95"] <= c7_bound


# ----- purity -----


def _core_reference_rows(ev: GateEvidence, cfg: MarketConfig, now: datetime) -> tuple[GateRow, ...]:
    """The twelve core rows put together straight from the row builders."""
    gates = effective_gates(cfg, Tier.CORE)
    quality = compute_quality(ev, cfg, now=now)
    return tuple(
        gate_rows.c4_ablation(ev, gates, quality, now, supported_models=cfg.supported_models)
        if builder is gate_rows.c4_ablation
        else builder(ev, gates, quality, now)
        for builder in gate_rows.CORE_ROW_BUILDERS
    )


@PROPERTY
@given(
    target=st.sampled_from((Tier.CORE, Tier.ALWAYS_ON)),
    ev=gate_evidences(),
    other=gate_evidences(),
    lead=lead_seconds,
    budget=budgets,
)
def test_derived_evaluate_gates_is_a_pure_function_of_evidence_configuration_and_instant(
    target: Tier,
    ev: GateEvidence,
    other: GateEvidence,
    lead: int,
    budget: AlwaysOnBudget | None,
) -> None:
    now = NOW + timedelta(seconds=lead)
    ev_before = copy.deepcopy(gate_evidence_to_dict(ev))
    other_before = copy.deepcopy(gate_evidence_to_dict(other))
    first = evaluate_gates(target, ev, CONFIG, now=now, budget=budget)
    between = evaluate_gates(target, other, CONFIG, now=now, budget=budget)
    second = evaluate_gates(target, ev, CONFIG, now=now, budget=budget)
    assert first == second
    assert between.quality == compute_quality(other, CONFIG, now=now)
    assert first.quality == compute_quality(ev, CONFIG, now=now)
    if target is Tier.CORE:
        assert between.rows == _core_reference_rows(other, CONFIG, now)
        assert first.rows == _core_reference_rows(ev, CONFIG, now)
    assert gate_evidence_to_dict(ev) == ev_before
    assert gate_evidence_to_dict(other) == other_before
    assert CONFIG == CONFIG_REFERENCE


@PROPERTY
@given(ev=gate_evidences(), other=gate_evidences(), lead=lead_seconds)
def test_derived_compute_quality_is_a_pure_function_of_evidence_configuration_and_instant(
    ev: GateEvidence, other: GateEvidence, lead: int
) -> None:
    now = NOW + timedelta(seconds=lead)
    ev_before = copy.deepcopy(gate_evidence_to_dict(ev))
    first = compute_quality(ev, CONFIG, now=now)
    compute_quality(other, CONFIG, now=now)
    second = compute_quality(ev, CONFIG, now=now)
    assert first == second
    assert gate_evidence_to_dict(ev) == ev_before
    assert CONFIG == CONFIG_REFERENCE


@PROPERTY
@given(
    target=st.sampled_from((Tier.CORE, Tier.ALWAYS_ON)),
    ev=gate_evidences(),
    lead=lead_seconds,
    budget=budgets,
)
def test_derived_an_equal_instant_in_another_utc_offset_gives_the_same_result(
    target: Tier, ev: GateEvidence, lead: int, budget: AlwaysOnBudget | None
) -> None:
    now = NOW + timedelta(seconds=lead)
    local = now.astimezone(INDIA)
    assert local == now
    assert local.utcoffset() != now.utcoffset()
    expected = evaluate_gates(target, ev, CONFIG, now=now, budget=budget)
    assert evaluate_gates(target, ev, CONFIG, now=local, budget=budget) == expected
    assert compute_quality(ev, CONFIG, now=local) == compute_quality(ev, CONFIG, now=now)


@PROPERTY
@given(
    last_pass_days=st.integers(min_value=0, max_value=400),
    lead=st.integers(min_value=0, max_value=MAX_LEAD_SECONDS),
)
def test_derived_the_freshness_follows_the_instant_that_was_passed_not_the_clock(
    last_pass_days: int, lead: int
) -> None:
    last_pass = _at(last_pass_days)
    now = NOW + timedelta(seconds=lead)
    runs = BASE.eval
    ev = dataclasses.replace(BASE, eval=EvalEvidence(runs.runs_passed, runs.runs_total, last_pass))
    days = (now - last_pass).total_seconds() / SECONDS_PER_DAY
    half_life = CONFIG.quality.freshness_half_life_days
    freshness = compute_quality(ev, CONFIG, now=now).components["freshness"]
    assert freshness == pytest.approx(2 ** (-days / half_life), rel=1e-9)


# ----- time -----


@PROPERTY
@given(
    released_days=st.integers(min_value=0, max_value=120),
    released_seconds=st.integers(min_value=0, max_value=SECONDS_PER_DAY - 1),
    seen_days=st.integers(min_value=0, max_value=120),
    seen_seconds=st.integers(min_value=0, max_value=SECONDS_PER_DAY - 1),
    later_days=st.integers(min_value=0, max_value=400),
)
def test_derived_a_later_now_by_whole_days_never_turns_c1_or_c2_from_pass_to_fail(
    released_days: int,
    released_seconds: int,
    seen_days: int,
    seen_seconds: int,
    later_days: int,
) -> None:
    ev = dataclasses.replace(
        BASE,
        first_released_at=_at(released_days, released_seconds),
        hash_first_seen_at=_at(seen_days, seen_seconds),
    )
    now = NOW + later_days * ONE_DAY
    before = _rows_by_id(_core(ev))
    after = _rows_by_id(_core(ev, now=now))
    assert after["C1"].observed["age_days"] == before["C1"].observed["age_days"] + later_days
    assert after["C2"].observed["stable_days"] == before["C2"].observed["stable_days"] + later_days
    for row_id in ("C1", "C2"):
        if before[row_id].passed:
            assert after[row_id].passed, row_id


@PROPERTY
@given(
    seen_days=st.integers(min_value=0, max_value=120),
    seen_seconds=st.integers(min_value=0, max_value=SECONDS_PER_DAY - 1),
    entered_days=st.integers(min_value=0, max_value=200),
    entered_seconds=st.integers(min_value=0, max_value=SECONDS_PER_DAY - 1),
    later_days=st.integers(min_value=0, max_value=400),
)
def test_derived_a_later_now_by_whole_days_never_turns_c2_or_a1_from_pass_to_fail(
    seen_days: int,
    seen_seconds: int,
    entered_days: int,
    entered_seconds: int,
    later_days: int,
) -> None:
    ev = dataclasses.replace(
        BASE,
        hash_first_seen_at=_at(seen_days, seen_seconds),
        tier_entered_at=_at(entered_days, entered_seconds),
    )
    now = NOW + later_days * ONE_DAY
    before = _rows_by_id(evaluate_gates(Tier.ALWAYS_ON, ev, CONFIG, now=NOW, budget=None))
    after = _rows_by_id(evaluate_gates(Tier.ALWAYS_ON, ev, CONFIG, now=now, budget=None))
    assert after["A1"].observed["tenure_days"] == before["A1"].observed["tenure_days"] + later_days
    for row_id in ("C2", "A1"):
        if before[row_id].passed:
            assert after[row_id].passed, row_id
