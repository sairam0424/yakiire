"""`evaluate_gates` for the always-on tier: C2..C12 with the always-on gates, then A1..A5.

DERIVED: the spec has no oracle for an always-on evaluation (S02 5.7 gives the gate table only),
so every expectation here is written from that table and from the default configuration, not read
back from the module, and the tests are named `test_derived_*`. They pin:

* sixteen rows, C2..C12 then A1..A5, and no C1;
* the always-on thresholds win over the core ones: C9 needs 0.85 (core 0.70), C8 needs two
  maintainers and a README rollback section, C4 needs every supported model to say `helps` and
  nothing else;
* a missing budget fails A4 and nothing else (PROPOSAL, reason `no budget input`);
* the result is the conjunction of its sixteen rows.

The baseline is a plugin built to pass everything (`_ready`): large samples, two maintainers,
four good weekly scores, 60 days in the core tier, a share of half the active users.

Mutation check: an always-on target that also evaluates C1, one that holds C9 to 0.70, a result
that passes when any row passes, and a budget that is guessed instead of required each turn a
test below red.
"""

import dataclasses
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    GateResult,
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
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
# The spec's own numbers for the default always-on tier (S02 5.7 gate table and 4.2 config).
QUALITY_FLOOR: Final = 0.85
CORE_QUALITY_FLOOR: Final = 0.70
MAX_SKILLS: Final = 100
MAX_CHARS: Final = 40_000
MAINTAINERS: Final = 2
IDS: Final = (
    "C2",
    "C3",
    "C4",
    "C5",
    "C6",
    "C7",
    "C8",
    "C9",
    "C10",
    "C11",
    "C12",
    "A1",
    "A2",
    "A3",
    "A4",
    "A5",
)
NAMES: Final = (
    "soak",
    "eval",
    "ablation",
    "adoption",
    "retention",
    "error",
    "ownership",
    "quality",
    "scan",
    "provenance",
    "lint",
    "tenure",
    "quality streak",
    "reach",
    "budget",
    "canary",
)
ROOMY: Final = AlwaysOnBudget(
    existing_skills=10,
    existing_listing_chars=1_000,
    candidate_skills=1,
    candidate_listing_chars=100,
)


def _weeks(count: int) -> tuple[WeeklyQuality, ...]:
    return tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.90, False)
        for back in reversed(range(count))
    )


def _ready(**changes: Any) -> GateEvidence:
    """Evidence of a core plugin that passes every always-on row under the default configuration."""
    base = parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())
    ready = dataclasses.replace(
        base,
        current_tier=Tier.CORE,
        first_released_at=NOW - 200 * ONE_DAY,
        hash_first_seen_at=NOW - 30 * ONE_DAY,
        tier_entered_at=NOW - 60 * ONE_DAY,
        lint=LintEvidence(0, 20, 20),
        eval=EvalEvidence(1000, 1000, NOW),
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HELPS}),),
        supported_models=(MODEL,),
        usage=UsageEvidence(1000, 50, 2000, 1000),
        retention=RetentionEvidence(1000, 1000),
        errors=ErrorEvidence(100_000, 0),
        median_tokens_per_use=100,
        scan=ScanEvidence("SAFE", True),
        provenance_level=2,
        maintainers=("@alice", "@bob"),
        readme_has_rollback=True,
        weekly_quality=_weeks(4),
        canary_passed=True,
    )
    return dataclasses.replace(ready, **changes)


def _evaluate(
    ev: GateEvidence,
    cfg: MarketConfig = DEFAULT_CONFIG,
    budget: AlwaysOnBudget | None = ROOMY,
) -> GateResult:
    return evaluate_gates(Tier.ALWAYS_ON, ev, cfg, now=NOW, budget=budget)


def _failed_ids(result: GateResult) -> list[str]:
    return [row.id for row in result.rows if not row.passed]


def _row(result: GateResult, row_id: str) -> Any:
    return next(row for row in result.rows if row.id == row_id)


def _canary_required(cfg: MarketConfig) -> MarketConfig:
    always_on = dataclasses.replace(cfg.gates.always_on, require_canary=True)
    return dataclasses.replace(cfg, gates=dataclasses.replace(cfg.gates, always_on=always_on))


def test_derived_an_always_on_evaluation_has_sixteen_rows_and_no_c1() -> None:
    result = _evaluate(_ready())
    assert len(result.rows) == 16
    assert tuple(row.id for row in result.rows) == IDS
    assert tuple(row.name for row in result.rows) == NAMES
    assert "C1" not in [row.id for row in result.rows]
    assert result.kind == "graduation"
    assert result.target is Tier.ALWAYS_ON


def test_derived_the_ready_plugin_passes_all_sixteen_rows() -> None:
    result = _evaluate(_ready())
    assert _failed_ids(result) == []
    assert result.passed is True
    assert result.outcome == "pass"
    assert result.quality is not None
    assert result.quality.provisional is False
    assert result.quality.composite is not None
    assert result.quality.composite >= QUALITY_FLOOR


def test_derived_a_plugin_too_young_for_core_is_not_asked_its_age_again() -> None:
    result = _evaluate(_ready(first_released_at=NOW - ONE_DAY))
    assert result.passed is True
    assert len(result.rows) == 16


def test_derived_the_always_on_quality_floor_is_0_85_and_not_the_core_0_70() -> None:
    ev = parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())
    result = _evaluate(ev)
    c9 = _row(result, "C9")
    assert c9.threshold["min_composite"] == QUALITY_FLOOR
    assert CORE_QUALITY_FLOOR <= c9.observed["composite"] < QUALITY_FLOOR
    assert c9.passed is False
    assert "C9" in _failed_ids(result)
    as_core = evaluate_gates(Tier.CORE, ev, DEFAULT_CONFIG, now=NOW)
    core_c9 = next(row for row in as_core.rows if row.id == "C9")
    assert core_c9.threshold["min_composite"] == CORE_QUALITY_FLOOR
    assert core_c9.passed is True


def test_derived_always_on_ablation_needs_every_supported_model_to_say_helps() -> None:
    two = dataclasses.replace(DEFAULT_CONFIG, supported_models=("m1", "m2"))

    def ablation(first: AblationVerdict, second: AblationVerdict) -> tuple[SkillAblation, ...]:
        return (SkillAblation("run-query", {"m1": first, "m2": second}),)

    helps, borderline = AblationVerdict.HELPS, AblationVerdict.BORDERLINE
    both = _evaluate(_ready(ablation=ablation(helps, helps)), two)
    assert _row(both, "C4").passed is True
    assert _row(both, "C4").threshold == {"models_helping": "all", "allowed": ["helps"]}
    one = _evaluate(_ready(ablation=ablation(helps, AblationVerdict.NONE)), two)
    assert _row(one, "C4").passed is False
    assert _row(one, "C4").observed["unsupported"] == ["run-query"]
    soft = _evaluate(_ready(ablation=ablation(helps, borderline)), two)
    assert _row(soft, "C4").passed is False
    core = evaluate_gates(Tier.CORE, _ready(ablation=ablation(helps, borderline)), two, now=NOW)
    assert next(row for row in core.rows if row.id == "C4").passed is True


def test_derived_always_on_ablation_fails_a_skill_that_hurts_on_any_model() -> None:
    hurts = (
        SkillAblation("run-query", {MODEL: AblationVerdict.HELPS, "other": AblationVerdict.HURTS}),
    )
    assert _row(_evaluate(_ready(ablation=hurts)), "C4").passed is False


def test_derived_c4_reads_the_models_of_the_configuration_not_the_echo_of_the_evidence() -> None:
    echo_only = (SkillAblation("run-query", {"echoed-model": AblationVerdict.HELPS}),)
    result = _evaluate(_ready(ablation=echo_only, supported_models=("echoed-model",)))
    assert _row(result, "C4").passed is False
    silent_echo = _evaluate(_ready(supported_models=()))
    assert _row(silent_echo, "C4").passed is True


def test_derived_always_on_ownership_needs_two_maintainers_and_a_rollback_section() -> None:
    one = _evaluate(_ready(maintainers=("@alice",)))
    assert _row(one, "C8").threshold["min_maintainers"] == MAINTAINERS
    assert _row(one, "C8").passed is False
    assert _row(_evaluate(_ready()), "C8").passed is True
    no_rollback = _evaluate(_ready(readme_has_rollback=False))
    assert _row(no_rollback, "C8").threshold["rollback_required"] is True
    assert _row(no_rollback, "C8").passed is False


def test_derived_the_gate_rows_hold_the_always_on_thresholds() -> None:
    result = _evaluate(_ready())
    assert _row(result, "A4").threshold == {
        "max_skills": MAX_SKILLS,
        "listing_budget_chars": MAX_CHARS,
    }
    assert _row(result, "C2").threshold == {"min_hash_stable_days": 14}
    assert _row(result, "A1").threshold == {"min_core_tenure_days": 56}
    assert _row(result, "A2").threshold == {"consecutive_weeks": 4, "min_composite": QUALITY_FLOOR}
    assert _row(result, "A3").threshold == {"min_share_28d": 0.25}


def test_derived_a_missing_budget_fails_the_budget_row_and_only_that_row() -> None:
    result = _evaluate(_ready(), budget=None)
    assert _failed_ids(result) == ["A4"]
    assert _row(result, "A4").observed == {"reason": "no budget input"}
    assert result.passed is False
    assert result.outcome == "fail"


def test_derived_the_budget_is_held_to_the_listing_limits_of_the_configuration() -> None:
    exactly = AlwaysOnBudget(MAX_SKILLS - 1, MAX_CHARS - 100, 1, 100)
    assert _evaluate(_ready(), budget=exactly).passed is True
    too_many = AlwaysOnBudget(MAX_SKILLS, 0, 1, 0)
    too_long = AlwaysOnBudget(1, MAX_CHARS, 1, 1)
    for budget in (too_many, too_long):
        result = _evaluate(_ready(), budget=budget)
        assert _failed_ids(result) == ["A4"]


def test_derived_the_canary_is_required_only_when_the_configuration_says_so() -> None:
    assert _row(_evaluate(_ready(canary_passed=None)), "A5").passed is True
    strict = _canary_required(DEFAULT_CONFIG)
    assert _row(_evaluate(_ready(), strict), "A5").passed is True
    assert _failed_ids(_evaluate(_ready(canary_passed=None), strict)) == ["A5"]
    assert _failed_ids(_evaluate(_ready(canary_passed=False), strict)) == ["A5"]


FAILURES: Final[dict[str, dict[str, Any]]] = {
    "C2": {"hash_first_seen_at": NOW - ONE_DAY},
    "C3": {"eval": EvalEvidence(10, 10, NOW)},
    "C4": {"ablation": ()},
    "C5": {"usage": UsageEvidence(1000, 1, 2000, 1000)},
    "C6": {"retention": RetentionEvidence(5, 5)},
    "C7": {"errors": ErrorEvidence(2000, 1000)},
    "C8": {"maintainers": ("@alice",)},
    "C9": {"lint": LintEvidence(0, 0, 0)},
    "C10": {"scan": ScanEvidence("CAUTION", True)},
    "C11": {"provenance_level": -1},
    "C12": {"lint": LintEvidence(1, 20, 20)},
    "A1": {"tier_entered_at": NOW - 10 * ONE_DAY},
    "A2": {"weekly_quality": ()},
    "A3": {"usage": UsageEvidence(1000, 50, 100_000, 1000)},
}


@pytest.mark.parametrize("row_id", sorted(FAILURES))
def test_derived_one_failing_row_fails_the_whole_evaluation(row_id: str) -> None:
    result = _evaluate(_ready(**FAILURES[row_id]))
    assert _row(result, row_id).passed is False
    assert row_id in _failed_ids(result)
    assert result.passed is False
    assert result.outcome == "fail"
    assert len(result.rows) == 16


def test_derived_every_failing_row_together_still_gives_one_fail() -> None:
    everything = {key: value for changes in FAILURES.values() for key, value in changes.items()}
    result = _evaluate(_ready(**everything), budget=None)
    assert result.passed is False
    assert result.outcome == "fail"
    assert sum(1 for row in result.rows if row.passed) < 16


def test_derived_the_c9_row_and_the_attached_quality_share_one_score() -> None:
    ev = _ready()
    result = _evaluate(ev)
    expected = compute_quality(ev, DEFAULT_CONFIG, now=NOW)
    assert result.quality == expected
    assert _row(result, "C9").observed["composite"] == expected.composite
    assert _row(result, "C9").observed["provisional"] is expected.provisional
