"""The gate, the pass ratio and the exit code (S01 5.6): pure functions, no engine.

`is_gate_rule` is static (the rule's default severity and tier); a finding blocks by its own
severity, so the ratio is worked out per rule outcome (D-S01-24): a rule with a blocking finding
counts only toward the gate, a gate rule whose findings are all non-blocking counts as a failed
non-blocking rule, a gate rule that passed stays out of the ratio. The six scenarios are the
reference oracle of the spec on a registry of fake rules A to F:

    A error pass | B warn pass | C warn fail, blocks at core | D info pass
    E error rule failing with a warn finding (like SK-FM-006 `bad_enum`)
    F warn rule failing with an error finding (like SK-REF-004)

    {A B C D} domain 0.6667, core 1.0 | {A B C D E} domain 0.5, core 0.6667
    {A B C D F} domain 0.6667, core 1.0
"""

import dataclasses
from collections.abc import Sequence
from typing import Any, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.core.lint.helpers import finding, spec
from yakiire.core.lint.gate import (
    exit_code,
    finding_blocks,
    is_gate_rule,
    outcome_status,
    rank,
    resolve_severity,
    summarise,
)
from yakiire.core.lint.models import (
    Finding,
    InternalError,
    LintReport,
    RuleOutcome,
    RuleSpec,
    SkillResult,
    Summary,
)
from yakiire.core.skillfmt.constants import Severity, Target, Tier

TIERS: tuple[Tier, ...] = ("domain", "core", "always-on")
SEVERITY_CHOICES: tuple[Severity, ...] = ("error", "warn", "info")


def _outcome(rule_spec: RuleSpec, *findings: Finding) -> RuleOutcome:
    return RuleOutcome(rule_spec, outcome_status(findings), findings)


def _scenario(*extra: str) -> tuple[RuleOutcome, ...]:
    a = spec("SK-TST-001", "error")
    b = spec("SK-TST-002", "warn")
    c = spec("SK-TST-003", "warn", "core")
    d = spec("SK-TST-004", "info")
    outcomes = [
        _outcome(a),
        _outcome(b),
        _outcome(c, finding("SK-TST-003", "warn")),
        _outcome(d),
    ]
    if "E" in extra:
        outcomes.append(_outcome(spec("SK-TST-005", "error"), finding("SK-TST-005", "warn")))
    if "F" in extra:
        outcomes.append(_outcome(spec("SK-TST-006", "warn"), finding("SK-TST-006", "error")))
    return tuple(outcomes)


# --- the tiers and the rules that gate --------------------------------------------------------


def test_the_tiers_rank_domain_core_always_on() -> None:
    assert [rank(tier) for tier in TIERS] == [0, 1, 2]


@pytest.mark.parametrize("tier", TIERS)
def test_an_error_rule_is_a_gate_rule_at_every_tier(tier: Tier) -> None:
    assert is_gate_rule(spec("SK-TST-001", "error"), tier)


@pytest.mark.parametrize(
    "blocking_at, expected",
    [
        (None, (False, False, False)),
        ("core", (False, True, True)),
        ("always-on", (False, False, True)),
    ],
)
def test_a_warn_rule_gates_from_its_blocking_tier_upward(
    blocking_at: Tier | None, expected: tuple[bool, bool, bool]
) -> None:
    rule_spec = spec("SK-TST-001", "warn", blocking_at)
    assert tuple(is_gate_rule(rule_spec, tier) for tier in TIERS) == expected


@pytest.mark.parametrize("tier", TIERS)
def test_an_info_rule_never_gates(tier: Tier) -> None:
    assert not is_gate_rule(spec("SK-TST-001", "info"), tier)


# --- what blocks ------------------------------------------------------------------------------


@pytest.mark.parametrize("tier", TIERS)
def test_an_error_finding_blocks_at_every_tier_whatever_its_rule(tier: Tier) -> None:
    for rule_spec in (spec("SK-TST-001", "error"), spec("SK-TST-002", "warn")):
        assert finding_blocks(finding(rule_spec.id, "error"), rule_spec, tier)


def test_a_warn_finding_blocks_from_the_tier_its_rule_names() -> None:
    at_core = spec("SK-TST-001", "warn", "core")
    at_always = spec("SK-TST-002", "warn", "always-on")
    never = spec("SK-TST-003", "warn")
    assert [finding_blocks(finding("SK-TST-001"), at_core, tier) for tier in TIERS] == [
        False,
        True,
        True,
    ]
    assert [finding_blocks(finding("SK-TST-002"), at_always, tier) for tier in TIERS] == [
        False,
        False,
        True,
    ]
    assert [finding_blocks(finding("SK-TST-003"), never, tier) for tier in TIERS] == [
        False,
        False,
        False,
    ]


@pytest.mark.parametrize("tier", TIERS)
def test_a_warn_finding_of_an_error_rule_does_not_block(tier: Tier) -> None:
    assert not finding_blocks(finding("SK-TST-001", "warn"), spec("SK-TST-001", "error"), tier)


@pytest.mark.parametrize("tier", TIERS)
def test_an_info_finding_never_blocks(tier: Tier) -> None:
    rule_spec = spec("SK-TST-001", "warn", "core")
    assert not finding_blocks(finding("SK-TST-001", "info"), rule_spec, tier)


@pytest.mark.parametrize("severity", ["error", "warn"])
@pytest.mark.parametrize("tier", TIERS)
def test_a_suppressed_finding_never_blocks(severity: Severity, tier: Tier) -> None:
    rule_spec = spec("SK-TST-001", "warn", "core")
    suppressed = dataclasses.replace(finding("SK-TST-001", severity), suppressed=True)
    assert not finding_blocks(suppressed, rule_spec, tier)


def test_the_status_of_a_rule_is_fail_when_one_finding_is_not_suppressed() -> None:
    plain = finding("SK-TST-001")
    muted = dataclasses.replace(finding("SK-TST-001"), suppressed=True)
    assert outcome_status(()) == "pass"
    assert outcome_status((muted,)) == "pass"
    assert outcome_status((muted, plain)) == "fail"
    assert outcome_status((plain,)) == "fail"
    assert outcome_status((finding("SK-TST-001", "info"),)) == "fail"


# --- the six scenarios ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra, tier, gate, applicable, passed, ratio",
    [
        ((), "domain", "pass", 3, 2, 0.6667),
        ((), "core", "fail", 2, 2, 1.0),
        (("E",), "domain", "pass", 4, 2, 0.5),
        (("E",), "core", "fail", 3, 2, 0.6667),
        (("F",), "domain", "fail", 3, 2, 0.6667),
        (("F",), "core", "fail", 2, 2, 1.0),
    ],
)
def test_the_six_scenarios_of_the_reference_oracle(
    extra: tuple[str, ...],
    tier: Tier,
    gate: str,
    applicable: int,
    passed: int,
    ratio: float,
) -> None:
    summary = summarise(_scenario(*extra), tier)
    assert summary.gate == gate
    assert summary.rules_applicable == 4 + len(extra)
    assert summary.nonblocking_applicable == applicable
    assert summary.nonblocking_passed == passed
    assert summary.nonblocking_pass_ratio == ratio


def test_the_base_scenario_at_domain_passes_two_of_the_four_rules() -> None:
    summary = summarise(_scenario(), "domain")
    assert (summary.rules_applicable, summary.rules_passed) == (4, 3)
    assert (summary.errors, summary.warnings, summary.infos) == (0, 1, 0)
    assert (summary.blocking, summary.suppressed) == (0, 0)


def test_the_base_scenario_at_core_has_one_blocking_finding() -> None:
    summary = summarise(_scenario(), "core")
    assert (summary.blocking, summary.gate) == (1, "fail")
    assert (summary.warnings, summary.rules_passed) == (1, 3)


def test_the_error_finding_of_a_warn_rule_is_one_blocking_finding_at_every_tier() -> None:
    outcomes = _scenario("F")
    assert [summarise(outcomes, tier).blocking for tier in TIERS] == [1, 2, 2]


# --- counts -----------------------------------------------------------------------------------


def test_the_counts_leave_out_suppressed_findings_and_count_them_apart() -> None:
    rule_spec = spec("SK-TST-001", "warn", "core")
    findings = (
        finding("SK-TST-001", "warn"),
        dataclasses.replace(finding("SK-TST-001", "warn"), suppressed=True),
        finding("SK-TST-001", "info"),
        dataclasses.replace(finding("SK-TST-001", "info"), suppressed=True),
        finding("SK-TST-001", "error"),
        dataclasses.replace(finding("SK-TST-001", "error"), suppressed=True),
    )
    summary = summarise((_outcome(rule_spec, *findings),), "core")
    assert (summary.errors, summary.warnings, summary.infos) == (1, 1, 1)
    assert summary.suppressed == 3
    assert summary.blocking == 2
    assert summary.gate == "fail"


def test_a_gate_rule_whose_findings_are_all_suppressed_passes_and_the_gate_stays_open() -> None:
    rule_spec = spec("SK-TST-001", "warn", "core")
    muted = dataclasses.replace(finding("SK-TST-001"), suppressed=True)
    outcome = RuleOutcome(rule_spec, outcome_status((muted,)), (muted,))
    summary = summarise((outcome,), "core")
    assert (summary.rules_applicable, summary.rules_passed) == (1, 1)
    assert (summary.suppressed, summary.blocking, summary.gate) == (1, 0, "pass")
    # a passing gate rule is not in the non-blocking ratio
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (0, 0)


def test_a_non_gate_rule_whose_findings_are_all_suppressed_counts_as_passed_in_the_ratio() -> None:
    rule_spec = spec("SK-TST-001", "warn")
    muted = dataclasses.replace(finding("SK-TST-001"), suppressed=True)
    outcome = RuleOutcome(rule_spec, outcome_status((muted,)), (muted,))
    summary = summarise((outcome,), "domain")
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (1, 1)
    assert summary.nonblocking_pass_ratio == 1.0


def test_a_rule_that_is_not_applicable_or_was_skipped_is_not_counted() -> None:
    rule_spec = spec("SK-TST-001", "warn")
    outcomes = (
        RuleOutcome(rule_spec, "n/a", ()),
        RuleOutcome(spec("SK-TST-002", "warn"), "skipped", ()),
        RuleOutcome(spec("SK-TST-003", "warn"), "pass", ()),
        RuleOutcome(spec("SK-TST-004", "warn"), "fail", (finding("SK-TST-004"),)),
    )
    summary = summarise(outcomes, "domain")
    assert (summary.rules_applicable, summary.rules_passed) == (2, 1)
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (2, 1)
    assert summary.nonblocking_pass_ratio == 0.5


def test_with_nothing_to_count_the_ratio_is_one() -> None:
    assert summarise((), "domain").nonblocking_pass_ratio == 1.0
    only_gate = (_outcome(spec("SK-TST-001", "error")),)
    summary = summarise(only_gate, "domain")
    assert (summary.nonblocking_applicable, summary.nonblocking_passed) == (0, 0)
    assert summary.nonblocking_pass_ratio == 1.0
    assert (summary.rules_applicable, summary.rules_passed, summary.gate) == (1, 1, "pass")


@pytest.mark.parametrize(
    "passed, total, expected",
    [(1, 3, 0.3333), (2, 3, 0.6667), (1, 7, 0.1429), (5, 6, 0.8333), (0, 4, 0.0), (23, 26, 0.8846)],
)
def test_the_ratio_is_rounded_to_four_decimals(passed: int, total: int, expected: float) -> None:
    rule_spec = spec("SK-TST-001", "info")
    outcomes = tuple(
        _outcome(rule_spec)
        if index < passed
        else _outcome(rule_spec, finding("SK-TST-001", "info"))
        for index in range(total)
    )
    assert summarise(outcomes, "domain").nonblocking_pass_ratio == expected


# --- properties -------------------------------------------------------------------------------


@st.composite
def _outcomes(draw: st.DrawFn) -> tuple[RuleOutcome, ...]:
    outcomes: list[RuleOutcome] = []
    for index in range(draw(st.integers(min_value=0, max_value=8))):
        severity: Severity = draw(st.sampled_from(("error", "warn", "info")))
        blocking_at: Tier | None = draw(st.sampled_from((None, "core", "always-on")))
        rule_spec = spec(f"SK-TST-{index + 1:03d}", severity, blocking_at)
        kind = draw(st.sampled_from(("run", "run", "run", "n/a", "skipped")))
        if kind != "run":
            outcomes.append(RuleOutcome(rule_spec, "n/a" if kind == "n/a" else "skipped", ()))
            continue
        kinds = draw(
            st.lists(st.tuples(st.sampled_from(SEVERITY_CHOICES), st.booleans()), max_size=4)
        )
        findings = tuple(
            dataclasses.replace(finding(rule_spec.id, sev), suppressed=muted)
            for sev, muted in kinds
        )
        outcomes.append(_outcome(rule_spec, *findings))
    return tuple(outcomes)


@settings(max_examples=100, deadline=None)
@given(outcomes=_outcomes(), tier=st.sampled_from(TIERS))
def test_p8_the_ratio_is_in_zero_one_and_the_counts_are_consistent(
    outcomes: Sequence[RuleOutcome], tier: Tier
) -> None:
    summary = summarise(outcomes, tier)
    assert 0.0 <= summary.nonblocking_pass_ratio <= 1.0
    assert summary.nonblocking_passed <= summary.nonblocking_applicable <= summary.rules_applicable
    assert summary.rules_passed <= summary.rules_applicable
    assert (summary.gate == "fail") == (summary.blocking > 0)
    if summary.nonblocking_applicable == 0:
        assert summary.nonblocking_pass_ratio == 1.0
    else:
        expected = round(summary.nonblocking_passed / summary.nonblocking_applicable, 4)
        assert summary.nonblocking_pass_ratio == expected


@settings(max_examples=100, deadline=None)
@given(outcomes=_outcomes())
def test_p6_a_higher_tier_blocks_everything_a_lower_tier_blocks(
    outcomes: Sequence[RuleOutcome],
) -> None:
    for lower, higher in zip(TIERS, TIERS[1:], strict=False):
        before = _blocking_pairs(outcomes, lower)
        assert before <= _blocking_pairs(outcomes, higher)


def _blocking_pairs(outcomes: Sequence[RuleOutcome], tier: Tier) -> set[tuple[str, int]]:
    return {
        (outcome.spec.id, index)
        for outcome in outcomes
        for index, item in enumerate(outcome.findings)
        if finding_blocks(item, outcome.spec, tier)
    }


# --- the exit code ----------------------------------------------------------------------------


def _result(path: str, outcomes: Sequence[RuleOutcome], tier: Tier) -> SkillResult:
    findings = tuple(item for outcome in outcomes for item in outcome.findings)
    return SkillResult(
        path=path,
        scope="skill",
        name=path,
        skill_sha256=None,
        aliases=(),
        stages=None,
        outcomes=tuple(outcomes),
        findings=findings,
        summary=summarise(outcomes, tier),
    )


def _report(*results: SkillResult, tier: Tier = "domain", coverage: str = "complete") -> LintReport:
    return LintReport(
        tier=tier,
        targets=("claude-code", "agent-skills"),
        generated_at="2026-11-26T10:00:00Z",
        coverage="partial" if coverage == "partial" else "complete",
        skills=results,
        internal_errors=(),
    )


def _clean(tier: Tier = "domain") -> SkillResult:
    return _result("clean", (_outcome(spec("SK-TST-001", "error")),), tier)


def test_a_clean_report_exits_0() -> None:
    assert exit_code(_report(_clean()), "blocking") == 0


def test_a_failed_gate_exits_1() -> None:
    failing = _result(
        "bad", (_outcome(spec("SK-TST-001", "error"), finding("SK-TST-001", "error")),), "domain"
    )
    assert exit_code(_report(_clean(), failing), "blocking") == 1


def test_partial_coverage_exits_3_when_the_gate_passes() -> None:
    assert exit_code(_report(_clean(), coverage="partial"), "blocking") == 3


def test_a_failed_gate_beats_partial_coverage() -> None:
    failing = _result(
        "bad", (_outcome(spec("SK-TST-001", "error"), finding("SK-TST-001", "error")),), "domain"
    )
    assert exit_code(_report(failing, coverage="partial"), "blocking") == 1


def _with_internal_error(report: LintReport) -> LintReport:
    """The same report with one rule that raised, and the coverage left as it was."""
    error = InternalError("SK-TST-001", "SKILL.md", "RuntimeError: boom")
    return dataclasses.replace(report, internal_errors=(error,))


def test_an_internal_error_alone_exits_3_even_where_the_coverage_reads_complete() -> None:
    report = _with_internal_error(_report(_clean(), coverage="complete"))
    assert report.coverage == "complete"
    assert exit_code(report, "blocking") == 3


def test_a_failed_gate_beats_an_internal_error() -> None:
    failing = _result(
        "bad", (_outcome(spec("SK-TST-001", "error"), finding("SK-TST-001", "error")),), "domain"
    )
    assert exit_code(_with_internal_error(_report(failing)), "blocking") == 1


def test_an_empty_report_exits_0() -> None:
    assert exit_code(_report(), "blocking") == 0
    assert exit_code(_report(), "warn") == 0


def test_fail_on_error_ignores_a_blocking_warn_and_still_fails_on_an_error() -> None:
    blocking_warn = _result(
        "w", (_outcome(spec("SK-TST-001", "warn", "core"), finding("SK-TST-001", "warn")),), "core"
    )
    assert blocking_warn.summary.gate == "fail"
    assert exit_code(_report(blocking_warn, tier="core"), "blocking") == 1
    assert exit_code(_report(blocking_warn, tier="core"), "error") == 0
    failing = _result(
        "e", (_outcome(spec("SK-TST-002", "error"), finding("SK-TST-002", "error")),), "core"
    )
    assert exit_code(_report(failing, tier="core"), "error") == 1


def test_fail_on_warn_fails_on_any_unsuppressed_warn_even_where_the_gate_passes() -> None:
    quiet_warn = _result(
        "w", (_outcome(spec("SK-TST-001", "warn"), finding("SK-TST-001", "warn")),), "domain"
    )
    assert quiet_warn.summary.gate == "pass"
    assert exit_code(_report(quiet_warn), "blocking") == 0
    assert exit_code(_report(quiet_warn), "error") == 0
    assert exit_code(_report(quiet_warn), "warn") == 1


def test_fail_on_warn_does_not_count_an_info_or_a_suppressed_warn() -> None:
    muted = dataclasses.replace(finding("SK-TST-001", "warn"), suppressed=True)
    info = finding("SK-TST-002", "info")
    result = _result(
        "w",
        (
            RuleOutcome(spec("SK-TST-001", "warn"), "pass", (muted,)),
            _outcome(spec("SK-TST-002", "info"), info),
        ),
        "domain",
    )
    assert exit_code(_report(result), "warn") == 0


def test_fail_on_never_changes_the_gate_in_the_report() -> None:
    quiet_warn = _result(
        "w", (_outcome(spec("SK-TST-001", "warn"), finding("SK-TST-001", "warn")),), "domain"
    )
    report = _report(quiet_warn)
    exit_code(report, "warn")
    assert report.skills[0].summary.gate == "pass"
    assert report.totals.gate_failed == 0


def test_an_unknown_fail_on_value_is_refused() -> None:
    with pytest.raises(ValueError, match="fail_on"):
        exit_code(_report(_clean()), cast(Any, "info"))


def test_an_unknown_fail_on_value_is_refused_with_the_valid_ones_named() -> None:
    with pytest.raises(ValueError) as error:
        exit_code(_report(_clean()), cast(Any, "info"))
    assert str(error.value) == "fail_on must be one of ('blocking', 'error', 'warn'), got 'info'"


def test_the_summary_is_the_value_the_report_prints() -> None:
    summary = summarise(_scenario(), "domain")
    assert isinstance(summary, Summary)
    assert list(summary.to_dict())[:5] == ["errors", "warnings", "infos", "blocking", "suppressed"]


# --- severity by target -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "targets, expected",
    [
        (("claude-code", "agent-skills"), "warn"),
        (("claude-ai",), "error"),
        (("claude-code", "claude-ai"), "error"),
        (("codex",), "info"),
        (("claude-code", "codex"), "warn"),
        (("codex", "gemini"), "warn"),
        (("claude-ai", "codex"), "error"),
    ],
)
def test_the_severity_of_a_rule_is_the_highest_over_the_selected_targets(
    targets: tuple[Target, ...], expected: str
) -> None:
    rule_spec = spec("SK-TST-001", "warn", by_target={"claude-ai": "error", "codex": "info"})
    assert resolve_severity(rule_spec, targets) == expected


@pytest.mark.parametrize("default", ["error", "warn", "info"])
def test_a_rule_with_no_override_keeps_its_default_severity_for_any_targets(
    default: Severity,
) -> None:
    rule_spec = spec("SK-TST-001", default)
    assert resolve_severity(rule_spec, ("claude-code", "claude-ai")) == default


@pytest.mark.parametrize("default", ["error", "warn", "info"])
def test_a_rule_keeps_its_default_severity_when_no_target_is_selected(default: Severity) -> None:
    assert resolve_severity(spec("SK-TST-001", default), ()) == default
