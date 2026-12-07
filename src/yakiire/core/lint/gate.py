"""The gate, the pass ratio and the exit code (S01 5.6). Pure functions over finished outcomes.

A finding blocks when it is not suppressed and either it is an error, or it is a warn of a rule
that names a tier (`blocking_at`) at or below the tier of the run: domain < core < always-on. An
info never blocks. A result passes the gate when none of its findings blocks.

`nonblocking_pass_ratio` is worked out per rule outcome (D-S01-24): a rule with a blocking
finding counts only toward the gate; a gate rule that passed stays out of the ratio; every other
rule that ran counts, as passed or failed, so a gate rule that fails only with findings that do not
block counts as a failed non-blocking rule. The ratio is rounded to four decimals and is 1.0 when
there is nothing to count. `--fail-on` changes only the exit code, never the gate in the report.
"""

from collections.abc import Iterable, Sequence
from typing import Final, Literal

from yakiire.core.exitcodes import group_exit_code
from yakiire.core.lint.models import (
    Finding,
    Gate,
    LintReport,
    RuleOutcome,
    RuleSpec,
    SkillResult,
    Status,
    Summary,
)
from yakiire.core.skillfmt.constants import TIER_RANK, Severity, Target, Tier

type FailOn = Literal["blocking", "error", "warn"]

FAIL_ON_VALUES: Final[tuple[FailOn, ...]] = ("blocking", "error", "warn")
RATIO_DECIMALS: Final = 4
_SEVERITY_RANK: Final[dict[Severity, int]] = {"info": 0, "warn": 1, "error": 2}


def rank(tier: Tier) -> int:
    """The position of `tier` in domain < core < always-on."""
    return TIER_RANK[tier]


def is_gate_rule(spec: RuleSpec, tier: Tier) -> bool:
    """Whether a rule can fail the gate at `tier`: an error rule always can, a warn rule from the
    tier it names, an info rule never."""
    if spec.severity == "error":
        return True
    return spec.severity == "warn" and _reaches(spec, tier)


def _reaches(spec: RuleSpec, tier: Tier) -> bool:
    return spec.blocking_at is not None and rank(tier) >= rank(spec.blocking_at)


def finding_blocks(finding: Finding, spec: RuleSpec, tier: Tier) -> bool:
    """Whether `finding`, a finding of the rule `spec`, fails the gate at `tier`."""
    if finding.suppressed:
        return False
    if finding.severity == "error":
        return True
    return finding.severity == "warn" and _reaches(spec, tier)


def outcome_status(findings: Iterable[Finding]) -> Status:
    """`fail` when one finding is not suppressed, else `pass`."""
    return "pass" if all(item.suppressed for item in findings) else "fail"


def resolve_severity(spec: RuleSpec, targets: Iterable[Target]) -> Severity:
    """The severity of the rule for a run: each selected target takes its own value from
    `severity_by_target` or else the default, and the highest of them wins."""
    levels = [spec.severity_by_target.get(target, spec.severity) for target in targets]
    return max(levels, key=_SEVERITY_RANK.__getitem__, default=spec.severity)


def summarise(outcomes: Sequence[RuleOutcome], tier: Tier) -> Summary:
    """The counts, the gate and the pass ratio of one result."""
    kept = [item for item in outcomes if item.status in ("pass", "fail")]
    findings = [(item.spec, found) for item in outcomes for found in item.findings]
    blocking = sum(finding_blocks(found, spec, tier) for spec, found in findings)
    counted = [item for item in kept if _counts_in_ratio(item, tier)]
    passed = sum(item.status == "pass" for item in counted)
    return Summary(
        errors=_unsuppressed(findings, "error"),
        warnings=_unsuppressed(findings, "warn"),
        infos=_unsuppressed(findings, "info"),
        blocking=blocking,
        suppressed=sum(found.suppressed for _, found in findings),
        gate=_gate(blocking),
        rules_applicable=len(kept),
        rules_passed=sum(item.status == "pass" for item in kept),
        nonblocking_applicable=len(counted),
        nonblocking_passed=passed,
        nonblocking_pass_ratio=round(passed / len(counted), RATIO_DECIMALS) if counted else 1.0,
    )


def _gate(blocking: int) -> Gate:
    return "fail" if blocking else "pass"


def _unsuppressed(findings: Sequence[tuple[RuleSpec, Finding]], severity: Severity) -> int:
    return sum(found.severity == severity and not found.suppressed for _, found in findings)


def _counts_in_ratio(outcome: RuleOutcome, tier: Tier) -> bool:
    if any(finding_blocks(found, outcome.spec, tier) for found in outcome.findings):
        return False
    return not (is_gate_rule(outcome.spec, tier) and outcome.status == "pass")


def exit_code(report: LintReport, fail_on: FailOn) -> int:
    """0 clean, 1 a skill failed (per `fail_on`), 3 the coverage is partial; 1 beats 3.

    `blocking` fails on the gate of any result; `error` on any unsuppressed error finding; `warn`
    on any unsuppressed error or warn finding.
    """
    if fail_on not in FAIL_ON_VALUES:
        raise ValueError(f"fail_on must be one of {FAIL_ON_VALUES}, got {fail_on!r}")
    failed = any(_fails(result, fail_on) for result in report.skills)
    partial = report.coverage == "partial" or bool(report.internal_errors)
    return int(group_exit_code(negative=failed, partial=partial))


def _fails(result: SkillResult, fail_on: FailOn) -> bool:
    if fail_on == "blocking":
        return result.summary.gate == "fail"
    bad: tuple[Severity, ...] = ("error",) if fail_on == "error" else ("error", "warn")
    return any(item.severity in bad and not item.suppressed for item in result.findings)
