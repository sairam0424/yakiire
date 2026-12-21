"""MK-007 skill-lint (S02 section 5.1, OD-W2-27 B): each skill is linted at its own plugin's tier.

For every skill of every selected plugin the check asks the inspector port for the lint counts of
the skill folder at the tier of the plugin that owns the skill (never at one tier chosen for the
whole run), and reports one finding for each count:

- one `error` for each blocking failure, `skill-lint: blocking finding k of N in <qualified> at
  tier T`, k running from 1 to N;
- one `warn` for each warning, `skill-lint: warning k of N in <qualified> at tier T`.

The port gives counts only, so the per-failure form is the one that pins `market-min` to exactly
three MK-007 errors (`review-pr` at always-on) and three warnings (`run-query` at domain).

PROPOSAL where the unit text is silent: at most `MAX_FINDINGS_PER_SKILL` findings of each severity
per skill, and the message still says `of N` with the true count, so a huge count cannot flood a
report and the cut is visible. A warning count is capped like the blocking count.

This module is pure: the lint itself runs behind the `SkillInspector` port, whose calls the engine
serialises, and nothing is read from disk here.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.checks.issues import plugin_label
from yakiire.market.ci_model import CheckContext
from yakiire.market.models import PluginRecord, SkillRecord
from yakiire.market.ports import LintCounts
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["CHECK_ID", "MAX_FINDINGS_PER_SKILL", "SkillLintCheck"]

CHECK_ID: Final = "MK-007"
MAX_FINDINGS_PER_SKILL: Final = 20
_BLOCKING_FIX: Final = (
    "Fix the blocking lint failures of this skill; its plugin's own tier sets the bar."
)
_WARNING_FIX: Final = "Resolve the lint warning, or accept it: a warning never fails the run."


def _numbered(
    record: PluginRecord,
    skill: SkillRecord,
    *,
    count: int,
    noun: str,
    severity: Severity,
    fix: str,
) -> tuple[CheckFinding, ...]:
    total = max(count, 0)
    return tuple(
        finding(
            CHECK_ID,
            severity,
            f"skill-lint: {noun} {number} of {total} in {skill.qualified} at tier {record.tier}",
            plugin=plugin_label(record),
            path=skill.path,
            fix=fix,
        )
        for number in range(1, min(total, MAX_FINDINGS_PER_SKILL) + 1)
    )


def _skill_findings(
    record: PluginRecord, skill: SkillRecord, counts: LintCounts
) -> tuple[CheckFinding, ...]:
    return (
        *_numbered(
            record,
            skill,
            count=counts.blocking_failures,
            noun="blocking finding",
            severity=Severity.ERROR,
            fix=_BLOCKING_FIX,
        ),
        *_numbered(
            record,
            skill,
            count=counts.warnings,
            noun="warning",
            severity=Severity.WARN,
            fix=_WARNING_FIX,
        ),
    )


class SkillLintCheck:
    """MK-007: a blocking lint failure is an error and a warning is a warn, at the plugin's tier."""

    id = CHECK_ID
    name = "skill-lint"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            for skill in record.skills:
                counts = ctx.ports.inspector.lint(ctx.root / skill.path, record.tier)
                found.extend(_skill_findings(record, skill, counts))
        return tuple(found)
