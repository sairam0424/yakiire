"""SK-BODY-001 to SK-BODY-004: the size of the skill file, the body and the always-loaded listing
(S01 5.4, D-S01-6 and D-S01-8).

BODY-001 counts the lines of the whole file and 500 fails (D-S01-6); BODY-002 counts the estimated
tokens of the body (the stage-2 number of the report, so the two never differ); BODY-003 wants one
line that is not blank; BODY-004 looks at the stage-1 listing that Claude Code loads in every
session, in effective tokens (0 for a skill that turns model invocation off): over 100 is an info,
over 150 a warning that blocks at tier always-on (D-S01-8). A fault of the whole file or of the body
sits at line 1, column 1 (a comment anywhere in the body can suppress it); BODY-004 sits at the
`description` key.
"""

from collections.abc import Iterable
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.common import skill_rule
from yakiire.core.lint.rules.fields import file_finding, key_finding, skill_file
from yakiire.core.skillfmt.constants import (
    MAX_BODY_TOKENS,
    MAX_SKILL_LINES_EXCLUSIVE,
    STAGE1_TARGET_TOKENS,
    STAGE1_WARN_TOKENS,
    Severity,
)
from yakiire.core.skillfmt.tokens import count_lines


def body_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-BODY-001: the skill file has fewer than 500 lines (500 fails)."""
    parsed = facts.parsed
    lines = count_lines(parsed.text)
    if lines < MAX_SKILL_LINES_EXCLUSIVE:
        return ()
    return (
        file_finding(
            parsed,
            "SK-BODY-001",
            "warn",
            f"{skill_file(parsed)} has {lines:,} lines; "
            f"it must have fewer than {MAX_SKILL_LINES_EXCLUSIVE}",
            "too_many_lines",
            hint="move detail into files under references/ and link them from the body",
            extra={"lines": lines, "limit": MAX_SKILL_LINES_EXCLUSIVE},
        ),
    )


def body_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-BODY-002: the body is at most 5,000 tokens."""
    stage2 = facts.stages.stage2
    if stage2 is None:
        # the body could not be located
        raise RuleSkipped
    if stage2.body_tokens <= MAX_BODY_TOKENS:
        return ()
    return (
        file_finding(
            facts.parsed,
            "SK-BODY-002",
            "warn",
            f"the body is about {stage2.body_tokens:,} tokens; the limit is {MAX_BODY_TOKENS:,}",
            "too_many_tokens",
            hint="cut repeated text and move reference material into references/",
            extra={"tokens": stage2.body_tokens, "limit": MAX_BODY_TOKENS},
        ),
    )


def body_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-BODY-003: the body has a line that is not blank."""
    body = facts.parsed.body
    if body is None:
        # the body could not be located
        raise RuleSkipped
    if body.strip():
        return ()
    return (
        file_finding(
            facts.parsed,
            "SK-BODY-003",
            "warn",
            "the body is empty",
            "empty_body",
            hint="write the steps of the procedure under the frontmatter",
        ),
    )


def body_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-BODY-004: the always-loaded listing is at most 100 tokens (info) and 150 (warn)."""
    stage1 = facts.stages.stage1
    if stage1 is None:
        # the listing could not be formed
        raise RuleSkipped
    tokens = stage1.effective_tokens
    if tokens > STAGE1_WARN_TOKENS:
        return (_listing_finding(facts, "warn", tokens, "stage1_over_limit", STAGE1_WARN_TOKENS),)
    if tokens > STAGE1_TARGET_TOKENS:
        return (
            _listing_finding(facts, "info", tokens, "stage1_over_target", STAGE1_TARGET_TOKENS),
        )
    return ()


def _listing_finding(
    facts: SkillFacts, severity: Severity, tokens: int, reason: str, limit: int
) -> Finding:
    word = "limit" if severity == "warn" else "target"
    return key_finding(
        facts.parsed,
        "description",
        "SK-BODY-004",
        severity,
        f"the name and description take about {tokens:,} tokens in every session; "
        f"the {word} is {limit}",
        reason,
        hint="shorten the description and when_to_use",
        extra={"tokens": tokens, "limit": limit},
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-BODY-001", body_001, needs="text"),
    skill_rule("SK-BODY-002", body_002, needs="body"),
    skill_rule("SK-BODY-003", body_003, needs="body"),
    skill_rule("SK-BODY-004", body_004, needs="fm"),
)
