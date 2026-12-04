"""SK-CFG-001: every `yakiire:ignore` comment follows the grammar (S01 4.2, D-S01-12).

A suppression comment is `<!-- yakiire:ignore SK-XXX-000 reason="3 to 200 characters" -->`. A line
of the body that holds the marker `yakiire:ignore`, outside fenced code and inline code, without
being such a comment is malformed: it suppresses nothing, so the rule warns once for each marker, at
the marker. Which markers are malformed is decided by `lint.suppress.find_ignores`, the reader that
also applies the comments, so the rule and the suppression can never disagree. A well-formed comment
that names a rule that does not exist or cannot be suppressed is inert, and the rule says nothing
about it.
"""

from collections.abc import Iterable
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.bounded import capped
from yakiire.core.lint.rules.common import finding, skill_rule
from yakiire.core.lint.rules.fields import skill_file


def cfg_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-CFG-001: no `yakiire:ignore` marker of the body is malformed."""
    # `suppress` imports `rules.common`, which loads this package: importing it at the top of this
    # module would fail whenever `suppress` is the first module of the engine to be loaded.
    from yakiire.core.lint.suppress import find_ignores

    parsed = facts.parsed
    if parsed.body is None or parsed.body_first_line is None:
        # the body could not be located
        raise RuleSkipped
    _, malformed = find_ignores(parsed.body, parsed.body_first_line)
    return capped(
        finding(
            "SK-CFG-001",
            "warn",
            "the yakiire:ignore comment is malformed, so it suppresses nothing",
            file=skill_file(parsed),
            line=marker.line,
            col=marker.col,
            hint='write <!-- yakiire:ignore SK-WF-002 reason="3 to 200 characters" -->',
            data={"reason": "bad_ignore_comment"},
        )
        for marker in malformed
    )


RULES: Final[tuple[Rule, ...]] = (skill_rule("SK-CFG-001", cfg_001, needs="body"),)
