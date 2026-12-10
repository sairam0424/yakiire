"""SK-LAY-001, SK-LAY-002 and SK-LAY-003: the layout of a skill folder (S01 5.4).

SK-LAY-001 (the skill file is named `SKILL.md` and is a plain file, or a link that ends inside the
folder) and SK-LAY-002 (the file is strict UTF-8 without a NUL byte and within the size caps) report
what the parser found while it listed the folder and read the file, word for word: the parser
already decided it, by the names the folder lists and through `core.safeio`, so the rules and the
parser can never disagree. SK-LAY-003 reads the folder listing of the skill: a link that leads
outside the folder is a warning (it blocks from tier core), a link to nothing and a link loop are
errors. A listing that was cut at the entry cap is not the whole folder, so the rule is skipped.
"""

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.common import finding, skill_rule
from yakiire.core.lint.rules.fields import diagnostic_findings, shown
from yakiire.core.skillfmt.constants import Severity
from yakiire.core.skillfmt.tree import LinkStatus, TreeLink

# Link status -> severity, message ({name} is the shown link) and hint; an `inside` link is fine.
_LINK_PROBLEMS: Final[Mapping[LinkStatus, tuple[Severity, str, str]]] = MappingProxyType(
    {
        "escapes_root": (
            "warn",
            "the link {name} leads outside the skill folder",
            "copy the file into the skill folder instead of linking to it",
        ),
        "dangling": (
            "error",
            "the link {name} points to nothing",
            "remove the link, or restore the file it points to",
        ),
        "loop": (
            "error",
            "the link {name} is part of a loop of links",
            "remove the link",
        ),
    }
)


def lay_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-LAY-001: the skill file is `SKILL.md`, a plain file, inside the folder."""
    return diagnostic_findings(facts.parsed, "SK-LAY-001")


def lay_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-LAY-002: the skill file is readable UTF-8 within the size caps."""
    return diagnostic_findings(facts.parsed, "SK-LAY-002")


def lay_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-LAY-003: every link of the folder ends inside it."""
    if facts.tree.truncated:
        # the folder listing was cut at the entry cap
        raise RuleSkipped
    return tuple(
        _link_finding(link, problem)
        for link in facts.tree.symlinks
        if (problem := _LINK_PROBLEMS.get(link.status)) is not None
    )


def _link_finding(link: TreeLink, problem: tuple[Severity, str, str]) -> Finding:
    severity, message, hint = problem
    return finding(
        "SK-LAY-003",
        severity,
        message.format(name=shown(link.rel)),
        file=link.rel,
        hint=hint,
        data={"reason": link.status, "target": shown(link.target)},
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-LAY-001", lay_001),
    skill_rule("SK-LAY-002", lay_002),
    skill_rule("SK-LAY-003", lay_003),
)
