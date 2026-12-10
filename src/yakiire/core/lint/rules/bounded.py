"""What a rule may do with a hostile skill: stop, skip, and read through the shared budget
(S01 7, D-S01-13).

A rule that finds without end would build a list as long as the file before the runner cuts it at
`MAX_FINDINGS_PER_SKILL`, so `capped` takes at most one finding more than the cap and stops asking:
one more is all the runner needs to see that the cap was reached. A rule that reads the folder gives
no verdict when the folder was not listed whole (the entry cap cut the walk) or when the budget has
refused a file (`whole_folder`, called before the reads and after them): a rule that passed
because it could not look would be worse than one that says it did not run. `read_optional` reads
one file below the skill folder as text, charged to the budget the stages spent from.
"""

from collections.abc import Iterable
from itertools import islice
from pathlib import Path

from yakiire.core.lint.models import Finding, RuleSkipped, SkillFacts
from yakiire.core.skillfmt.constants import MAX_FINDINGS_PER_SKILL
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.core.skillfmt.tree import read_text


def capped(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """The findings in order, at most `MAX_FINDINGS_PER_SKILL` and one more."""
    return tuple(islice(findings, MAX_FINDINGS_PER_SKILL + 1))


def located_body(parsed: ParsedSkill) -> tuple[str, int]:
    """The body of the skill and the number of its first line; RuleSkipped when the body could not
    be located (the engine skips a rule that needs one before it runs, so this is for a caller that
    is not the engine)."""
    match (parsed.body, parsed.body_first_line):
        case (str() as body, int() as first_line):
            return body, first_line
    # no closing delimiter, so no body
    raise RuleSkipped


def located_folder(parsed: ParsedSkill) -> tuple[Path, str, int]:
    """The folder of the skill, its body and the number of the first line of the body; RuleSkipped
    when the skill has no folder to look in or no body to read."""
    root = parsed.root
    if root is None:
        # a skill made from text has no folder
        raise RuleSkipped
    body, first_line = located_body(parsed)
    return root, body, first_line


def whole_folder(facts: SkillFacts) -> None:
    """Raise RuleSkipped when the folder is not known whole: its listing was cut at the entry cap,
    or the read budget refused a file."""
    if facts.tree.truncated or facts.budget.exhausted:
        # the rule cannot look at everything it would have to look at
        raise RuleSkipped


def read_optional(facts: SkillFacts, rel: str) -> str | None:
    """The text of the file `rel` below the skill folder, or None when it is not readable text, a
    link, too large for what is left of the budget, or the skill has no folder.

    Raises SkillIOError when the operating system refuses the read.
    """
    root = facts.parsed.root
    if root is None:
        return None
    return read_text(root, rel, budget=facts.budget)
