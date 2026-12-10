"""The checks of rule batch 2 called directly, the way a caller other than the engine calls them.

The engine never runs a rule whose input is missing (`needs`), but a check is a plain function and
says so itself: a rule that reads the body gives no verdict for a skill whose frontmatter is never
closed, and a rule that looks in the folder gives none for a skill made from text alone.
"""

from collections.abc import Callable, Iterable
from pathlib import Path

import pytest

from tests.core.lint.folders import ctx_of, facts_without_folder, folder_facts
from tests.core.lint.helpers import write_files
from yakiire.core.lint.models import Finding, LintContext, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.config_rule import cfg_001
from yakiire.core.lint.rules.portability import port_003, port_004
from yakiire.core.lint.rules.refs import ref_001, ref_002, ref_004

type Check = Callable[[SkillFacts, LintContext], Iterable[Finding]]

UNCLOSED = "---\nname: demo\n"
BODY_RULES = [ref_001, ref_002, ref_004, port_003, port_004, cfg_001]
FOLDER_RULES = [ref_001, ref_002]


@pytest.mark.parametrize("check", BODY_RULES, ids=[rule.__name__ for rule in BODY_RULES])
def test_a_rule_that_reads_the_body_gives_no_verdict_when_there_is_none(
    tmp_path: Path, check: Check
) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": UNCLOSED})
    with pytest.raises(RuleSkipped):
        tuple(check(folder_facts(root), ctx_of("SK-REF")))
    with pytest.raises(RuleSkipped):
        tuple(check(facts_without_folder(UNCLOSED), ctx_of("SK-REF")))


@pytest.mark.parametrize("check", FOLDER_RULES, ids=[rule.__name__ for rule in FOLDER_RULES])
def test_a_rule_that_looks_in_the_folder_gives_no_verdict_for_a_skill_made_from_text(
    check: Check,
) -> None:
    facts = facts_without_folder("---\nname: demo\n---\nscripts/a.py\n")
    with pytest.raises(RuleSkipped):
        tuple(check(facts, ctx_of("SK-REF")))
