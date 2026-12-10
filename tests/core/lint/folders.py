"""Small builders for the tests of the rules that read the folder of a skill (rule batch 2).

`skill_folder` writes a skill (frontmatter, body, other files) below `tmp_path/demo`; `lint_body`
runs chosen rules on it through the engine; `folder_facts` gives the facts of a folder to a rule
that is called directly, with a listing that looks cut or a read budget a test chose; `lines_of`
builds a file of an exact number of lines.
"""

from pathlib import Path
from typing import Final

from tests.core.lint.helpers import context, facts_for, lint_folder, skill_text, write_files
from yakiire.core.lint.models import LintContext, SkillFacts, SkillResult
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.skillfmt.parser import parse_skill
from yakiire.core.skillfmt.stages import stage_report
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree, build_tree

FM: Final = "name: demo\ndescription: Use when asked."
FRONT_LINES: Final = 4  # the delimiters and the two keys of FM
BODY_START: Final = FRONT_LINES + 1  # the first body line of every file `skill_folder` writes

type Files = dict[str, str | bytes]


def skill_folder(tmp_path: Path, body: str, files: Files | None = None, *, front: str = FM) -> Path:
    """The skill folder `tmp_path/demo`: a SKILL.md of `front` and `body`, and `files` beside it."""
    return write_files(tmp_path / "demo", {"SKILL.md": skill_text(front, body), **(files or {})})


def lint_body(
    tmp_path: Path,
    body: str,
    *select: str,
    files: Files | None = None,
    tier: Tier = "domain",
    front: str = FM,
) -> SkillResult:
    """The rules `select` names on the skill of `skill_folder`."""
    return lint_folder(skill_folder(tmp_path, body, files, front=front), *select, tier=tier)


def lines_of(count: int, first: str = "") -> str:
    """A file of exactly `count` lines: `first` (some lines of text), then lines of `x`."""
    return first + "x\n" * (count - first.count("\n"))


def ctx_of(rule: str) -> LintContext:
    """A context that selects the rule (or the family) `rule`."""
    return context(select=(rule,))


def folder_facts(root: Path, *, cut: bool = False, budget: ReadBudget | None = None) -> SkillFacts:
    """The facts of the folder `root`; `cut` makes its listing look cut at the entry cap and
    `budget` is what the stages and the rules read from."""
    skill = parse_skill(root)
    walked = build_tree(root)
    tree = SkillTree(walked.files, walked.dirs, walked.symlinks, walked.special, truncated=cut)
    spend = budget if budget is not None else ReadBudget()
    return SkillFacts(skill, tree, stage_report(skill, tree, budget=spend), "skill", spend)


def facts_without_folder(text: str) -> SkillFacts:
    """The facts of a skill made from `text` alone, with no folder behind it."""
    from yakiire.core.skillfmt.parser import parse_text

    return facts_for(parse_text(text, dir_name="demo"))
