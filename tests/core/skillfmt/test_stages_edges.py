"""The small decisions of stage 3, each pinned on its own (S01 5.3).

Which file counts as the skill file when a tree lists a spelling of it that only a case fold
recognises, a folder that has no skill file at all, and a skill that was parsed from text but is
reported with a tree (it has no folder to read, so its files carry no lines and no tokens).
Every file of the hand-made trees is longer than the cap for reading text, so none is ever opened.
"""

import os
from pathlib import Path

from yakiire.core.skillfmt.constants import MAX_SKILL_MD_BYTES
from yakiire.core.skillfmt.parser import parse_text
from yakiire.core.skillfmt.stages import list_stage3, stage_report
from yakiire.core.skillfmt.tree import SkillTree, TreeFile

NEVER_OPENED = MAX_SKILL_MD_BYTES + 1
SMALL = 3
LONG_S_SKILL_FILE = "ſkill.md"  # a long s: a case fold turns it into `s`, lower() does not
TEXT = "---\nname: demo\ndescription: Reads things.\n---\n\nBody.\n"


def _tree(*names: str, size: int = NEVER_OPENED) -> SkillTree:
    """A tree that lists `names` the way `build_tree` does: sorted by the bytes of the path."""
    listed = tuple(TreeFile(name, size) for name in sorted(names, key=os.fsencode))
    return SkillTree(listed, (), (), (), False)


def test_a_spelling_that_only_a_case_fold_reads_as_the_skill_file_is_the_skill_file(
    tmp_path: Path,
) -> None:
    tree = _tree("a.txt", LONG_S_SKILL_FILE)
    assert [file.path for file in list_stage3(tmp_path, tree=tree)] == ["a.txt"]


def test_a_folder_with_no_skill_file_lists_every_file_and_is_not_an_error(tmp_path: Path) -> None:
    tree = _tree("a.txt", "scripts/b.sh")
    assert [file.path for file in list_stage3(tmp_path, tree=tree)] == ["a.txt", "scripts/b.sh"]


def test_a_skill_file_name_below_the_folder_is_a_file_of_stage_3_when_the_folder_has_none(
    tmp_path: Path,
) -> None:
    tree = _tree("docs/SKILL.md", "docs/skill.md")
    assert [file.path for file in list_stage3(tmp_path, tree=tree)] == [
        "docs/SKILL.md",
        "docs/skill.md",
    ]


def test_a_skill_parsed_from_text_and_given_a_tree_lists_its_files_without_reading_them() -> None:
    tree = _tree("SKILL.md", "a.txt", size=SMALL)
    report = stage_report(parse_text(TEXT, dir_name="demo"), tree)
    assert [(file.path, file.bytes, file.lines, file.tokens) for file in report.stage3.files] == [
        ("a.txt", SMALL, None, None)
    ]
