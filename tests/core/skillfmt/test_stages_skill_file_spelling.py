"""Which spelling of the skill file `list_stage3` leaves out of stage 3 when a tree lists several.

A real folder cannot hold two spellings on a case-insensitive disk, so the tree is made by hand and
each file in it is longer than the cap for reading text: it is listed and never opened.
"""

import os
from pathlib import Path

from yakiire.core.skillfmt.constants import MAX_SKILL_MD_BYTES
from yakiire.core.skillfmt.stages import list_stage3
from yakiire.core.skillfmt.tree import SkillTree, TreeFile

NEVER_OPENED = MAX_SKILL_MD_BYTES + 1


def _tree(*names: str) -> SkillTree:
    """A tree that lists `names` the way `build_tree` does: sorted by the bytes of the path."""
    listed = tuple(TreeFile(name, NEVER_OPENED) for name in sorted(names, key=os.fsencode))
    return SkillTree(listed, (), (), (), False)


def test_without_an_exact_skill_md_the_first_spelling_in_sorted_order_is_the_skill_file(
    tmp_path: Path,
) -> None:
    tree = _tree("skill.md", "Skill.md", "SKILL.MD")
    assert [file.path for file in list_stage3(tmp_path, tree=tree)] == ["Skill.md", "skill.md"]


def test_an_exact_skill_md_is_the_skill_file_whatever_other_spellings_are_listed(
    tmp_path: Path,
) -> None:
    tree = _tree("SKILL.MD", "SKILL.md", "skill.md")
    assert [file.path for file in list_stage3(tmp_path, tree=tree)] == ["SKILL.MD", "skill.md"]
