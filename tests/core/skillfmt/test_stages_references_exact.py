"""A body names a file only by a path the reference pattern finds, never by a substring (S01 5.3).

`scripts/a.py` appears as text inside `myscripts/a.py`, which the pattern does not take for a
reference (the path must not be glued to a word), so a skill that only mentions the longer name
does not use the file. The paths a body names come back as an immutable set, so a caller cannot
change what the report was built from.
"""

from yakiire.core.skillfmt.parser import parse_text
from yakiire.core.skillfmt.stages import referenced_paths, stage_report
from yakiire.core.skillfmt.tree import SkillTree, TreeFile

SMALL = 3
TEXT = "---\nname: demo\ndescription: Reads things.\n---\n\nSee myscripts/a.py and scripts/b.py.\n"


def test_a_path_that_only_occurs_inside_a_longer_name_is_not_a_reference() -> None:
    listed = (
        TreeFile("SKILL.md", SMALL),
        TreeFile("scripts/a.py", SMALL),
        TreeFile("scripts/b.py", SMALL),
    )
    report = stage_report(parse_text(TEXT, dir_name="demo"), SkillTree(listed, (), (), (), False))
    assert [(file.path, file.referenced) for file in report.stage3.files] == [
        ("scripts/a.py", False),
        ("scripts/b.py", True),
    ]


def test_the_paths_a_body_names_are_an_immutable_set() -> None:
    assert isinstance(referenced_paths("scripts/a.py"), frozenset)
    assert isinstance(referenced_paths("nothing to see"), frozenset)
