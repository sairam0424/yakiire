"""SK-BODY-001 names the skill file as the folder lists it (S01 5.4, D-S01-6).

A folder whose file is `skill.md` fails SK-LAY-001 and is still read, so the line count is reported
too, and its message and its `file` say `skill.md`, not `SKILL.md`: the suppression comments are
matched by that name, and an author who is told to shorten `SKILL.md` while the folder has
`skill.md` is told about a file that is not there.
"""

from pathlib import Path

import pytest

from tests.core.lint.helpers import lint_folder, skill_text, write_files
from yakiire.core.skillfmt.constants import MAX_SKILL_LINES_EXCLUSIVE

FRONTMATTER_LINES = 4
LIMIT_MESSAGE = f"has {MAX_SKILL_LINES_EXCLUSIVE} lines; it must have fewer than 500"


def _file_of(lines: int) -> str:
    """A skill file of exactly `lines` lines (the four lines of the frontmatter, then filler)."""
    return skill_text(
        "name: demo\ndescription: Use when asked.", "x\n" * (lines - FRONTMATTER_LINES)
    )


@pytest.mark.parametrize("spelling", ["SKILL.md", "skill.md", "Skill.md", "SKILL.MD", "sKiLl.Md"])
def test_the_message_and_the_file_name_the_skill_file_as_the_folder_lists_it(
    tmp_path: Path, spelling: str
) -> None:
    root = write_files(tmp_path / "demo", {spelling: _file_of(MAX_SKILL_LINES_EXCLUSIVE)})
    (item,) = lint_folder(root, "SK-BODY-001").findings
    assert item.message == f"{spelling} {LIMIT_MESSAGE}"
    assert item.file == f"skill/{spelling}"
