"""`read_optional` reads the file a rule names by that name, blanks and all (S01 7, D-S01-13).

A file called `notes.txt ` or kept in a folder called ` d ` is read through the shared budget under
that exact name; the name without its blanks is another file, which is not there, and the
operating system says so.
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import folder_facts, skill_folder
from yakiire.core.lint.rules.bounded import read_optional
from yakiire.core.skillfmt.errors import SkillIOError

BLANKS = [" ", "\t", " \t "]
BLANK_IDS = ["a space", "a tab", "mixed"]


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_file_is_read_by_the_name_with_its_blanks_and_by_no_other(
    tmp_path: Path, blank: str
) -> None:
    files: dict[str, str | bytes] = {f"notes.txt{blank}": "trailing", f"{blank}d/e.txt": "folder"}
    facts = folder_facts(skill_folder(tmp_path, "body\n", files))
    assert read_optional(facts, f"notes.txt{blank}") == "trailing"
    assert read_optional(facts, f"{blank}d/e.txt") == "folder"
    for other in ("notes.txt", "d/e.txt"):
        with pytest.raises(SkillIOError):
            read_optional(facts, other)
