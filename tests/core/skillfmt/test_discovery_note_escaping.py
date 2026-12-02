"""A note of the discovery walk never carries a raw control character (S01 5.2).

The notes are shown as they are and the names in them come from the scanned tree, so a folder or a
link called `evil<ESC>[2J` must reach a note escaped. Three notes put a path into their text: a
link that leaves the repository (SK-LAY-003 `escapes_root`), a link that does not resolve, and a
skills folder with more skills than the cap.
"""

import sys
from pathlib import Path

import pytest

from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.models import Discovery

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows file name cannot hold a control character"
)

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
HOSTILE = "evil\x1b[2J"
ESCAPED = "evil\\x1b[2J"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo


def _only_note(found: Discovery) -> str:
    (note,) = found.notes
    return note


def _assert_name_escaped(note: str) -> None:
    assert "\x1b" not in note
    assert ESCAPED in note


def test_the_note_of_a_link_that_leaves_the_repository_shows_its_name_escaped(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    write_tree(tmp_path / "outside" / "x", {"SKILL.md": SKILL})
    link(repo / "skills" / HOSTILE, "../../outside/x")
    note = _only_note(discover_skills(repo))
    assert note.startswith("SK-LAY-003 escapes_root")
    _assert_name_escaped(note)


def test_the_note_of_a_link_that_does_not_resolve_shows_its_name_escaped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    link(repo / "skills" / HOSTILE, "../nowhere")
    note = _only_note(discover_skills(repo))
    assert "dangling" in note
    _assert_name_escaped(note)


def test_the_note_of_a_skills_folder_over_the_cap_shows_its_path_escaped(tmp_path: Path) -> None:
    write_tree(tmp_path / f"dir{HOSTILE}" / "skills", {"a/SKILL.md": SKILL, "b/SKILL.md": SKILL})
    note = _only_note(discover_skills(tmp_path, entry_cap=1))
    assert "more than 1 skills" in note
    _assert_name_escaped(note)
