"""A path given as a relative spelling still counts as a `skills` folder when it is one (S01 5.2).

`yakiire lint check .` run from inside a folder called `skills` hands discovery the path `.`, whose
last component is not the name of the folder. The name has to be read from the absolute path, as the
person who typed `.` meant the folder they stand in. The other tests pass an absolute path, or a
relative one whose last component is its name.
"""

from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
NAMES = ["a", "b", "c"]


def _skills_folder(tmp_path: Path) -> Path:
    return write_tree(tmp_path / "skills", {f"{name}/SKILL.md": SKILL for name in NAMES})


@pytest.mark.parametrize(
    ("stand_in", "given"),
    [("", "."), ("a", "..")],
    ids=["dot-inside", "dot-dot-from-a-child"],
)
def test_a_relative_path_that_leads_to_a_skills_folder_gives_its_children(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stand_in: str, given: str
) -> None:
    folder = _skills_folder(tmp_path)
    monkeypatch.chdir(folder / stand_in)
    found = discover_skills(Path(given))
    assert [ref.path.name for ref in found.skills] == NAMES
    assert [ref.real for ref in found.skills] == [(folder / name).resolve() for name in NAMES]


def test_a_relative_path_to_a_folder_not_named_skills_does_not_give_its_children(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = write_tree(tmp_path / "plain", {f"{name}/SKILL.md": SKILL for name in NAMES})
    monkeypatch.chdir(folder)
    assert discover_skills(Path(".")).skills == ()
