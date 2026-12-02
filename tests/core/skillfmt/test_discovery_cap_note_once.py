"""A `skills` folder over its cap is said once, however many skills it holds past the cap (S01 5.2).

The note names the folder and the cap. A copy of it for every skill past the cap would bury the
other notes: a folder of 1,000 skills would print 500 identical lines. The other tests of the cap
have a single skill past it, so they cannot tell one note from one note per excess skill.
"""

from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
REPO = Path("repo")
CAP = 1
PAST_THE_CAP = 3  # skills past the cap in each folder


def _skills(folder: Path, count: int) -> None:
    write_tree(folder, {f"s{n}/SKILL.md": SKILL for n in range(CAP + count)})


def _repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository called `repo`; its parent becomes the working folder."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    return repo


def test_many_skills_past_the_cap_of_one_folder_give_one_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    _skills(repo / "skills", PAST_THE_CAP)
    found = discover_skills(REPO, entry_cap=CAP)
    assert [ref.path.name for ref in found.skills] == ["s0"]
    assert found.partial is True
    assert found.notes == ("repo/skills: more than 1 skills; only the first 1 were read",)


def test_each_folder_past_its_cap_gets_its_own_note_in_walk_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    _skills(repo / "a" / "skills", PAST_THE_CAP)
    _skills(repo / "b" / "skills", PAST_THE_CAP)
    found = discover_skills(REPO, entry_cap=CAP)
    assert found.notes == (
        "repo/a/skills: more than 1 skills; only the first 1 were read",
        "repo/b/skills: more than 1 skills; only the first 1 were read",
    )


def test_a_folder_at_its_cap_is_silent_next_to_one_past_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    _skills(repo / "a" / "skills", 0)
    _skills(repo / "b" / "skills", PAST_THE_CAP)
    found = discover_skills(REPO, entry_cap=CAP)
    assert found.notes == ("repo/b/skills: more than 1 skills; only the first 1 were read",)
