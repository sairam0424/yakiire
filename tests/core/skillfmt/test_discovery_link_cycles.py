"""A link graph that the operating system does not call a loop still ends the walk (S01 5.2).

A link named `skills` inside a `skills` folder that leads back to that folder (or to a folder above
it) is not a loop for the kernel: every step is a plain folder. Followed for ever it would add one
more path to the same skill on every level, and each path longer than the one before. The walk
never goes into a folder that a link already led it into on the way down (nor the folder it began
with): such a link is skipped with one note, and nothing is missed, because the folder it leads to
has been walked. A second note is never given for the same link. The tests bound the work by the
number of folders listed, never by time, and lower the ceiling of the walk so that a walk that
does not end fails in a moment instead of running to the real ceiling.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.link_graph_helpers import (
    LOWERED_CEILING,
    make_repo,
    make_skills,
    scandir_log,
)
from tests.core.skillfmt.walk_helpers import link
from yakiire.core.skillfmt.discovery import discover_skills

CYCLE_WORDS = "link leads back into a folder on the way down (link_cycle); skipped"
SELF_LINK_LISTINGS = 12  # the repository, two skills folders, the skill, and a few more


@pytest.fixture(autouse=True)
def lowered_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", LOWERED_CEILING)


@pytest.mark.parametrize("target", [".", "../skills"])
def test_a_link_named_skills_that_leads_back_to_its_own_folder_is_entered_once_and_then_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "skills/a")
    link(repo / "skills" / "skills", target)
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert (ref.display, ref.aliases) == ("skills/a", ("skills/skills/a",))
    assert found.partial is False
    assert found.notes == (f"skills/skills/skills: {CYCLE_WORDS}",)
    assert len(listed) <= SELF_LINK_LISTINGS


def test_a_cut_link_gives_no_second_note_however_many_paths_lead_to_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "shared/skills/a")
    link(repo / "shared" / "skills" / "skills", ".")
    link(repo / "one" / "skills", "../shared/skills")
    link(repo / "two" / "skills", "../shared/skills")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert ref.display == "shared/skills/a"
    assert ref.aliases == ("one/skills/a", "shared/skills/skills/a", "two/skills/a")
    assert found.notes == (f"one/skills/skills: {CYCLE_WORDS}",)


def test_two_links_that_lead_to_each_other_are_cut_where_they_come_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "a/x", "b/y")
    link(repo / "a" / "skills", "../b")
    link(repo / "b" / "skills", "../a")
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    assert [(ref.display, ref.aliases) for ref in found.skills] == [
        ("a/skills/skills/x", ("b/skills/x",)),
        ("a/skills/y", ("b/skills/skills/y",)),
    ]
    assert [ref.real.name for ref in found.skills] == ["x", "y"]
    assert found.partial is False
    assert found.notes == (
        f"a/skills/skills/skills: {CYCLE_WORDS}",
        f"b/skills/skills/skills: {CYCLE_WORDS}",
    )
    assert len(listed) <= SELF_LINK_LISTINGS * 2


def test_a_link_back_to_the_folder_the_walk_began_with_is_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "skills/a")
    link(repo / "skills" / "up", ".")
    monkeypatch.chdir(repo)
    found = discover_skills(repo / "skills")
    (ref,) = found.skills
    assert ref.display == "skills/a"
    assert found.notes == (f"skills/up: {CYCLE_WORDS}",)
    assert found.partial is False


def test_a_link_to_a_folder_above_that_is_not_on_the_way_down_is_still_entered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "skills/a")
    link(repo / "skills" / "up", "../skills")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert [ref.display for ref in found.skills] == ["skills/a"]
    assert (found.partial, found.notes) == (False, ())
