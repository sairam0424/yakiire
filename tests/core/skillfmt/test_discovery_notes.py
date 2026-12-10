"""The exact words of the notes the discovery walk gives (S01 5.2).

A note is shown to the person who ran the command, so its text is part of the output: the rule
number and the link that was not entered, the reason a link was skipped, the cap of one `skills`
folder and the ceiling of the whole walk. The repository sits in a folder called `repo` below the
working folder, so every path in a note is the relative one.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
REPO = Path("repo")
CEILING = 1_000  # a count with a thousands separator
WIDE_ENTRIES = CEILING + 1  # one folder with more entries than the ceiling


def _repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository called `repo`; its parent becomes the working folder."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    return repo


def test_a_link_that_leaves_the_repository_is_named_with_the_rule_and_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    write_tree(tmp_path / "outside" / "x", {"SKILL.md": SKILL})
    link(repo / "skills" / "x", "../../outside/x")
    found = discover_skills(REPO)
    assert found.notes == (
        "SK-LAY-003 escapes_root: repo/skills/x leads outside the repository and was not entered",
    )


def test_a_link_that_leads_nowhere_is_skipped_and_called_dangling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    link(repo / "skills" / "x", "../nowhere")
    found = discover_skills(REPO)
    assert found.notes == ("repo/skills/x: link does not resolve (dangling); skipped",)


def test_a_link_that_leads_to_itself_is_skipped_and_called_a_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    link(repo / "skills" / "x", "x")
    found = discover_skills(REPO)
    assert found.notes == ("repo/skills/x: link does not resolve (loop); skipped",)


def test_a_skills_folder_over_its_cap_says_how_many_were_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    write_tree(repo / "skills", {"a/SKILL.md": SKILL, "b/SKILL.md": SKILL})
    found = discover_skills(REPO, entry_cap=1)
    assert found.notes == ("repo/skills: more than 1 skills; only the first 1 were read",)


def test_the_ceiling_of_the_walk_is_said_with_a_thousands_separator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, monkeypatch)
    write_tree(repo / "wide", {f"f{n}": b"" for n in range(WIDE_ENTRIES)})
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", CEILING)
    found = discover_skills(REPO)
    assert found.notes == ("the walk stopped after 1,000 entries; coverage is partial",)
