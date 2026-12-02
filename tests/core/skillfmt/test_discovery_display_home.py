"""A home folder that is unusable is left out of how discovery shows a path (S01 5.2).

`core.displaypath.display_path` refuses a relative home folder, and `Path.home()` can fail or give
a relative one (a `HOME` that was set to a relative path), so discovery passes no home at all in
those two cases and the path is shown absolute with forward slashes.
"""

from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"


def _no_home(cls: type[Path]) -> Path:
    raise RuntimeError("Could not determine home directory.")


def _skill_seen_from_elsewhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = write_tree(tmp_path / "pdf", {"SKILL.md": SKILL})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    return folder


def test_a_home_folder_that_is_not_absolute_is_not_used_to_shorten_a_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _skill_seen_from_elsewhere(tmp_path, monkeypatch)
    monkeypatch.setenv("HOME", "relative-home")
    monkeypatch.setenv("USERPROFILE", "relative-home")
    (ref,) = discover_skills(folder).skills
    assert ref.display == folder.as_posix()


def test_a_home_folder_that_cannot_be_told_is_not_used_to_shorten_a_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _skill_seen_from_elsewhere(tmp_path, monkeypatch)
    monkeypatch.setattr(Path, "home", classmethod(_no_home))
    (ref,) = discover_skills(folder).skills
    assert ref.display == folder.as_posix()
