"""Once the walk reaches its ceiling it stops, and says so once (S01 5.2).

A folder whose entries would pass the ceiling ends the whole walk: the folders that come after it
are not listed, so a skill in one of them is not found, and the coverage note is not repeated by the
next big folder.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
CEILING = 10
WIDE_ENTRIES = 30  # more than the ceiling, so one folder of it ends the walk


def _wide(tmp_path: Path, *names: str) -> None:
    for name in names:
        write_tree(tmp_path / name, {f"f{n}": b"" for n in range(WIDE_ENTRIES)})


def test_a_folder_after_the_one_that_reached_the_ceiling_is_not_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wide(tmp_path, "a")
    write_tree(tmp_path / "z" / "skills" / "late", {"SKILL.md": SKILL})
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", CEILING)
    found = discover_skills(tmp_path)
    assert (found.skills, found.partial) == ((), True)


def test_the_ceiling_is_said_once_even_when_a_second_big_folder_follows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wide(tmp_path, "a", "b")
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", CEILING)
    found = discover_skills(tmp_path)
    assert len(found.notes) == 1
    assert "stopped" in found.notes[0]
