"""The discovery walk's ceiling counts the entries of every folder listed so far (S01 5.2).

The existing ceiling tests use one folder. Here the ceiling is reached only by adding the entries
of a second folder to those of the first, which is what a walk through a big tree does.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

TOP_ENTRIES = 4  # b, c, d and the folder `sub`
SUB_ENTRIES = 3  # x, y and z


def _folder(tmp_path: Path) -> Path:
    files = {"b": b"", "c": b"", "d": b"", "sub/x": b"", "sub/y": b"", "sub/z": b""}
    return write_tree(tmp_path / "wide", files)


def test_a_ceiling_that_the_entries_of_both_folders_just_fit_is_not_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", TOP_ENTRIES + SUB_ENTRIES)
    found = discover_skills(_folder(tmp_path))
    assert (found.partial, found.notes) == (False, ())


def test_a_ceiling_that_the_second_folder_pushes_past_stops_the_walk_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", TOP_ENTRIES + SUB_ENTRIES - 1)
    found = discover_skills(_folder(tmp_path))
    assert found.partial is True
    assert len(found.notes) == 1
    assert "stopped" in found.notes[0]
