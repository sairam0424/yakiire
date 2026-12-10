"""`read_text` reads a skill whatever way its folder was named (S01 7).

The folder a rule reads from is the one the user gave, and that can be a link to the skill (the
path given to discovery may be one) or a path relative to the working folder. The check that a
file is not read through a folder link that leaves the skill compares real paths on both sides, so
the folder given is resolved first.
"""

from pathlib import Path

import pytest

from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import read_text


def test_a_skill_given_as_a_link_is_read(tmp_path: Path) -> None:
    skill = write_tree(tmp_path / "real", {"SKILL.md": b"hello", "docs/a.md": b"deep"})
    alias = link(tmp_path / "alias", skill)
    assert read_text(alias, "SKILL.md") == "hello"
    assert read_text(alias, "docs/a.md") == "deep"


def test_a_skill_given_as_a_relative_path_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tree(tmp_path / "skill", {"SKILL.md": b"hello"})
    monkeypatch.chdir(tmp_path)
    assert read_text(Path("skill"), "SKILL.md") == "hello"
