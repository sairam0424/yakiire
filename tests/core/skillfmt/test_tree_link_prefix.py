"""A folder whose name only starts like the boundary is outside it (S01 7).

`/work/repo-evil` is not inside `/work/repo`: paths are compared by whole segments, never by the
text they start with. That holds for the target as it is written, for the real path a chain of
links ends at, and for the folder a text file is read through.
"""

import os
from pathlib import Path

from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import LinkResolution, read_text, resolve_link

SECRET = b"not for the report"


def test_a_target_written_into_a_sibling_that_starts_like_the_boundary_escapes() -> None:
    found = resolve_link("/work/repo/link", "../repo-evil/x", "/work/repo")
    assert found == LinkResolution("escapes_root")


def test_a_chain_of_links_that_ends_in_such_a_sibling_escapes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "repo-evil").mkdir()
    link(repo / "inner", "../repo-evil")
    link(repo / "hop", "inner")
    boundary = os.path.realpath(repo)
    found = resolve_link(os.path.join(boundary, "hop"), "inner", boundary)
    assert found == LinkResolution("escapes_root")


def test_a_file_below_a_folder_link_into_such_a_sibling_is_not_read(tmp_path: Path) -> None:
    skill = write_tree(tmp_path / "skill", {"SKILL.md": b"x"})
    write_tree(tmp_path / "skill-evil", {"secret.txt": SECRET})
    link(skill / "ref", "../skill-evil")
    assert read_text(skill, "ref/secret.txt") is None
