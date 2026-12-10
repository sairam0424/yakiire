"""A plugin root is marked by a real `.claude-plugin` folder, never by a link (S01 5.2).

Discovery follows no link while it looks for plugin roots, so a `.claude-plugin` that is a link to
a folder holding a manifest does not make its parent a plugin root.
"""

from pathlib import Path

from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills


def test_a_plugin_marker_folder_that_is_a_link_does_not_make_a_plugin_root(
    tmp_path: Path,
) -> None:
    write_tree(tmp_path / "plug" / "elsewhere", {"plugin.json": b"{}"})
    link(tmp_path / "plug" / ".claude-plugin", "elsewhere")
    assert discover_skills(tmp_path).plugins == ()


def test_a_plugin_marker_folder_that_is_a_link_is_not_followed_beside_other_folders(
    tmp_path: Path,
) -> None:
    write_tree(tmp_path / "plug" / "elsewhere", {"plugin.json": b"{}"})
    write_tree(tmp_path / "plug" / "docs", {"readme.md": b"x"})
    link(tmp_path / "plug" / ".claude-plugin", "elsewhere")
    assert discover_skills(tmp_path).plugins == ()


def test_a_real_plugin_marker_folder_is_found_among_other_folders(tmp_path: Path) -> None:
    write_tree(tmp_path / "plug", {".claude-plugin/plugin.json": b"{}", "docs/readme.md": b"x"})
    found = discover_skills(tmp_path)
    assert [ref.path for ref in found.plugins] == [tmp_path / "plug"]
