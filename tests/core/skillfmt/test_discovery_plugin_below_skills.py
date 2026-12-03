"""Only the path given may be a skill and a plugin root at once (S01 5.2).

A skill is not walked into, and a plugin root is looked for in the folders the walk goes into, so a
skill folder below a `skills` folder is never also reported as a plugin root, even when it holds
`.claude-plugin/plugin.json`. The path given is the one exception: it is looked at whatever it is.
"""

from pathlib import Path

from tests.core.skillfmt.link_graph_helpers import SKILL, make_repo
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

MANIFEST = b'{"name": "p"}'


def test_a_skill_folder_below_skills_that_holds_a_plugin_manifest_is_not_a_plugin_root(
    tmp_path: Path,
) -> None:
    repo = make_repo(tmp_path)
    write_tree(repo / "skills" / "x", {"SKILL.md": SKILL, ".claude-plugin/plugin.json": MANIFEST})
    found = discover_skills(repo)
    assert [ref.path for ref in found.skills] == [repo / "skills" / "x"]
    assert found.plugins == ()


def test_a_folder_that_is_not_a_skill_still_may_be_a_plugin_root_below_skills(
    tmp_path: Path,
) -> None:
    repo = make_repo(tmp_path)
    write_tree(repo / "skills" / "x", {".claude-plugin/plugin.json": MANIFEST})
    found = discover_skills(repo)
    assert found.skills == ()
    assert [ref.path for ref in found.plugins] == [repo / "skills" / "x"]
