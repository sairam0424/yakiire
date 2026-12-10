"""A plugin root is looked for only in folders reached without a link (S01 5.2).

A link that leads to a plugin root gives a second path to a folder the walk reaches by its own path
anyway. That second path must not be reported as another plugin root.
"""

from pathlib import Path

import pytest

from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills


@pytest.mark.parametrize("linked", ["skills/x", ".claude/skills"])
def test_a_plugin_root_that_a_link_leads_to_is_reported_once_under_its_own_path(
    tmp_path: Path, linked: str
) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    write_tree(repo / "plug", {".claude-plugin/plugin.json": b"{}"})
    link(repo / linked, "../plug")
    found = discover_skills(repo)
    assert [ref.path for ref in found.plugins] == [repo / "plug"]
    assert (found.partial, found.notes) == (False, ())
