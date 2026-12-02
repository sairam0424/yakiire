"""Only the skill children of a linked `skills` folder are walked (S01 5.2).

A link to a `skills` folder (`.claude/skills -> ../node_modules/shared/skills`) yields its children
whose names do not start with a dot, and the walk goes no further into it. A hidden folder in it is
not listed, so it costs nothing against the ceiling of the walk and cannot end the walk early. The
target sits in `node_modules`, which the walk skips, so only the link leads to it.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
CEILING = 10
HIDDEN_ENTRIES = 30  # more than the ceiling, so listing the hidden folder would end the walk


def test_a_hidden_folder_in_a_linked_skills_folder_is_not_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    hidden = {f".hidden/f{n}": b"" for n in range(HIDDEN_ENTRIES)}
    write_tree(repo / "node_modules" / "shared" / "skills", {"real/SKILL.md": SKILL, **hidden})
    link(repo / ".claude" / "skills", "../node_modules/shared/skills")
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", CEILING)
    found = discover_skills(repo)
    assert [ref.path.relative_to(repo).as_posix() for ref in found.skills] == [
        ".claude/skills/real"
    ]
    assert (found.partial, found.notes) == (False, ())
