"""The doctor drift check, link rows: a linked PARENT of the per-skill link is never intact.

A `symlink` row records the link `<scope>/.claude/skills/<name>`. The per-skill link itself can be
worded exactly like the managed link while `<scope>/.claude` or `<scope>/.claude/skills` is a link
to another folder, so the name resolves to content that is not the shared folder of the scope. The
only link the engine makes in that place is `.claude/skills` -> the shared folder root of the SAME
scope (the dotfiles shape of `skillstore.links`); that one stays intact. The shared folder itself
must also resolve inside the scope, with no link on its way.
"""

import os
import posixpath
import shutil
import unicodedata
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_drift as dd
from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.clock import FixedClock
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
from yakiire.install.doctor_checks import CHECK_IDS, run_checks
from yakiire.install.skillstore.links import link_text

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DRIFT: Final = CHECK_IDS[2]
CLOCK: Final = FixedClock(1_800_000_000 * 1000)
HOSTILE_PREFIX: Final = "1 hostile of 1 recorded install(s)"
LOOK_FIRST_HINT: Final = "look at them before running yakiire install"
RESTORE_HINT: Final = "run yakiire install to restore them"
SCOPE_NAME: Final = "scope"
ELSEWHERE: Final = "elsewhere"
FOREIGN_BODY: Final = "---\nname: demo\ndescription: foreign\n---\n# foreign\n"
EDITED: Final = "# edited\n"


def judge(world: TempWorld, rows: list[dict[str, object]]) -> Outcome:
    ds.write_install_state(world.yakiire_home, rows)
    outcomes = run_checks(DoctorContext(home=world.yakiire_home), clock=CLOCK)
    found = {item.check: item for item in outcomes}[DRIFT]
    for text in (found.message, found.hint or ""):
        assert all(unicodedata.category(char) not in {"Cc", "Cf", "Cs"} for char in text), text
    return found


def linked(world: TempWorld, name: str = "demo") -> dd.LinkedSkill:
    return dd.make_linked_skill(world.root / SCOPE_NAME, name)


def foreign_scope(world: TempWorld, name: str) -> dd.LinkedSkill:
    """Another scope, outside the first: the managed link and a shared folder of other content."""
    return dd.make_linked_skill(world.root / ELSEWHERE, name, FOREIGN_BODY)


def swap_folder_for_link(folder: Path, target: Path | str) -> None:
    """Replace the real folder `folder` and all it holds by a link whose text is `target`."""
    shutil.rmtree(folder)
    os.symlink(target, folder)


def make_aliased(skill: dd.LinkedSkill, text: str) -> None:
    """The dotfiles shape: no per-skill link, `.claude/skills` itself links to the shared root."""
    skill.link.unlink()
    swap_folder_for_link(skill.link.parent, text)


def assert_hostile(found: Outcome) -> None:
    assert found.status is Status.FAIL
    assert found.message.startswith(HOSTILE_PREFIX)
    assert found.hint == LOOK_FIRST_HINT


def test_a_symlinked_claude_skills_holding_the_managed_link_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    other = foreign_scope(world, skill.name)
    assert os.readlink(other.link) == os.readlink(skill.link)
    swap_folder_for_link(skill.link.parent, other.link.parent)
    assert os.readlink(skill.link) == link_text(CLAUDE_SKILLS, AGENTS_SKILLS, skill.name)
    assert_hostile(judge(world, [skill.row()]))


def test_a_symlinked_claude_folder_holding_the_managed_link_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    other = foreign_scope(world, skill.name)
    swap_folder_for_link(skill.scope_root / ".claude", other.scope_root / ".claude")
    assert os.readlink(skill.link) == link_text(CLAUDE_SKILLS, AGENTS_SKILLS, skill.name)
    assert_hostile(judge(world, [skill.row()]))


def test_claude_skills_linked_to_another_folder_of_the_same_scope_is_hostile(
    world: TempWorld,
) -> None:
    skill = linked(world)
    inside = skill.scope_root / "m" / "n"
    inside.mkdir(parents=True)
    os.symlink(link_text(CLAUDE_SKILLS, AGENTS_SKILLS, skill.name), inside / skill.name)
    swap_folder_for_link(skill.link.parent, inside)
    # the name still resolves to the shared folder: only the parent itself gives it away
    assert Path(os.path.realpath(skill.link)) == skill.canonical.resolve()
    assert_hostile(judge(world, [skill.row()]))


def test_a_claude_folder_linked_to_a_sibling_that_resolves_the_same_is_hostile(
    world: TempWorld,
) -> None:
    skill = linked(world)
    claude = skill.scope_root / ".claude"
    os.rename(claude, skill.scope_root / ".claude-real")
    os.symlink(skill.scope_root / ".claude-real", claude)
    assert Path(os.path.realpath(skill.link)) == skill.canonical.resolve()
    assert_hostile(judge(world, [skill.row()]))


@pytest.mark.parametrize(
    "text",
    ["skills", "../nowhere", "../.agents/skills-other", "../.agents", "../.agents/skills/demo"],
    ids=["loop", "dangling", "next-to-store", "parent-of-store", "inside-store"],
)
def test_claude_skills_linked_anywhere_but_the_shared_root_is_hostile(
    world: TempWorld, text: str
) -> None:
    skill = linked(world)
    make_aliased(skill, text)
    assert_hostile(judge(world, [skill.row()]))


@pytest.mark.parametrize("levels", [0, 1], ids=["shared-root-linked", "agents-folder-linked"])
def test_a_shared_folder_behind_a_linked_parent_is_hostile(world: TempWorld, levels: int) -> None:
    skill = linked(world)
    parent = skill.canonical.parents[levels]
    moved = world.root / "moved"
    os.rename(parent, moved)
    os.symlink(moved, parent)
    assert os.readlink(skill.link) == link_text(CLAUDE_SKILLS, AGENTS_SKILLS, skill.name)
    assert_hostile(judge(world, [skill.row()]))


@pytest.mark.parametrize(
    "which", [".claude", CLAUDE_SKILLS], ids=["claude-folder", "skills-folder"]
)
def test_a_plain_file_where_a_parent_folder_belongs_is_hostile(
    world: TempWorld, which: str
) -> None:
    skill = linked(world)
    stand_in = skill.scope_root / which
    shutil.rmtree(stand_in)
    stand_in.write_text("not a folder", encoding="utf-8")
    assert_hostile(judge(world, [skill.row()]))


def test_a_scope_without_a_claude_folder_is_missing_not_hostile(world: TempWorld) -> None:
    skill = linked(world)
    shutil.rmtree(skill.scope_root / ".claude")
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 missing of 1 recorded install(s)")


@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_claude_skills_linked_to_the_shared_root_of_its_scope_stays_intact(
    world: TempWorld, absolute: bool
) -> None:
    skill = linked(world)
    text = (
        str(skill.scope_root / AGENTS_SKILLS)
        if absolute
        else posixpath.relpath(AGENTS_SKILLS, start=posixpath.dirname(CLAUDE_SKILLS))
    )
    make_aliased(skill, text)
    assert os.path.islink(skill.link.parent)
    found = judge(world, [skill.row()])
    assert found.status is Status.PASS
    assert found.message == "1 recorded install(s) match"


def test_edited_content_behind_the_allowed_alias_is_drift(world: TempWorld) -> None:
    skill = linked(world)
    make_aliased(skill, posixpath.relpath(AGENTS_SKILLS, start=posixpath.dirname(CLAUDE_SKILLS)))
    (skill.canonical / "SKILL.md").write_text(EDITED, encoding="utf-8")
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted of 1 recorded install(s)")
    assert found.hint == RESTORE_HINT


def test_a_removed_shared_folder_behind_the_allowed_alias_is_missing(world: TempWorld) -> None:
    skill = linked(world)
    make_aliased(skill, posixpath.relpath(AGENTS_SKILLS, start=posixpath.dirname(CLAUDE_SKILLS)))
    shutil.rmtree(skill.canonical)
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 missing of 1 recorded install(s)")
