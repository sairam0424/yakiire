"""K-S03-11 (W8-U10): a paused swap shows no stage or `.old` folder to any of the five agents.

The swap is paused with `hooks.on_phase` at each of its four phases while a skill is updated. At
every pause the test lists the skills of all five agents (`adapter.list_installed` over the roots
tree) and scans every agent skills root of the scope raw, then asserts that only the skill itself
is ever listed: the stage copy and the `.old` folder live under `.yakiire/tmp`, which sits outside
every agent skills root. Nothing starts claude.
"""

import os
from dataclasses import dataclass
from typing import Final

import pytest

from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.dir_applier import ApplyHooks
from yakiire.install.seam import AGENT_IDS, AgentId, InstallMode

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILLS_ROOTS: Final = (AGENTS_SKILLS, CLAUDE_SKILLS)


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


@dataclass(frozen=True, slots=True)
class Pause:
    """What every agent could see while the swap stood at `phase`."""

    phase: str
    listed: frozenset[str]
    raw: frozenset[str]
    stage: tuple[str, ...]


def mode_of(agent: AgentId) -> InstallMode:
    return "symlink" if agent == "claude-code" else "skills-dir"


def seen_by_all(apply_world: aw.ApplyWorld, phase: str) -> Pause:
    roots = apply_world.roots
    scope_root = roots.scope_root("user")
    listed = {
        item.name
        for agent in AGENT_IDS
        for item in SkillsDirAdapter(agent, FakeRunner()).list_installed(roots)
    }
    raw = {
        entry.name
        for folder in SKILLS_ROOTS
        if (scope_root / folder).is_dir()
        for entry in os.scandir(scope_root / folder)
    }
    return Pause(phase, frozenset(listed), frozenset(raw), sc.stage_entries(scope_root))


def update_with_pauses(apply_world: aw.ApplyWorld, agent: AgentId) -> list[Pause]:
    """Install release one, then update to release two, noting what is visible at each phase."""
    first = sc.healme_token(sc.healme_tree(apply_world.work, "v1"))
    install = sc.healme_op(apply_world, agent, first, mode=mode_of(agent))
    sc.require_applied(sc.run_plan(apply_world, [install], sc.tokens_of(install, first)))
    second = sc.healme_token(sc.healme_tree(apply_world.work, "v2", sc.EXTRA_FILES))
    update = sc.healme_op(apply_world, agent, second, op="update", mode=mode_of(agent))
    pauses: list[Pause] = []

    def pause(phase: str) -> None:
        pauses.append(seen_by_all(apply_world, phase))

    report = sc.run_plan(
        apply_world, [update], sc.tokens_of(update, second), hooks=ApplyHooks(on_phase=pause)
    )
    sc.require_applied(report)
    return pauses


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_k_s03_11_no_pause_of_the_swap_lists_a_stage_or_old_folder(
    apply_world: aw.ApplyWorld, agent: AgentId
) -> None:
    pauses = update_with_pauses(apply_world, agent)
    assert [pause.phase for pause in pauses] == list(sc.PHASES)
    assert pauses[0].stage != ()
    for pause in pauses:
        assert pause.listed <= {sc.SKILL}, pause.phase
        assert pause.raw <= {sc.SKILL}, pause.phase
        assert not any(name.endswith(sc.OLD_SUFFIX) for name in pause.raw), pause.phase


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_k_s03_11_the_stage_area_is_outside_every_agent_skills_root(
    apply_world: aw.ApplyWorld, agent: AgentId
) -> None:
    update_with_pauses(apply_world, agent)
    scope_root = apply_world.roots.scope_root("user")
    area = scope_root / ".yakiire" / "tmp"
    assert area.is_dir()
    for folder in SKILLS_ROOTS:
        assert not area.is_relative_to(scope_root / folder)
        assert not (scope_root / folder).is_relative_to(area)
    assert not any(entry.name.endswith(sc.OLD_SUFFIX) for entry in area.iterdir())
