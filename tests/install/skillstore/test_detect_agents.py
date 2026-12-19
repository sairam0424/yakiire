"""The adapter table and agent detection (fine step 12, AT-S03-22): one table maps the five agent
ids to their adapters, a later adapter registers through that table without touching the Codex or
OpenCode modules, and `agent detect` reports an absent, healthy or killed binary per agent."""

from pathlib import Path
from types import MappingProxyType, ModuleType

import pytest

from tests.install.skillstore.adapter_helpers import FakeApplier
from tests.install.skillstore.agent_helpers import catalog_skill
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.stubs import DEFAULT_STUBS, Behaviour, StubSpec, install_stubs
from yakiire.install.adapters import (
    ADAPTER_FACTORIES,
    AdapterDeps,
    build_adapters,
    detect_all,
    registered,
)
from yakiire.install.adapters import codex as codex_module
from yakiire.install.adapters import opencode as opencode_module
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import ClaudeAdapter
from yakiire.install.adapters.codex import CodexAdapter
from yakiire.install.adapters.opencode import OpenCodeAdapter
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.detect import NOT_FOUND
from yakiire.install.roots import Roots
from yakiire.install.runner import Runner
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    AgentId,
    OpResult,
    PlanOptions,
    ScopeRef,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def deps_for(world: TempWorld, applier: DirectoryApplier | None = None) -> AdapterDeps:
    return AdapterDeps(
        Runner(env=world.env, cwd=world.home),
        marketplace_current=lambda name: world.root / "market" / name,
        applier=applier,
    )


def test_the_table_maps_the_five_agent_ids_in_order(world: TempWorld) -> None:
    adapters = build_adapters(deps_for(world))
    assert tuple(adapters) == AGENT_IDS
    assert {agent: adapter.agent_id for agent, adapter in adapters.items()} == {
        agent: agent for agent in AGENT_IDS
    }


def test_the_table_picks_the_adapter_class_of_each_agent(world: TempWorld) -> None:
    adapters = build_adapters(deps_for(world))
    assert type(adapters["claude-code"]) is ClaudeAdapter
    assert type(adapters["codex"]) is CodexAdapter
    assert type(adapters["opencode"]) is OpenCodeAdapter
    assert type(adapters["cursor"]) is SkillsDirAdapter
    assert type(adapters["gemini"]) is SkillsDirAdapter


def test_every_adapter_of_the_table_reports_its_row_of_the_capability_table(
    world: TempWorld,
) -> None:
    for agent, adapter in build_adapters(deps_for(world)).items():
        assert adapter.capabilities() == CAPABILITIES[agent]


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_every_adapter_of_the_table_hands_its_ops_to_the_applier_it_was_built_with(
    world: TempWorld, agent: AgentId
) -> None:
    applier = FakeApplier()
    adapter = build_adapters(deps_for(world, applier))[agent]
    ops = adapter.plan_item(
        catalog_skill(), ScopeRef("user", world.home), Roots(world.home), PlanOptions()
    )
    assert len(ops) > 0
    for op in ops:
        assert adapter.apply(op) == OpResult(op, True)
    assert applier.ops == list(ops)


def test_the_table_is_a_read_only_mapping_of_exactly_the_five_ids() -> None:
    assert isinstance(ADAPTER_FACTORIES, MappingProxyType)
    assert tuple(ADAPTER_FACTORIES) == AGENT_IDS


def test_a_later_adapter_registers_through_the_same_table(world: TempWorld) -> None:
    built: list[AdapterDeps] = []

    def factory(deps: AdapterDeps) -> AgentAdapter:
        built.append(deps)
        return SkillsDirAdapter("cursor", deps.runner, applier=deps.applier)

    deps = deps_for(world)
    table = registered(ADAPTER_FACTORIES, "cursor", factory)
    adapters = build_adapters(deps, table)
    assert built == [deps]
    assert table["cursor"] is factory
    assert ADAPTER_FACTORIES["cursor"] is not factory
    assert tuple(table) == AGENT_IDS
    assert type(adapters["codex"]) is CodexAdapter
    assert type(adapters["opencode"]) is OpenCodeAdapter


@pytest.mark.parametrize(
    ("module", "others"),
    [
        (codex_module, ("cursor", "gemini", "opencode")),
        (opencode_module, ("cursor", "gemini", "codex")),
    ],
)
def test_the_codex_and_opencode_modules_know_no_other_adapter(
    module: ModuleType, others: tuple[str, ...]
) -> None:
    assert module.__file__ is not None
    text = Path(module.__file__).read_text().lower()
    assert [name for name in others if name in text] == []


def test_at_s03_22_an_empty_path_finds_no_agent_at_all(world: TempWorld) -> None:
    install_stubs(world)
    adapters = build_adapters(deps_for(world))
    found = detect_all(adapters, {**world.env, "PATH": ""})
    assert found == {agent: NOT_FOUND for agent in AGENT_IDS}
    assert not any(detection.found for detection in found.values())


def test_at_s03_22_a_missing_path_key_is_not_the_ambient_path(world: TempWorld) -> None:
    install_stubs(world)
    env = {name: value for name, value in world.env.items() if name != "PATH"}
    found = detect_all(build_adapters(deps_for(world)), env)
    assert not any(detection.found for detection in found.values())


def test_at_s03_22_every_installed_agent_is_found_with_its_own_version(world: TempWorld) -> None:
    install_stubs(world)
    found = detect_all(build_adapters(deps_for(world)), world.env)
    assert found == {
        "claude-code": AgentDetection(True, world.bin_dir / "claude", "2.1.332", True, None),
        "codex": AgentDetection(True, world.bin_dir / "codex", "0.167.1", True, None),
        "opencode": AgentDetection(True, world.bin_dir / "opencode", "1.14.33", True, None),
        "cursor": AgentDetection(
            True, world.bin_dir / "cursor-agent", "2026.04.17-787b533", True, None
        ),
        "gemini": AgentDetection(True, world.bin_dir / "gemini", "0.30.0", True, None),
    }


@pytest.mark.parametrize("behaviour", ["exit137", "selfkill"])
def test_at_s03_22_a_killed_opencode_is_found_but_not_runnable(
    world: TempWorld, behaviour: Behaviour
) -> None:
    install_stubs(world, [StubSpec("opencode", "1.14.33", behaviour)])
    found = detect_all(build_adapters(deps_for(world)), world.env)["opencode"]
    assert found == AgentDetection(True, world.bin_dir / "opencode", None, False, "killed")
    assert (found.found, found.runnable, found.reason) == (True, False, "killed")


@pytest.mark.parametrize("behaviour", ["exit137", "selfkill"])
def test_at_s03_22_a_killed_opencode_does_not_hide_the_other_agents(
    world: TempWorld, behaviour: Behaviour
) -> None:
    specs = [spec for spec in DEFAULT_STUBS if spec.name != "opencode"]
    install_stubs(world, [*specs, StubSpec("opencode", "1.14.33", behaviour)])
    found = detect_all(build_adapters(deps_for(world)), world.env)
    assert found["opencode"].reason == "killed"
    healthy = {agent: found[agent] for agent in AGENT_IDS if agent != "opencode"}
    assert all(d.found and d.runnable and d.version for d in healthy.values())


@pytest.mark.parametrize("behaviour", ["exit137", "selfkill"])
def test_at_s03_22_file_only_installs_still_proceed_for_a_killed_agent(
    world: TempWorld, behaviour: Behaviour
) -> None:
    install_stubs(world, [StubSpec("opencode", "1.14.33", behaviour)])
    applier = FakeApplier()
    adapter = build_adapters(deps_for(world, applier))["opencode"]
    detection = adapter.detect(world.env)
    assert (detection.found, detection.runnable, detection.reason) == (True, False, "killed")
    (op,) = adapter.plan_item(
        catalog_skill(), ScopeRef("user", world.home), Roots(world.home), PlanOptions()
    )
    assert adapter.apply(op) == OpResult(op, True)
    assert applier.ops == [op]
    assert (op.mode, op.targets) == ("skills-dir", (world.home / ".agents" / "skills" / "slugify",))
