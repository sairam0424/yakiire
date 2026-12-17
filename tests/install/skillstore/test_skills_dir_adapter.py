"""The skills_dir adapter (and the Claude adapter for skills): what a plan looks like per agent.

A bare skill is a real directory under `.agents/skills` for every agent that reads it and a
relative symlink under `.claude/skills` for Claude; a plugin is flattened into one op per skill
for every agent but Claude (which installs it natively); the capability rows, the reload hints and
the isolation environment come from the one table."""

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.skillstore.agent_helpers import catalog_plugin, catalog_skill
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.core.errors import ConfigError
from yakiire.install.adapters.base import NATIVE_UPDATE_MESSAGE, DirectoryApplier
from yakiire.install.adapters.claude import ClaudeAdapter
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots, is_within
from yakiire.install.seam import (
    AGENT_IDS,
    AgentId,
    CatalogItem,
    McpServerRecord,
    ModeRequest,
    OpKind,
    OpResult,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)
from yakiire.install.skillstore.links import link_text

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

OTHERS: tuple[AgentId, ...] = ("codex", "opencode", "cursor", "gemini")


class FakeApplier:
    def __init__(self) -> None:
        self.ops: list[PlannedOp] = []

    def apply(self, op: PlannedOp) -> OpResult:
        self.ops.append(op)
        return OpResult(op, True)


def adapter_for(agent: AgentId, applier: DirectoryApplier | None = None) -> SkillsDirAdapter:
    runner = FakeRunner()
    if agent == "claude-code":
        return ClaudeAdapter(
            runner, marketplace_current=lambda name: Path("/unused") / name, applier=applier
        )
    return SkillsDirAdapter(agent, runner, applier=applier)


def scope_of(world: TempWorld, scope: str) -> ScopeRef:
    if scope == "user":
        return ScopeRef("user", world.home)
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    return ScopeRef("project", project)


def plan(
    agent: AgentId,
    world: TempWorld,
    item: CatalogItem,
    scope: str = "user",
    mode: ModeRequest = "auto",
) -> tuple[PlannedOp, ...]:
    ref = scope_of(world, scope)
    options = PlanOptions(mode=mode)
    return adapter_for(agent).plan_item(item, ref, Roots(world.home, world.root / "repo"), options)


@pytest.mark.parametrize("agent", OTHERS)
@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_is_a_real_directory_op_under_agents_skills(
    world: TempWorld, agent: AgentId, scope: str
) -> None:
    (op,) = plan(agent, world, catalog_skill(), scope)
    root = scope_of(world, scope).scope_root
    assert (op.op, op.mode, op.kind, op.skill, op.plugin) == (
        "install",
        "skills-dir",
        "skill",
        "slugify",
        None,
    )
    assert op.agent == agent
    assert (op.scope, op.scope_root) == (scope, root)
    assert op.targets == (root / ".agents" / "skills" / "slugify",)
    assert op.notes == ()


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_for_claude_is_a_relative_link_to_the_shared_folder(
    world: TempWorld, scope: str
) -> None:
    (op,) = plan("claude-code", world, catalog_skill(), scope)
    root = scope_of(world, scope).scope_root
    assert op.mode == "symlink"
    assert op.targets == (
        root / ".claude" / "skills" / "slugify",
        root / ".agents" / "skills" / "slugify",
    )
    assert op.notes == ("link:../../.agents/skills/slugify",)
    assert op.notes[0] == "link:" + link_text(".claude/skills", ".agents/skills", "slugify")


def test_a_project_plan_never_lands_in_the_home(world: TempWorld) -> None:
    for agent in AGENT_IDS:
        for op in plan(agent, world, catalog_skill(), "project"):
            assert not any(is_within(world.home, target) for target in op.targets)
            assert all(is_within(world.root / "repo", target) for target in op.targets)


@pytest.mark.parametrize("agent", OTHERS)
def test_a_plugin_is_flattened_into_one_op_per_skill(world: TempWorld, agent: AgentId) -> None:
    ops = plan(agent, world, catalog_plugin(skills=("sql", "charts")))
    assert [(op.kind, op.plugin, op.skill, op.mode) for op in ops] == [
        ("plugin", "data-analyst", "sql", "skills-dir"),
        ("plugin", "data-analyst", "charts", "skills-dir"),
    ]
    assert [op.targets for op in ops] == [
        (world.home / ".agents" / "skills" / "sql",),
        (world.home / ".agents" / "skills" / "charts",),
    ]
    assert {op.marketplace for op in ops} == {"acme"}


def test_a_plugin_without_skills_is_one_skip_op(world: TempWorld) -> None:
    (op,) = plan("codex", world, catalog_plugin(skills=()))
    assert (op.op, op.notes, op.targets) == ("skip", ("no-skills",), ())


def test_a_native_request_on_an_agent_without_a_native_plugin_is_flattened_with_a_note(
    world: TempWorld,
) -> None:
    ops = plan("opencode", world, catalog_plugin(skills=("sql",)), mode="native")
    assert [op.mode for op in ops] == ["skills-dir"]
    assert ops[0].notes == ("native-unavailable",)


def test_claude_flattens_a_plugin_into_links_only_when_skills_dir_is_asked_for(
    world: TempWorld,
) -> None:
    ops = plan("claude-code", world, catalog_plugin(skills=("sql",)), mode="skills-dir")
    assert [(op.mode, op.skill) for op in ops] == [("symlink", "sql")]
    (native,) = plan("claude-code", world, catalog_plugin(skills=("sql",)))
    assert native.mode == "native"


@pytest.mark.parametrize(
    "bad", ["../evil", "Bad Name", "", "a" * 65, "a--b", "-a", "a/b", ".hidden"]
)
def test_a_skill_name_that_is_not_a_plain_skill_name_is_refused(world: TempWorld, bad: str) -> None:
    agents: tuple[AgentId, ...] = ("codex", "claude-code")
    for agent in agents:
        with pytest.raises(InstallError) as caught:
            plan(agent, world, catalog_skill(name=bad))
        assert caught.value.code == "E_SKILL_INVALID"
        with pytest.raises(InstallError):
            plan(agent, world, catalog_plugin(skills=("ok", bad)), mode="skills-dir")


@pytest.mark.parametrize("bad", ["Z" * 300, "-" + "z" * 64, "a" * 65])
def test_the_skill_name_error_shows_at_most_the_first_forty_characters(
    world: TempWorld, bad: str
) -> None:
    with pytest.raises(InstallError) as caught:
        plan("codex", world, catalog_skill(name=bad))
    assert repr(bad[:40]) in caught.value.message
    assert bad not in caught.value.message
    assert bad[:41] not in caught.value.message


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_capabilities_are_the_rows_of_the_one_table(agent: AgentId) -> None:
    assert adapter_for(agent).capabilities() == CAPABILITIES[agent]
    assert adapter_for(agent).agent_id == agent


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_the_reload_hint_is_the_one_of_the_table(world: TempWorld, agent: AgentId) -> None:
    (op, *_) = plan(agent, world, catalog_skill())
    hint = adapter_for(agent).reload_hint(op)
    assert (hint.agent, hint.kind) == (agent, CAPABILITIES[agent].reload)
    assert hint.message.strip()


def test_a_claude_plugin_update_says_a_restart_is_required(world: TempWorld) -> None:
    (op,) = plan("claude-code", world, catalog_plugin())
    hint = adapter_for("claude-code").reload_hint(replace(op, op="update"))
    assert "restart" in hint.message.lower()


@pytest.mark.parametrize("kind", ["update", "repair"])
def test_a_native_update_or_repair_says_a_restart_is_required(
    world: TempWorld, kind: OpKind
) -> None:
    (op,) = plan("claude-code", world, catalog_plugin())
    hint = adapter_for("claude-code").reload_hint(replace(op, op=kind))
    assert hint.message == NATIVE_UPDATE_MESSAGE


def test_an_install_or_a_directory_update_does_not_get_the_native_restart_message(
    world: TempWorld,
) -> None:
    (native,) = plan("claude-code", world, catalog_plugin())
    (link,) = plan("claude-code", world, catalog_skill())
    adapter = adapter_for("claude-code")
    assert adapter.reload_hint(native).message != NATIVE_UPDATE_MESSAGE
    assert adapter.reload_hint(replace(link, op="update")).message != NATIVE_UPDATE_MESSAGE
    assert adapter.reload_hint(replace(link, op="repair")).message != NATIVE_UPDATE_MESSAGE


ISOLATION = {
    "claude-code": {"CLAUDE_CONFIG_DIR", "HOME"},
    "codex": {"CODEX_HOME", "HOME"},
    "opencode": {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"},
    "cursor": {"HOME"},
    "gemini": {"GEMINI_CLI_HOME", "HOME"},
}


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_isolate_env_points_every_variable_of_the_agent_into_the_given_folder(
    tmp_path: Path, agent: AgentId
) -> None:
    env = adapter_for(agent).isolate_env(tmp_path)
    assert set(env) == ISOLATION[agent]
    assert all(is_within(tmp_path, Path(value)) for value in env.values())


def test_claude_config_dir_is_the_folder_the_claude_adapter_reads_installs_from(
    tmp_path: Path,
) -> None:
    env = adapter_for("claude-code").isolate_env(tmp_path)
    assert env == {"HOME": str(tmp_path), "CLAUDE_CONFIG_DIR": str(tmp_path / ".claude")}
    plugins = Path(env["CLAUDE_CONFIG_DIR"]) / "plugins"
    plugins.mkdir(parents=True)
    registry = {
        "version": 2,
        "plugins": {
            "probe@mk": [{"scope": "user", "installPath": "/cache/probe/1", "version": "1"}]
        },
    }
    (plugins / "installed_plugins.json").write_text(json.dumps(registry))
    items = adapter_for("claude-code").list_installed(Roots(Path(env["HOME"])))
    assert [(item.kind, item.name) for item in items] == [("plugin", "probe")]


@pytest.mark.parametrize("blocker", ["file", "link-to-file"])
def test_a_file_in_place_of_a_skills_folder_lists_nothing(world: TempWorld, blocker: str) -> None:
    agents = world.home / ".agents"
    agents.mkdir()
    if blocker == "file":
        (agents / "skills").write_text("not a folder")
    else:
        target = world.root / "plain-file"
        target.write_text("not a folder")
        (agents / "skills").symlink_to(target)
    assert adapter_for("codex").list_installed(Roots(world.home)) == ()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a folder whose mode is 000")
def test_an_unreadable_skills_folder_lists_nothing(world: TempWorld) -> None:
    folder = world.home / ".agents" / "skills"
    (folder / "foo").mkdir(parents=True)
    folder.chmod(0o000)
    try:
        assert adapter_for("codex").list_installed(Roots(world.home)) == ()
    finally:
        folder.chmod(0o700)
    assert [item.name for item in adapter_for("codex").list_installed(Roots(world.home))] == ["foo"]


def test_list_installed_reads_the_roots_each_agent_reads(world: TempWorld) -> None:
    project = world.root / "repo"
    for rel in (".agents/skills/foo", ".claude/skills/real"):
        (world.home / rel).mkdir(parents=True)
    (world.home / ".claude" / "skills" / "bar").symlink_to("../../.agents/skills/foo")
    (project / ".agents" / "skills" / "pfoo").mkdir(parents=True)
    (world.home / ".agents" / "skills" / "stray.txt").write_text("not a skill")
    roots = Roots(world.home, project)

    def seen(agent: AgentId) -> list[tuple[str, str]]:
        return [(item.name, item.mode) for item in adapter_for(agent).list_installed(roots)]

    assert seen("codex") == [("foo", "skills-dir"), ("pfoo", "skills-dir")]
    assert seen("claude-code") == [("bar", "symlink"), ("real", "skills-dir")]
    assert seen("opencode") == [
        ("foo", "skills-dir"),
        ("bar", "symlink"),
        ("real", "skills-dir"),
        ("pfoo", "skills-dir"),
    ]
    item = adapter_for("codex").list_installed(roots)[0]
    assert (item.agent, item.kind, item.path) == (
        "codex",
        "skill",
        world.home / ".agents" / "skills" / "foo",
    )


def test_an_absent_skills_root_lists_nothing(world: TempWorld) -> None:
    assert adapter_for("gemini").list_installed(Roots(world.home)) == ()


def test_a_directory_op_is_applied_by_the_injected_applier(world: TempWorld) -> None:
    applier = FakeApplier()
    adapter = adapter_for("codex", applier)
    (op,) = plan("codex", world, catalog_skill())
    assert adapter.apply(op) == OpResult(op, True)
    assert applier.ops == [op]


def test_a_directory_op_without_an_applier_is_a_loud_error(world: TempWorld) -> None:
    (op,) = plan("codex", world, catalog_skill())
    with pytest.raises(ConfigError):
        adapter_for("codex").apply(op)


def test_the_mcp_entry_default_is_none_for_a_plain_skills_dir_agent(world: TempWorld) -> None:
    adapter = adapter_for("codex")
    assert (
        adapter.mcp_entry(
            McpServerRecord("gw", "http://x"), scope_of(world, "user"), Roots(world.home)
        )
        is None
    )
    assert os.fspath(world.home)
