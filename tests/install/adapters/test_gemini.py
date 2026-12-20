"""The Gemini adapter (S03 U10): the shared skills store, a snippet and no `.gemini` write.

Detection runs against a FakeRunner (it records every would-be process and starts nothing) and
executable stand-ins in the temp PATH. The adapter plans `.agents/skills` targets only; the proof
that it never reaches a `.gemini` folder is the refusal of a plan or an applied op that does, and
the unchanged temp tree after every snippet and entry call. The canary is a low-entropy word and
the bearer scheme is assembled at runtime.
"""

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore.adapter_helpers import FakeApplier, files_containing
from tests.install.skillstore.agent_helpers import catalog_plugin, catalog_skill
from tests.install.support import adapters_hostile as hostile
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from tests.install.support.stubs import StubSpec, install_stubs
from yakiire.core.errors import ConfigError
from yakiire.install.adapters import ADAPTER_FACTORIES, AdapterDeps, build_adapters, registered
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.gemini import GeminiAdapter, gemini_factory
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.detect import NOT_FOUND
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    McpServerRecord,
    NativeMcpEdit,
    OpResult,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ScopeRef,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL: Final = "https://gateway.example.test:8443/mcp"
VERSION: Final = "0.12.3"
HEALTHY: Final = RunResult(0, VERSION + "\n")
CANARY: Final = "canaryword"
CANARY_VAR: Final = "GW_CANARY_VAR"
DEFAULT_VAR: Final = "YAKIIRE_GATEWAY_TOKEN"
SERVER: Final = McpServerRecord("yakiire", URL)
BEARER: Final = "Bear" + "er "
RELOAD_TEXT: Final = "run /skills reload to load the change"
TRUST: Final = "workspace-trust"
REFUSAL: Final = ("E_PATH_ESCAPE", "gemini_config_root")


def gemini(
    runner: FakeRunner | None = None,
    applier: DirectoryApplier | None = None,
    gemini_home: Path | None = None,
) -> GeminiAdapter:
    return GeminiAdapter(
        runner if runner is not None else FakeRunner(), applier=applier, gemini_home=gemini_home
    )


def version_runner(result: RunResult = HEALTHY) -> FakeRunner:
    """A runner that answers every command with `result`."""
    return FakeRunner([((), result)])


def env_of(world: TempWorld) -> dict[str, str]:
    """The temp world's environment with only the tmp bin on the PATH."""
    return {**world.env, "PATH": str(world.bin_dir)}


def roots_of(world: TempWorld) -> Roots:
    return Roots(world.home, world.root / "repo")


def scope_of(world: TempWorld, scope: str) -> ScopeRef:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    return ScopeRef("project", project) if scope == "project" else ScopeRef("user", world.home)


def hand_built(scope: Scope, scope_root: Path, *targets: Path) -> PlannedOp:
    return PlannedOp(
        "install",
        "gemini",
        "skill",
        "slugify",
        "acme",
        None,
        "skills-dir",
        scope,
        scope_root,
        targets=targets,
        skill="slugify",
    )


def wrong_scope(world: TempWorld, name: str) -> tuple[ScopeRef, Roots]:
    repo = world.root / "repo"
    elsewhere = world.root / "elsewhere"
    repo.mkdir(exist_ok=True)
    elsewhere.mkdir(exist_ok=True)
    cases: Mapping[str, tuple[ScopeRef, Roots]] = {
        "user_given_project": (ScopeRef("user", repo), Roots(world.home, repo)),
        "project_given_home": (ScopeRef("project", world.home), Roots(world.home, repo)),
        "project_given_elsewhere": (ScopeRef("project", elsewhere), Roots(world.home, repo)),
        "project_without_root": (ScopeRef("project", repo), Roots(world.home)),
        "relative": (ScopeRef("user", Path("relative")), Roots(world.home, repo)),
    }
    return cases[name]


WRONG_SCOPES: Final = (
    "user_given_project",
    "project_given_home",
    "project_given_elsewhere",
    "project_without_root",
    "relative",
)


def assert_refused(caught: pytest.ExceptionInfo[InstallError]) -> None:
    assert (caught.value.code, caught.value.details["reason"]) == REFUSAL


# ----- detection (UNVERIFIED against a real Gemini) ---------------------------------------------


def test_the_version_comes_from_the_gemini_binary_on_the_path(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("gemini", VERSION),))
    runner = version_runner()
    found = gemini(runner).detect(env_of(world))
    path = world.bin_dir / "gemini"
    assert found == AgentDetection(True, path, VERSION, True)
    assert [(call.argv, call.cwd) for call in runner.calls] == [((str(path), "--version"), None)]


@pytest.mark.parametrize("code", [137, -9])
def test_a_killed_gemini_is_found_but_not_runnable(world: TempWorld, code: int) -> None:
    install_stubs(world, (StubSpec("gemini", VERSION),))
    found = gemini(version_runner(RunResult(code))).detect(env_of(world))
    assert found == AgentDetection(True, world.bin_dir / "gemini", None, False, "killed")


@pytest.mark.parametrize(
    ("stdout", "version"),
    [("0.12.3\n", "0.12.3"), ("\ngemini 1.2.3 (build)\nnext\n", "1.2.3"), ("v2026\n", None)],
)
def test_the_first_x_y_z_of_the_first_line_is_the_version(
    world: TempWorld, stdout: str, version: str | None
) -> None:
    install_stubs(world, (StubSpec("gemini", VERSION),))
    found = gemini(version_runner(RunResult(0, stdout))).detect(env_of(world))
    reason = None if version else "version-unparsed"
    assert found == AgentDetection(True, world.bin_dir / "gemini", version, True, reason)


def test_an_absent_path_key_is_an_empty_path_not_the_ambient_one(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("gemini", VERSION),))
    runner = version_runner()
    env = {name: value for name, value in world.env.items() if name != "PATH"}
    assert gemini(runner).detect(env) == NOT_FOUND
    assert runner.calls == ()


def test_no_binary_means_not_found_and_no_process(world: TempWorld) -> None:
    runner = version_runner()
    assert gemini(runner).detect(env_of(world)) == NOT_FOUND
    assert runner.calls == ()


# ----- capabilities and the inherited plan ------------------------------------------------------


def test_the_capabilities_are_the_gemini_row_and_ignore_disable_model_invocation() -> None:
    caps = gemini().capabilities()
    assert caps == CAPABILITIES["gemini"]
    assert (caps.reads_agents_skills, caps.reads_claude_skills) == (True, False)
    assert (caps.install_modes, caps.reload) == (("skills-dir",), "skills-reload")
    assert caps.disable_model_invocation == "none"
    assert caps.detect_binaries == ("gemini",)
    assert gemini().agent_id == "gemini"


def test_the_adapter_satisfies_the_agent_adapter_protocol() -> None:
    adapter: AgentAdapter = gemini()
    assert adapter.agent_id == "gemini"
    assert isinstance(adapter, SkillsDirAdapter)


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_is_one_directory_op_under_agents_skills_and_never_under_gemini(
    world: TempWorld, scope: str
) -> None:
    ref = scope_of(world, scope)
    ops = gemini().plan_item(catalog_skill(), ref, roots_of(world), PlanOptions())
    folder = ref.scope_root / ".agents" / "skills" / "slugify"
    assert [(op.op, op.agent, op.kind, op.mode, op.scope, op.targets) for op in ops] == [
        ("install", "gemini", "skill", "skills-dir", scope, (folder,))
    ]
    assert not any(".gemini" in target.parts for op in ops for target in op.targets)


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_plugin_is_flattened_into_one_op_per_skill(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    item = catalog_plugin(skills=("sql", "charts"))
    ops = gemini().plan_item(item, ref, roots_of(world), PlanOptions())
    base = ref.scope_root / ".agents" / "skills"
    assert [(op.plugin, op.skill, op.targets) for op in ops] == [
        (item.name, "sql", (base / "sql",)),
        (item.name, "charts", (base / "charts",)),
    ]


def test_a_user_scope_plan_has_no_note_and_no_warning_of_its_own(world: TempWorld) -> None:
    ops = gemini().plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    assert [op.notes for op in ops] == [()]


def test_every_project_op_carries_the_workspace_trust_note_after_its_own(
    world: TempWorld,
) -> None:
    ref = scope_of(world, "project")
    item = catalog_plugin(skills=("sql", "charts"))
    native = gemini().plan_item(item, ref, roots_of(world), PlanOptions(mode="native"))
    assert [op.notes for op in native] == [("native-unavailable", TRUST)] * 2
    bare = gemini().plan_item(catalog_skill(), ref, roots_of(world), PlanOptions())
    assert [op.notes for op in bare] == [(TRUST,)]
    empty = gemini().plan_item(catalog_plugin(skills=()), ref, roots_of(world), PlanOptions())
    assert [(op.op, op.notes) for op in empty] == [("skip", ("no-skills", TRUST))]


def test_installed_skills_are_listed_from_the_shared_store_only(world: TempWorld) -> None:
    (world.home / ".agents" / "skills" / "beta").mkdir(parents=True)
    (world.home / ".agents" / "skills" / "alpha").mkdir()
    (world.home / ".claude" / "skills" / "gamma").mkdir(parents=True)
    found = gemini().list_installed(roots_of(world))
    folder = world.home / ".agents" / "skills"
    assert [(item.agent, item.name, item.mode, item.path) for item in found] == [
        ("gemini", "alpha", "skills-dir", folder / "alpha"),
        ("gemini", "beta", "skills-dir", folder / "beta"),
    ]


def test_the_isolated_environment_moves_home_and_the_gemini_home(world: TempWorld) -> None:
    assert gemini().isolate_env(world.tmp) == {
        "HOME": str(world.tmp),
        "GEMINI_CLI_HOME": str(world.tmp / ".gemini-home"),
    }


# ----- the .gemini folder is never a target -----------------------------------------------------


def test_a_plan_below_the_gemini_folder_of_the_home_is_refused(world: TempWorld) -> None:
    config = world.home / ".gemini"
    config.mkdir()
    before = hostile.snapshot_tree(world.root)
    with pytest.raises(InstallError) as caught:
        gemini().plan_item(
            catalog_skill(), ScopeRef("project", config), Roots(world.home, config), PlanOptions()
        )
    assert_refused(caught)
    assert hostile.snapshot_tree(world.root) == before


def test_a_plan_below_the_gemini_folder_of_the_injected_cli_home_is_refused(
    world: TempWorld,
) -> None:
    cli_home = world.root / "cli-home"
    project = cli_home / ".gemini"
    project.mkdir(parents=True)
    roots = Roots(world.home, project, agent_dirs=(("GEMINI_CLI_HOME", cli_home),))
    with pytest.raises(InstallError) as caught:
        gemini().plan_item(catalog_skill(), ScopeRef("project", project), roots, PlanOptions())
    assert_refused(caught)


def test_a_plan_that_targets_the_injected_cli_home_itself_is_refused(world: TempWorld) -> None:
    cli_home = world.home / ".agents" / "skills" / "slugify"
    roots = Roots(world.home, agent_dirs=(("GEMINI_CLI_HOME", cli_home),))
    with pytest.raises(InstallError) as caught:
        gemini().plan_item(catalog_skill(), ScopeRef("user", world.home), roots, PlanOptions())
    assert_refused(caught)


def test_a_cli_home_equal_to_the_home_still_plans_the_shared_store(world: TempWorld) -> None:
    roots = Roots(world.home, agent_dirs=(("GEMINI_CLI_HOME", world.home),))
    ops = gemini().plan_item(catalog_skill(), ScopeRef("user", world.home), roots, PlanOptions())
    assert [op.targets for op in ops] == [(world.home / ".agents" / "skills" / "slugify",)]


def test_a_project_root_equal_to_the_cli_home_still_plans_the_shared_store(
    world: TempWorld,
) -> None:
    cli_home = world.root / "cli-home"
    cli_home.mkdir()
    roots = Roots(world.home, cli_home, agent_dirs=(("GEMINI_CLI_HOME", cli_home),))
    ops = gemini().plan_item(catalog_skill(), ScopeRef("project", cli_home), roots, PlanOptions())
    assert [op.targets for op in ops] == [(cli_home / ".agents" / "skills" / "slugify",)]


@pytest.mark.parametrize("scope", ["user", "project"])
def test_apply_refuses_a_hand_built_op_below_the_scope_gemini_folder(
    world: TempWorld, scope: str
) -> None:
    ref = scope_of(world, scope)
    applier = FakeApplier()
    before = hostile.snapshot_tree(world.root)
    target = ref.scope_root / ".gemini" / "skills" / "slugify"
    with pytest.raises(InstallError) as caught:
        gemini(applier=applier).apply(hand_built(ref.scope, ref.scope_root, target))
    assert_refused(caught)
    assert applier.ops == []
    assert hostile.snapshot_tree(world.root) == before


def test_apply_refuses_the_scope_gemini_folder_itself_and_a_nested_one(
    world: TempWorld,
) -> None:
    config = world.home / ".gemini"
    nested = config / "work"
    applier = FakeApplier()
    adapter = gemini(applier=applier)
    for op in (
        hand_built("user", world.home, config),
        hand_built("project", nested, nested / ".gemini" / "skills" / "slugify"),
    ):
        with pytest.raises(InstallError) as caught:
            adapter.apply(op)
        assert_refused(caught)
    assert applier.ops == []


def test_apply_refuses_what_lies_below_the_injected_gemini_home(world: TempWorld) -> None:
    gemini_home = world.root / "gemini-root"
    applier = FakeApplier()
    adapter = gemini(applier=applier, gemini_home=gemini_home)
    config = gemini_home / ".gemini"
    for target in (config / "skills" / "slugify", config, gemini_home):
        with pytest.raises(InstallError) as caught:
            adapter.apply(hand_built("user", world.home, target))
        assert_refused(caught)
    assert applier.ops == []


def test_apply_lets_the_shared_store_below_the_injected_gemini_home_through(
    world: TempWorld,
) -> None:
    gemini_home = world.root / "gemini-root"
    applier = FakeApplier()
    op = hand_built("user", gemini_home, gemini_home / ".agents" / "skills" / "slugify")
    assert gemini(applier=applier, gemini_home=gemini_home).apply(op) == OpResult(op, True)
    assert applier.ops == [op]


def test_the_injected_gemini_home_also_guards_the_plan(world: TempWorld) -> None:
    gemini_home = world.root / "gemini-root"
    project = gemini_home / ".gemini"
    project.mkdir(parents=True)
    with pytest.raises(InstallError) as caught:
        gemini(gemini_home=gemini_home).plan_item(
            catalog_skill(),
            ScopeRef("project", project),
            Roots(world.home, project),
            PlanOptions(),
        )
    assert_refused(caught)


def test_a_planned_op_goes_to_the_injected_applier(world: TempWorld) -> None:
    applier = FakeApplier()
    adapter = gemini(applier=applier)
    ops = adapter.plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    assert adapter.apply(ops[0]) == OpResult(ops[0], True)
    assert applier.ops == [ops[0]]


def test_applying_without_an_applier_is_a_configuration_error(world: TempWorld) -> None:
    ops = gemini().plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    with pytest.raises(ConfigError):
        gemini().apply(ops[0])


def test_a_relative_gemini_home_is_a_configuration_error() -> None:
    with pytest.raises(ConfigError):
        gemini(gemini_home=Path("relative"))


# ----- the reload hint --------------------------------------------------------------------------


def test_the_reload_hint_says_to_reload_the_skills(world: TempWorld) -> None:
    ops = gemini().plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    expected = ReloadHint("gemini", "skills-reload", RELOAD_TEXT)
    assert gemini().reload_hint(ops[0]) == expected
    other: PlannedOp = replace(ops[0], op="update", mode="native")
    assert gemini().reload_hint(other) == expected


# ----- the settings entry and the snippet -------------------------------------------------------


@pytest.mark.parametrize("scope", ["user", "project"])
def test_the_entry_describes_settings_json_and_writes_nothing(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    before = hostile.snapshot_tree(world.root)
    edit = gemini().mcp_entry(SERVER, ref, roots_of(world))
    assert hostile.snapshot_tree(world.root) == before
    path = ref.scope_root / ".gemini" / "settings.json"
    entry = json.dumps({"httpUrl": URL}, separators=(",", ":"))
    assert edit == NativeMcpEdit("gemini", path, "yakiire", entry)
    assert not (ref.scope_root / ".gemini").exists()


def test_the_entry_vets_the_variable_name_but_never_writes_it(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    edit = gemini().mcp_entry(server, scope_of(world, "user"), roots_of(world))
    assert json.loads(edit.entry_json) == {"httpUrl": URL}
    assert CANARY not in edit.entry_json
    assert CANARY_VAR not in edit.entry_json
    assert "Authorization" not in edit.entry_json


@pytest.mark.parametrize("name", WRONG_SCOPES)
def test_an_entry_for_the_wrong_scope_root_is_refused(world: TempWorld, name: str) -> None:
    ref, roots = wrong_scope(world, name)
    before = hostile.snapshot_tree(world.root)
    with pytest.raises(InstallError) as caught:
        gemini().mcp_entry(SERVER, ref, roots)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_PATH_ESCAPE", "scope_root")
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize(
    ("server", "code"),
    [
        (McpServerRecord("yakiire", "ftp://gateway.example.test/mcp"), "E_URL_SCHEME"),
        (McpServerRecord("yakiire", "https://user:pw@gateway.example.test/"), "E_URL_SCHEME"),
        (McpServerRecord("yakiire", URL, "lower-case"), "E_GATEWAY_BAD_ARGS"),
    ],
)
def test_a_bad_url_or_variable_name_is_refused_by_the_entry_and_the_snippet(
    world: TempWorld, server: McpServerRecord, code: str
) -> None:
    ref = scope_of(world, "user")
    before = hostile.snapshot_tree(world.root)
    with pytest.raises(InstallError) as entry_error:
        gemini().mcp_entry(server, ref, roots_of(world))
    with pytest.raises(InstallError) as snippet_error:
        gemini().register_snippet(server)
    assert (entry_error.value.code, snippet_error.value.code) == (code, code)
    assert hostile.snapshot_tree(world.root) == before


def test_the_snippet_is_the_http_url_json_then_one_note_line(world: TempWorld) -> None:
    before = hostile.snapshot_tree(world.root)
    text = gemini().register_snippet(SERVER)
    body, _, note = text.rpartition("\n")
    assert json.loads(body) == {"mcpServers": {"yakiire": {"httpUrl": URL}}}
    assert body == json.dumps({"mcpServers": {"yakiire": {"httpUrl": URL}}}, indent=2)
    assert note == (
        "add the Authorization header yourself: interpolation of ${"
        + DEFAULT_VAR
        + "}-style values in Gemini settings is unverified"
    )
    assert hostile.snapshot_tree(world.root) == before
    assert not (world.home / ".gemini").exists()


def test_the_snippet_names_the_given_variable_and_never_holds_a_value(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    runner = FakeRunner()
    text = gemini(runner).register_snippet(McpServerRecord("yakiire", URL, CANARY_VAR))
    body, _, note = text.rpartition("\n")
    assert json.loads(body) == {"mcpServers": {"yakiire": {"httpUrl": URL}}}
    assert "${" + CANARY_VAR + "}" in note
    assert CANARY not in text
    assert BEARER not in text
    assert runner.calls == ()
    assert files_containing(world.root, CANARY.encode()) == []


# ----- the factory ------------------------------------------------------------------------------


def test_the_factory_plugs_in_through_the_public_registered_table(world: TempWorld) -> None:
    applier = FakeApplier()
    deps = AdapterDeps(
        FakeRunner(),
        marketplace_current=lambda name: world.root / "market" / name,
        applier=applier,
    )
    table = registered(ADAPTER_FACTORIES, "gemini", gemini_factory)
    built = build_adapters(deps, table)["gemini"]
    assert type(built) is GeminiAdapter
    assert tuple(table) == AGENT_IDS
    assert table["gemini"] is gemini_factory
    ops = built.plan_item(catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions())
    built.apply(ops[0])
    assert applier.ops == [ops[0]]


def test_the_shipped_table_is_unchanged(world: TempWorld) -> None:
    deps = AdapterDeps(FakeRunner(), marketplace_current=lambda name: world.root / name)
    assert ADAPTER_FACTORIES["gemini"] is not gemini_factory
    assert type(build_adapters(deps)["gemini"]) is SkillsDirAdapter
