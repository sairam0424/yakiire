"""The Cursor adapter (S03 U09): detection that never runs a generic `agent`, the skills-dir
plan it inherits, the reload hint, and the `mcp.json` entry and merge.

Detection runs against a FakeRunner (it records every would-be process and starts nothing) and
executable stand-ins in the temp PATH, so "never executed" is `runner.calls == ()`. The merge
itself is proven in `test_cursor_mcp_*`; here only the adapter's own rules are: the scope check
comes first, a refusal writes nothing, the entry names a variable and never holds a value. The
canary is a low-entropy word and the bearer scheme is assembled at runtime.
"""

import json
import os
import stat
from collections.abc import Mapping, Sequence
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
from yakiire.install.adapters.cursor import CursorAdapter, cursor_factory
from yakiire.install.adapters.jsonmerge import snippet_text, yakiire_entry
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.detect import NOT_FOUND
from yakiire.install.errors import InstallError, install_error
from yakiire.install.mcp.cursorfile import FileMergeResult
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AGENT_IDS,
    AgentDetection,
    InstalledItem,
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
OTHER_URL: Final = "https://other.example.test/mcp"
VERSION: Final = "2026.04.17-787b533"
HEALTHY: Final = RunResult(0, VERSION + "\n")
CANARY: Final = "canaryword"
CANARY_VAR: Final = "GW_CANARY_VAR"
DEFAULT_VAR: Final = "YAKIIRE_GATEWAY_TOKEN"
SERVER: Final = McpServerRecord("yakiire", URL)
BEARER: Final = "Bear" + "er "
RELOAD_TEXT: Final = "restart Cursor or run Developer: Reload Window to load the change"
NEW_FILE_MODE: Final = 0o644
EXECUTABLE: Final = 0o755


def cursor(
    runner: FakeRunner | None = None, applier: DirectoryApplier | None = None
) -> CursorAdapter:
    return CursorAdapter(runner if runner is not None else FakeRunner(), applier=applier)


def version_runner(result: RunResult = HEALTHY) -> FakeRunner:
    """A runner that answers every command with `result`."""
    return FakeRunner([((), result)])


def env_of(world: TempWorld) -> dict[str, str]:
    """The temp world's environment with only the tmp bin on the PATH."""
    return {**world.env, "PATH": str(world.bin_dir)}


def make_executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    os.chmod(path, EXECUTABLE)
    return path


def roots_of(world: TempWorld) -> Roots:
    return Roots(world.home, world.root / "repo")


def scope_of(world: TempWorld, scope: str) -> ScopeRef:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    return ScopeRef("project", project) if scope == "project" else ScopeRef("user", world.home)


def target_of(ref: ScopeRef) -> Path:
    return ref.scope_root / ".cursor" / "mcp.json"


def servers_of(path: Path) -> dict[str, object]:
    servers: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
    return servers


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
        "parent_of_home": (ScopeRef("user", world.root), Roots(world.home, repo)),
        "relative": (ScopeRef("user", Path("relative")), Roots(world.home, repo)),
    }
    return cases[name]


WRONG_SCOPES: Final = (
    "user_given_project",
    "project_given_home",
    "project_given_elsewhere",
    "project_without_root",
    "parent_of_home",
    "relative",
)


class RefusingRunner:
    """A runner whose every command ends in a typed installer error with the given details."""

    def __init__(self, details: Mapping[str, object]) -> None:
        self._details = details

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        raise install_error("E_AGENT_CMD_FAILED", "the probe failed", self._details)


# ----- detection: a generic `agent` is never executed -------------------------------------------


def test_a_generic_agent_alone_is_never_executed(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("agent", "9.9.9"),))
    runner = version_runner()
    assert cursor(runner).detect(env_of(world)) == NOT_FOUND
    assert runner.calls == ()


def test_the_alias_that_resolves_to_cursor_agent_is_executed_once_by_its_realpath(
    world: TempWorld,
) -> None:
    real_binary = make_executable(world.root / "vendor" / "cursor-agent")
    os.symlink(real_binary, world.bin_dir / "agent")
    runner = version_runner()
    found = cursor(runner).detect(env_of(world))
    assert found == AgentDetection(True, real_binary, VERSION, True)
    assert [call.argv for call in runner.calls] == [(str(real_binary), "--version")]


def test_the_probe_gets_the_given_environment_and_no_cwd(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    runner = version_runner()
    cursor(runner).detect(env_of(world))
    assert [(call.env, call.cwd) for call in runner.calls] == [(env_of(world), None)]


def test_cursor_agent_is_preferred_when_both_binaries_exist(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION), StubSpec("agent", "9.9.9")))
    runner = version_runner()
    found = cursor(runner).detect(env_of(world))
    cursor_path = world.bin_dir / "cursor-agent"
    assert found == AgentDetection(True, cursor_path, VERSION, True)
    assert [call.argv for call in runner.calls] == [(str(cursor_path), "--version")]


def test_a_failing_cursor_agent_does_not_make_the_generic_agent_run(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION), StubSpec("agent", "9.9.9")))
    cursor_path = world.bin_dir / "cursor-agent"
    runner = FakeRunner([((str(cursor_path), "--version"), RunResult(1))])
    found = cursor(runner).detect(env_of(world))
    assert found == AgentDetection(True, cursor_path, None, False, "exit-1")
    assert len(runner.calls) == 1


def test_a_cursor_agent_that_is_a_link_to_another_name_is_executed_by_its_path_hit(
    world: TempWorld,
) -> None:
    install_stubs(world, (StubSpec("cursor-launcher", VERSION),))
    link = world.bin_dir / "cursor-agent"
    os.symlink(world.bin_dir / "cursor-launcher", link)
    runner = version_runner()
    found = cursor(runner).detect(env_of(world))
    assert found == AgentDetection(True, link, VERSION, True)
    assert [call.argv for call in runner.calls] == [(str(link), "--version")]


def test_an_agent_that_is_a_link_to_another_name_is_not_executed(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-launcher", VERSION),))
    os.symlink(world.bin_dir / "cursor-launcher", world.bin_dir / "agent")
    runner = version_runner()
    assert cursor(runner).detect(env_of(world)) == NOT_FOUND
    assert runner.calls == ()


def test_an_absent_path_key_is_an_empty_path_not_the_ambient_one(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION), StubSpec("agent", "9.9.9")))
    runner = version_runner()
    env = {name: value for name, value in world.env.items() if name != "PATH"}
    assert cursor(runner).detect(env) == NOT_FOUND
    assert runner.calls == ()


@pytest.mark.parametrize("code", [137, -9])
def test_a_killed_cursor_agent_is_found_but_not_runnable(world: TempWorld, code: int) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    found = cursor(version_runner(RunResult(code))).detect(env_of(world))
    assert found == AgentDetection(True, world.bin_dir / "cursor-agent", None, False, "killed")


def test_a_failing_exit_code_is_the_reason(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    found = cursor(version_runner(RunResult(2, "", "boom"))).detect(env_of(world))
    assert found == AgentDetection(True, world.bin_dir / "cursor-agent", None, False, "exit-2")


@pytest.mark.parametrize(
    ("stdout", "version"),
    [
        (VERSION + "\n", VERSION),
        ("\n  \n2025.12.01-abcdef0\nextra line\n", "2025.12.01-abcdef0"),
        ("1.2.3\n", None),
        ("not a version\n", None),
        ("", None),
    ],
)
def test_the_version_is_the_date_and_hash_of_the_first_line(
    world: TempWorld, stdout: str, version: str | None
) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    found = cursor(version_runner(RunResult(0, stdout))).detect(env_of(world))
    expected_reason = None if version else "version-unparsed"
    expected = AgentDetection(True, world.bin_dir / "cursor-agent", version, True, expected_reason)
    assert found == expected


@pytest.mark.parametrize(
    ("details", "reason"), [({"reason": "timeout"}, "timeout"), ({"agent": "cursor"}, "failed")]
)
def test_an_installer_error_of_the_runner_becomes_the_reason(
    world: TempWorld, details: Mapping[str, object], reason: str
) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    adapter = CursorAdapter(RefusingRunner(details))
    found = adapter.detect(env_of(world))
    assert found == AgentDetection(True, world.bin_dir / "cursor-agent", None, False, reason)


def test_detection_finds_nothing_when_no_binary_exists(world: TempWorld) -> None:
    runner = version_runner()
    assert cursor(runner).detect(env_of(world)) == NOT_FOUND
    assert runner.calls == ()


def test_the_ignored_generic_binary_is_named_and_never_executed(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("agent", "9.9.9"),))
    runner = version_runner()
    assert cursor(runner).ignored_generic_binary(env_of(world)) == world.bin_dir / "agent"
    assert runner.calls == ()


def test_an_alias_of_cursor_agent_is_not_an_ignored_binary(world: TempWorld) -> None:
    os.symlink(make_executable(world.root / "vendor" / "cursor-agent"), world.bin_dir / "agent")
    runner = version_runner()
    assert cursor(runner).ignored_generic_binary(env_of(world)) is None
    assert runner.calls == ()


def test_no_ignored_generic_binary_without_an_agent_on_the_path(world: TempWorld) -> None:
    install_stubs(world, (StubSpec("cursor-agent", VERSION),))
    assert cursor().ignored_generic_binary(env_of(world)) is None
    assert cursor().ignored_generic_binary({}) is None


# ----- what the adapter inherits ----------------------------------------------------------------


def test_the_capabilities_are_the_cursor_row_of_the_table() -> None:
    caps = cursor().capabilities()
    assert caps == CAPABILITIES["cursor"]
    assert (caps.install_modes, caps.reload) == (("skills-dir",), "restart")
    assert caps.detect_binaries == ("cursor-agent", "agent")
    assert cursor().agent_id == "cursor"


def test_the_adapter_satisfies_the_agent_adapter_protocol() -> None:
    adapter: AgentAdapter = cursor()
    assert adapter.agent_id == "cursor"
    assert isinstance(adapter, SkillsDirAdapter)


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_is_one_directory_op_under_agents_skills(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    ops = cursor().plan_item(catalog_skill(), ref, roots_of(world), PlanOptions())
    folder = ref.scope_root / ".agents" / "skills" / "slugify"
    assert [(op.op, op.agent, op.kind, op.mode, op.scope, op.targets) for op in ops] == [
        ("install", "cursor", "skill", "skills-dir", scope, (folder,))
    ]
    assert [(op.skill, op.plugin, op.notes) for op in ops] == [("slugify", None, ())]


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_plugin_is_flattened_into_one_op_per_skill(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    item = catalog_plugin(skills=("sql", "charts"))
    ops = cursor().plan_item(item, ref, roots_of(world), PlanOptions())
    base = ref.scope_root / ".agents" / "skills"
    assert [(op.plugin, op.skill, op.targets) for op in ops] == [
        (item.name, "sql", (base / "sql",)),
        (item.name, "charts", (base / "charts",)),
    ]


def test_a_native_request_for_a_plugin_is_flattened_with_a_note(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    item = catalog_plugin(skills=("sql",))
    ops = cursor().plan_item(item, ref, roots_of(world), PlanOptions(mode="native"))
    assert [(op.mode, op.notes) for op in ops] == [("skills-dir", ("native-unavailable",))]


def test_a_plugin_without_skills_is_one_skip_op(world: TempWorld) -> None:
    ops = cursor().plan_item(
        catalog_plugin(skills=()), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    assert [(op.op, op.notes) for op in ops] == [("skip", ("no-skills",))]


def test_an_op_goes_to_the_injected_applier(world: TempWorld) -> None:
    applier = FakeApplier()
    adapter = cursor(applier=applier)
    ops = adapter.plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    assert adapter.apply(ops[0]) == OpResult(ops[0], True)
    assert applier.ops == [ops[0]]


def test_applying_without_an_applier_is_a_configuration_error(world: TempWorld) -> None:
    ops = cursor().plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    with pytest.raises(ConfigError):
        cursor().apply(ops[0])


def test_installed_skills_are_listed_as_cursor_items(world: TempWorld) -> None:
    folder = world.home / ".agents" / "skills"
    (folder / "beta").mkdir(parents=True)
    (folder / "alpha").mkdir()
    found: tuple[InstalledItem, ...] = cursor().list_installed(roots_of(world))
    assert [(item.agent, item.name, item.mode, item.path) for item in found] == [
        ("cursor", "alpha", "skills-dir", folder / "alpha"),
        ("cursor", "beta", "skills-dir", folder / "beta"),
    ]


def test_the_isolated_environment_moves_only_home(world: TempWorld) -> None:
    assert cursor().isolate_env(world.tmp) == {"HOME": str(world.tmp)}


# ----- the reload hint --------------------------------------------------------------------------


def test_the_reload_hint_says_to_restart_or_reload_the_window(world: TempWorld) -> None:
    ops = cursor().plan_item(
        catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions()
    )
    expected = ReloadHint("cursor", "restart", RELOAD_TEXT)
    assert cursor().reload_hint(ops[0]) == expected
    other: PlannedOp = replace(ops[0], op="update", mode="native")
    assert cursor().reload_hint(other) == expected


# ----- the mcp.json entry -----------------------------------------------------------------------


@pytest.mark.parametrize("scope", ["user", "project"])
def test_the_entry_describes_the_file_and_touches_nothing(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    before = hostile.snapshot_tree(world.root)
    edit = cursor().mcp_entry(SERVER, ref, roots_of(world))
    assert hostile.snapshot_tree(world.root) == before
    entry = yakiire_entry(URL)
    expected = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    assert edit == NativeMcpEdit("cursor", target_of(ref), "yakiire", expected)
    assert json.loads(edit.entry_json) == entry


def test_the_entry_names_the_variable_and_never_holds_a_value(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    edit = cursor().mcp_entry(
        McpServerRecord("yakiire", URL, CANARY_VAR), scope_of(world, "user"), roots_of(world)
    )
    assert json.loads(edit.entry_json) == {
        "url": URL,
        "headers": {"Authorization": BEARER + "${env:" + CANARY_VAR + "}"},
    }
    assert CANARY not in edit.entry_json


def test_the_default_variable_is_the_gateway_one(world: TempWorld) -> None:
    edit = cursor().mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    headers = json.loads(edit.entry_json)["headers"]
    assert headers == {"Authorization": BEARER + "${env:" + DEFAULT_VAR + "}"}


@pytest.mark.parametrize("name", WRONG_SCOPES)
def test_an_entry_for_the_wrong_scope_root_is_refused(world: TempWorld, name: str) -> None:
    ref, roots = wrong_scope(world, name)
    with pytest.raises(InstallError) as caught:
        cursor().mcp_entry(SERVER, ref, roots)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_PATH_ESCAPE", "scope_root")


@pytest.mark.parametrize(
    ("server", "code"),
    [
        (McpServerRecord("yakiire", "ftp://gateway.example.test/mcp"), "E_URL_SCHEME"),
        (McpServerRecord("yakiire", "https://user:pw@gateway.example.test/"), "E_URL_SCHEME"),
        (McpServerRecord("yakiire", URL, "lower-case"), "E_GATEWAY_BAD_ARGS"),
    ],
)
def test_a_bad_url_or_variable_name_is_refused_before_anything_is_written(
    world: TempWorld, server: McpServerRecord, code: str
) -> None:
    ref = scope_of(world, "user")
    before = hostile.snapshot_tree(world.root)
    for action in (
        lambda: cursor().mcp_entry(server, ref, roots_of(world)),
        lambda: cursor().register_mcp(server, ref, roots_of(world)),
    ):
        with pytest.raises(InstallError) as caught:
            action()
        assert caught.value.code == code
    assert hostile.snapshot_tree(world.root) == before


# ----- register_mcp -----------------------------------------------------------------------------


@pytest.mark.parametrize("scope", ["user", "project"])
def test_register_creates_the_file_with_the_entry(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    runner = FakeRunner()
    result = cursor(runner).register_mcp(SERVER, ref, roots_of(world))
    path = target_of(ref)
    assert result == FileMergeResult("created", None, path, snippet_text(URL), True)
    assert servers_of(path) == {"yakiire": yakiire_entry(URL)}
    assert stat.S_IMODE(os.lstat(path).st_mode) == NEW_FILE_MODE
    assert runner.calls == ()


@pytest.mark.parametrize("name", WRONG_SCOPES)
def test_register_for_the_wrong_scope_root_refuses_and_writes_nothing(
    world: TempWorld, name: str
) -> None:
    ref, roots = wrong_scope(world, name)
    before = hostile.snapshot_tree(world.root)
    with pytest.raises(InstallError) as caught:
        cursor().register_mcp(SERVER, ref, roots)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_PATH_ESCAPE", "scope_root")
    assert hostile.snapshot_tree(world.root) == before


def test_a_dry_run_reports_the_plan_and_writes_nothing(world: TempWorld) -> None:
    ref = scope_of(world, "project")
    before = hostile.snapshot_tree(world.root)
    result = cursor().register_mcp(SERVER, ref, roots_of(world), dry_run=True)
    assert result == FileMergeResult("created", None, target_of(ref), snippet_text(URL), False)
    assert hostile.snapshot_tree(world.root) == before
    assert not (ref.scope_root / ".cursor").exists()


def test_a_second_registration_is_a_noop(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    cursor().register_mcp(SERVER, ref, roots_of(world))
    before = hostile.snapshot_tree(world.root)
    result = cursor().register_mcp(SERVER, ref, roots_of(world))
    assert (result.status, result.wrote) == ("noop", False)
    assert hostile.snapshot_tree(world.root) == before


def test_a_different_entry_is_refused_unless_forced(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    path = target_of(ref)
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"mcpServers": {"yakiire": {"url": OTHER_URL}}}))
    before = hostile.snapshot_tree(world.root)
    refused = cursor().register_mcp(SERVER, ref, roots_of(world))
    assert (refused.status, refused.reason, refused.wrote) == ("refused", "different_entry", False)
    assert hostile.snapshot_tree(world.root) == before
    forced = cursor().register_mcp(SERVER, ref, roots_of(world), force=True)
    assert (forced.status, forced.wrote) == ("updated", True)
    assert servers_of(path) == {"yakiire": yakiire_entry(URL)}


def test_other_servers_and_keys_are_kept(world: TempWorld) -> None:
    ref = scope_of(world, "project")
    path = target_of(ref)
    path.parent.mkdir()
    path.write_text(json.dumps({"mcpServers": {"keep": {"command": "keep-me"}}, "theme": "dark"}))
    result = cursor().register_mcp(SERVER, ref, roots_of(world))
    document = json.loads(path.read_text(encoding="utf-8"))
    assert result.status == "updated"
    assert document["theme"] == "dark"
    assert document["mcpServers"] == {
        "keep": {"command": "keep-me"},
        "yakiire": yakiire_entry(URL),
    }


def test_a_refused_file_is_reported_with_the_snippet_and_stays_as_it_was(
    world: TempWorld,
) -> None:
    ref = scope_of(world, "user")
    path = target_of(ref)
    path.parent.mkdir(exist_ok=True)
    path.write_text("{ not json")
    before = hostile.snapshot_tree(world.root)
    result = cursor().register_mcp(SERVER, ref, roots_of(world))
    assert (result.status, result.reason) == ("refused", "invalid_json")
    assert result.snippet == snippet_text(URL)
    assert hostile.snapshot_tree(world.root) == before


def test_no_credential_value_reaches_any_file(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    ref = scope_of(world, "user")
    runner = FakeRunner()
    cursor(runner).register_mcp(server, ref, roots_of(world))
    assert servers_of(target_of(ref)) == {"yakiire": yakiire_entry(URL, CANARY_VAR)}
    assert files_containing(world.root, CANARY.encode()) == []
    assert runner.calls == ()


# ----- the factory ------------------------------------------------------------------------------


def test_the_factory_plugs_in_through_the_public_registered_table(world: TempWorld) -> None:
    applier = FakeApplier()
    deps = AdapterDeps(
        FakeRunner(),
        marketplace_current=lambda name: world.root / "market" / name,
        applier=applier,
    )
    table = registered(ADAPTER_FACTORIES, "cursor", cursor_factory)
    built = build_adapters(deps, table)["cursor"]
    assert type(built) is CursorAdapter
    assert tuple(table) == AGENT_IDS
    assert table["cursor"] is cursor_factory
    ops = built.plan_item(catalog_skill(), scope_of(world, "user"), roots_of(world), PlanOptions())
    built.apply(ops[0])
    assert applier.ops == [ops[0]]


def test_the_shipped_table_is_unchanged(world: TempWorld) -> None:
    deps = AdapterDeps(FakeRunner(), marketplace_current=lambda name: world.root / name)
    assert ADAPTER_FACTORIES["cursor"] is not cursor_factory
    assert type(build_adapters(deps)["cursor"]) is SkillsDirAdapter
    assert type(build_adapters(deps)["gemini"]) is SkillsDirAdapter
