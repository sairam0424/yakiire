"""The Codex adapter (fine step 12): skills-dir ops into `.agents/skills`, a typed refusal for
`--mode native` (OD-S03-6), the admin folder never a target, and `codex mcp add` argv built from
names only: the gateway credential value is never read, so it cannot reach an argv, an env or a
file."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.skillstore.adapter_helpers import (
    FakeApplier,
    assert_never_echoed,
    files_containing,
    tree_snapshot,
)
from tests.install.skillstore.agent_helpers import catalog_plugin, catalog_skill, write_stub
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from tests.install.support.stubs import StubSpec, install_stubs
from yakiire.install.adapters.base import (
    RELOAD_MESSAGES,
    DirectoryApplier,
    vet_gateway_url,
    vet_token_env,
)
from yakiire.install.adapters.codex import ADMIN_ROOT, CodexAdapter, mcp_add_argv
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.detect import NOT_FOUND
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots, is_within
from yakiire.install.runner import Runner
from yakiire.install.seam import (
    AgentDetection,
    CatalogItem,
    McpServerRecord,
    ModeRequest,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ScopeRef,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GATEWAY = "http://127.0.0.1:8765/mcp"
URL_LIMIT = 2048  # a literal on purpose: the test must not follow a changed MAX_GATEWAY_URL_CHARS
CANARY = "-".join(("tok", "9f8e7d6c5b4a", "VALUE", "0123456789"))
SERVER = McpServerRecord("yakiire", GATEWAY)
ARGV = (
    "codex",
    "mcp",
    "add",
    "yakiire",
    "--url",
    GATEWAY,
    "--bearer-token-env-var",
    "YAKIIRE_GATEWAY_TOKEN",
)


def codex(
    runner: FakeRunner | None = None,
    applier: DirectoryApplier | None = None,
    config_dir: Path | None = None,
) -> CodexAdapter:
    return CodexAdapter(
        runner if runner is not None else FakeRunner(), applier=applier, config_dir=config_dir
    )


def roots_of(world: TempWorld) -> Roots:
    return Roots(world.home, world.root / "repo")


def scope_of(world: TempWorld, scope: str) -> ScopeRef:
    if scope == "user":
        return ScopeRef("user", world.home)
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    return ScopeRef("project", project)


def plan(
    world: TempWorld, item: CatalogItem, scope: str = "user", mode: ModeRequest = "auto"
) -> tuple[PlannedOp, ...]:
    ref = scope_of(world, scope)
    return codex().plan_item(item, ref, roots_of(world), PlanOptions(mode=mode))


def runner_for(world: TempWorld) -> Runner:
    return Runner(env=world.env, cwd=world.home)


def test_the_capabilities_are_the_codex_row_of_the_table() -> None:
    caps = codex().capabilities()
    assert caps == CAPABILITIES["codex"]
    assert (caps.reads_agents_skills, caps.reads_claude_skills) == (True, False)
    assert (caps.native_plugin, caps.install_modes) == ("cli-opt-in", ("skills-dir",))
    assert (caps.disable_model_invocation, caps.listing_cap) == ("overlay", "codex-budget")
    assert (caps.reload, caps.detect_binaries) == ("hot", ("codex",))
    assert codex().agent_id == "codex"


@pytest.mark.parametrize(
    ("line", "version", "reason"),
    [
        ("codex-cli 0.167.1", "0.167.1", None),
        ("codex-cli 0.172.0-alpha.1", "0.172.0-alpha.1", None),
        ("0.167.1", None, "version-unparsed"),
        ("codex 0.167.1", None, "version-unparsed"),
        ("wrapper codex-cli 0.167.1", None, "version-unparsed"),
        ("not-codex-cli 0.167.1", None, "version-unparsed"),
    ],
)
def test_detect_reads_the_codex_cli_line(
    world: TempWorld, line: str, version: str | None, reason: str | None
) -> None:
    install_stubs(world, [StubSpec("codex", line)])
    found = CodexAdapter(runner_for(world)).detect(world.env)
    assert found == AgentDetection(True, world.bin_dir / "codex", version, True, reason)


def test_detect_finds_nothing_on_an_empty_path(world: TempWorld) -> None:
    install_stubs(world, [StubSpec("codex", "codex-cli 0.167.1")])
    env = {**world.env, "PATH": ""}
    assert CodexAdapter(runner_for(world)).detect(env) == NOT_FOUND


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_is_one_skills_dir_op_under_agents_skills(world: TempWorld, scope: str) -> None:
    (op,) = plan(world, catalog_skill(), scope)
    root = scope_of(world, scope).scope_root
    assert (op.op, op.agent, op.mode, op.kind) == ("install", "codex", "skills-dir", "skill")
    assert (op.skill, op.plugin, op.notes) == ("slugify", None, ())
    assert (op.scope, op.scope_root) == (scope, root)
    assert op.targets == (root / ".agents" / "skills" / "slugify",)


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_plugin_is_flattened_into_one_op_per_skill(world: TempWorld, scope: str) -> None:
    ops = plan(world, catalog_plugin(skills=("sql", "charts")), scope)
    root = scope_of(world, scope).scope_root
    assert [(op.plugin, op.skill, op.mode) for op in ops] == [
        ("data-analyst", "sql", "skills-dir"),
        ("data-analyst", "charts", "skills-dir"),
    ]
    assert [op.targets for op in ops] == [
        (root / ".agents" / "skills" / "sql",),
        (root / ".agents" / "skills" / "charts",),
    ]


@pytest.mark.parametrize("scope", ["user", "project"])
@pytest.mark.parametrize("mode", ["auto", "skills-dir"])
def test_every_target_is_one_folder_directly_under_agents_skills_of_the_scope_root(
    world: TempWorld, scope: str, mode: ModeRequest
) -> None:
    root = scope_of(world, scope).scope_root
    for item in (catalog_skill(), catalog_plugin(skills=("sql", "charts"))):
        for op in plan(world, item, scope, mode):
            assert op.scope_root == root
            for target in op.targets:
                assert target.parent == root / ".agents" / "skills"
                assert not is_within(ADMIN_ROOT, target)
                assert not is_within(root / ".yakiire", target)
                assert not is_within(root / ".claude", target)


def test_a_native_plugin_request_is_a_typed_refusal(world: TempWorld) -> None:
    runner = FakeRunner()
    with pytest.raises(InstallError) as caught:
        codex(runner).plan_item(
            catalog_plugin(), scope_of(world, "user"), roots_of(world), PlanOptions(mode="native")
        )
    assert caught.value.code == "E_MODE_UNSUPPORTED"
    assert caught.value.exit_code == 2
    assert caught.value.details["agent"] == "codex"
    assert runner.calls == ()


def test_a_native_request_does_not_refuse_a_bare_skill(world: TempWorld) -> None:
    (op,) = plan(world, catalog_skill(), mode="native")
    assert (op.mode, op.notes) == ("skills-dir", ())


@pytest.mark.parametrize("mode", ["auto", "skills-dir"])
def test_a_plugin_is_not_refused_unless_native_is_asked_for(
    world: TempWorld, mode: ModeRequest
) -> None:
    ops = plan(world, catalog_plugin(skills=("sql",)), mode=mode)
    assert [op.mode for op in ops] == ["skills-dir"]


@pytest.mark.parametrize("via", ["direct", "link"])
def test_an_op_aimed_at_the_admin_folder_is_refused_before_the_applier(
    world: TempWorld, via: str
) -> None:
    applier = FakeApplier()
    (op,) = plan(world, catalog_skill())
    folder = ADMIN_ROOT / "skills"
    if via == "link":
        link = world.home / "admin-link"
        link.symlink_to(folder)
        folder = link
    with pytest.raises(InstallError) as caught:
        codex(applier=applier).apply(replace(op, targets=(folder / "slugify",)))
    assert caught.value.code == "E_PATH_ESCAPE"
    assert applier.ops == []


@pytest.mark.parametrize("via", ["direct", "link"])
def test_an_op_whose_scope_root_is_the_admin_folder_is_refused_before_the_applier(
    world: TempWorld, via: str
) -> None:
    """Only the scope root reaches /etc/codex here: the targets are empty, so the refusal rests
    on the scope root alone."""
    applier = FakeApplier()
    (op,) = plan(world, catalog_skill())
    root = ADMIN_ROOT
    if via == "link":
        root = world.home / "admin-root-link"
        root.symlink_to(ADMIN_ROOT)
    with pytest.raises(InstallError) as caught:
        codex(applier=applier).apply(replace(op, scope_root=root, targets=()))
    assert caught.value.code == "E_PATH_ESCAPE"
    assert applier.ops == []


def test_an_op_whose_scope_root_is_inside_the_admin_folder_is_refused_before_the_applier(
    world: TempWorld,
) -> None:
    applier = FakeApplier()
    (op,) = plan(world, catalog_skill())
    with pytest.raises(InstallError) as caught:
        codex(applier=applier).apply(replace(op, scope_root=ADMIN_ROOT / "skills", targets=()))
    assert caught.value.code == "E_PATH_ESCAPE"
    assert applier.ops == []


def test_a_scope_root_inside_the_admin_folder_is_refused_at_plan_time(world: TempWorld) -> None:
    with pytest.raises(InstallError) as caught:
        codex().plan_item(
            catalog_skill(),
            ScopeRef("project", ADMIN_ROOT),
            Roots(world.home, ADMIN_ROOT),
            PlanOptions(),
        )
    assert caught.value.code == "E_PATH_ESCAPE"


def test_a_clean_op_is_handed_to_the_applier(world: TempWorld) -> None:
    applier = FakeApplier()
    (op,) = plan(world, catalog_skill())
    result = codex(applier=applier).apply(op)
    assert (result.ok, result.op) == (True, op)
    assert applier.ops == [op]


def test_the_reload_hint_is_hot(world: TempWorld) -> None:
    (op,) = plan(world, catalog_skill())
    expected = ReloadHint("codex", "hot", RELOAD_MESSAGES["hot"])
    assert codex().reload_hint(op) == expected
    assert codex().reload_hint(replace(op, op="update")) == expected


def test_isolate_env_moves_home_and_codex_home_into_the_folder(tmp_path: Path) -> None:
    env = codex().isolate_env(tmp_path)
    assert env == {"HOME": str(tmp_path), "CODEX_HOME": str(tmp_path / ".codex")}


def test_the_isolated_env_is_what_the_codex_binary_sees(world: TempWorld) -> None:
    body = "import os\nprint(os.environ.get('CODEX_HOME', 'unset'))\nprint(os.environ['HOME'])\n"
    write_stub(world, "codex", body)
    area = world.root / "isolated"
    area.mkdir()
    env = {"PATH": world.env["PATH"], **codex().isolate_env(area)}
    result = Runner(env=env, cwd=world.home).run([str(world.bin_dir / "codex"), "--version"])
    assert result.stdout.split() == [str(area / ".codex"), str(area)]


def test_mcp_entry_is_the_mcp_add_argv_and_runs_nothing(world: TempWorld) -> None:
    runner = FakeRunner()
    edit = codex(runner).mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    assert (edit.agent, edit.server) == ("codex", "yakiire")
    assert edit.path == world.home / ".codex" / "config.toml"
    assert json.loads(edit.entry_json) == {"argv": list(ARGV)}
    canonical = json.dumps({"argv": list(ARGV)}, sort_keys=True, separators=(",", ":"))
    assert edit.entry_json == canonical
    assert runner.calls == ()


def test_a_config_dir_given_to_the_adapter_wins_over_the_home(world: TempWorld) -> None:
    other = world.root / "elsewhere"
    edit = codex(config_dir=other).mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    assert edit.path == other / "config.toml"


def test_the_argv_holds_the_variable_name_the_record_gives() -> None:
    assert mcp_add_argv(SERVER) == ARGV
    custom = mcp_add_argv(McpServerRecord("yakiire", GATEWAY, "MY_GATEWAY_TOKEN"))
    assert custom == (*ARGV[:-1], "MY_GATEWAY_TOKEN")


def test_register_runs_the_argv_through_the_runner_from_the_home(world: TempWorld) -> None:
    runner = FakeRunner([(("codex", "mcp", "add"), RunResult())])
    adapter = codex(runner)
    ref, roots = scope_of(world, "user"), roots_of(world)
    edit = adapter.register_mcp(SERVER, ref, roots)
    assert [(call.argv, call.cwd) for call in runner.calls] == [(ARGV, world.home)]
    assert edit == adapter.mcp_entry(SERVER, ref, roots)


def test_a_failing_mcp_add_is_an_agent_command_failure(world: TempWorld) -> None:
    runner = FakeRunner([(("codex", "mcp", "add"), RunResult(1, "", "boom"))])
    with pytest.raises(InstallError) as caught:
        codex(runner).register_mcp(SERVER, scope_of(world, "user"), roots_of(world))
    assert caught.value.code == "E_AGENT_CMD_FAILED"
    assert "boom" in caught.value.message


def test_the_credential_value_is_in_no_argv_env_edit_or_file(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_GATEWAY_TOKEN", CANARY)
    monkeypatch.setenv("MY_GATEWAY_TOKEN", CANARY)
    runner = FakeRunner([(("codex", "mcp", "add"), RunResult())])
    adapter = codex(runner)
    for record in (SERVER, McpServerRecord("yakiire", GATEWAY, "MY_GATEWAY_TOKEN")):
        edit = adapter.register_mcp(record, scope_of(world, "user"), roots_of(world))
        assert CANARY not in edit.entry_json
    assert len(runner.calls) == 2
    for call in runner.calls:
        assert all(CANARY not in part for part in call.argv)
        assert call.env is None or CANARY not in json.dumps(dict(call.env))
    assert files_containing(world.root, CANARY.encode()) == []


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-variable-name-0123",
        "lower_case",
        "WITH SPACE",
        "",
        "1STARTS_WITH_DIGIT",
        "A" * 65,
        "--help",
        "TOK;rm",
        "TOK\n",
    ],
)
def test_a_value_that_is_not_a_variable_name_is_refused_and_never_echoed(
    world: TempWorld, bad: str
) -> None:
    runner = FakeRunner()
    with pytest.raises(InstallError) as caught:
        codex(runner).register_mcp(
            McpServerRecord("yakiire", GATEWAY, bad), scope_of(world, "user"), roots_of(world)
        )
    assert caught.value.code == "E_GATEWAY_BAD_ARGS"
    assert not bad or bad not in caught.value.message
    assert_never_echoed(caught.value, bad)
    assert runner.calls == ()


def test_the_default_and_a_plain_variable_name_are_accepted() -> None:
    assert vet_token_env(None) == "YAKIIRE_GATEWAY_TOKEN"
    assert vet_token_env("MY_GATEWAY_TOKEN") == "MY_GATEWAY_TOKEN"


@pytest.mark.parametrize(
    "bad",
    [
        "ftp://host/x",
        "file:///etc/passwd",
        "http://user:hunter2@host/x",
        "http://host/x?access=hunter2",
        "http://host/x#frag",
        "http://host/x y",
        "https://host\n/x",
        "http://host\\x",
        pytest.param("https://host/a\x7fb", id="del-in-path"),
        pytest.param("https://ho\x7fst/", id="del-in-host"),
        pytest.param("https://host/\x7f", id="del-at-path-start"),
        pytest.param("https://host/a\x7f", id="del-at-url-end"),
        "http://",
        "",
        "javascript:alert(1)",
        "http://host/" + "a" * 2100,
        pytest.param(
            "http://host/" + "a" * (URL_LIMIT + 1 - len("http://host/")), id="limit-plus-1"
        ),
    ],
)
def test_a_gateway_url_that_is_not_plain_http_is_refused_and_never_echoed(
    world: TempWorld, bad: str
) -> None:
    runner = FakeRunner()
    with pytest.raises(InstallError) as caught:
        codex(runner).register_mcp(
            McpServerRecord("yakiire", bad), scope_of(world, "user"), roots_of(world)
        )
    assert caught.value.code == "E_URL_SCHEME"
    assert not bad or bad not in caught.value.message
    assert "hunter2" not in caught.value.message
    assert_never_echoed(caught.value, bad, "hunter2")
    assert runner.calls == ()


@pytest.mark.parametrize(
    "good",
    [
        "http://127.0.0.1:8765/mcp",
        "https://gw.example.com/",
        "http://[::1]:9/mcp",
        "http://host",
        pytest.param("http://host/" + "a" * (URL_LIMIT - len("http://host/")), id="limit"),
        pytest.param("https://host/" + "a" * (URL_LIMIT - len("https://host/")), id="limit-https"),
    ],
)
def test_a_plain_http_or_https_gateway_url_is_accepted_unchanged(good: str) -> None:
    assert vet_gateway_url(good) == good


def test_the_gateway_url_limit_is_2048_characters_exactly() -> None:
    at_limit = "http://host/" + "a" * (URL_LIMIT - len("http://host/"))
    assert len(at_limit) == 2048
    assert vet_gateway_url(at_limit) == at_limit
    with pytest.raises(InstallError) as caught:
        vet_gateway_url(at_limit + "a")
    assert caught.value.code == "E_URL_SCHEME"
    assert_never_echoed(caught.value, at_limit)


@pytest.mark.parametrize("bad", ["--url", "-x", "a b", "", "x" * 101, "a/b", "a;b"])
def test_a_server_name_that_could_be_an_option_or_a_path_is_refused(
    world: TempWorld, bad: str
) -> None:
    runner = FakeRunner()
    with pytest.raises(InstallError):
        codex(runner).register_mcp(
            McpServerRecord(bad, GATEWAY), scope_of(world, "user"), roots_of(world)
        )
    assert runner.calls == ()


def test_planning_listing_printing_and_registering_write_nothing(world: TempWorld) -> None:
    (world.root / "repo").mkdir(exist_ok=True)
    (world.home / ".codex" / "config.toml").write_text('[mcp_servers.other]\nurl = "http://x"\n')
    kept = world.home / ".agents" / "skills" / "kept"
    kept.mkdir(parents=True)
    (kept / "SKILL.md").write_text("kept\n")
    before = tree_snapshot(world.root)
    applier = FakeApplier()
    adapter = codex(FakeRunner([(("codex", "mcp", "add"), RunResult())]), applier)
    for scope in ("user", "project"):
        for item in (catalog_skill(), catalog_plugin()):
            for op in adapter.plan_item(
                item, scope_of(world, scope), roots_of(world), PlanOptions()
            ):
                adapter.reload_hint(op)
                adapter.apply(op)
    adapter.mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    adapter.register_mcp(SERVER, scope_of(world, "user"), roots_of(world))
    adapter.list_installed(roots_of(world))
    adapter.isolate_env(world.root / "isolated")
    assert tree_snapshot(world.root) == before
    assert len(applier.ops) > 0


def test_planning_applying_and_listing_never_start_a_command(world: TempWorld) -> None:
    runner = FakeRunner()
    adapter = codex(runner, FakeApplier())
    for op in adapter.plan_item(
        catalog_plugin(), scope_of(world, "user"), roots_of(world), PlanOptions()
    ):
        adapter.apply(op)
        adapter.reload_hint(op)
    adapter.list_installed(roots_of(world))
    adapter.mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    assert runner.calls == ()


def test_list_installed_reads_agents_skills_and_not_claude_skills(world: TempWorld) -> None:
    (world.home / ".agents" / "skills" / "yes").mkdir(parents=True)
    (world.home / ".claude" / "skills" / "no").mkdir(parents=True)
    (world.root / "repo" / ".agents" / "skills" / "project").mkdir(parents=True)
    items = codex().list_installed(roots_of(world))
    assert [(item.agent, item.name, item.mode) for item in items] == [
        ("codex", "yes", "skills-dir"),
        ("codex", "project", "skills-dir"),
    ]
