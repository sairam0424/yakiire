"""The OpenCode adapter (fine step 12): skills-dir ops, the V1 and V2 line from `--version`, the
disable-model-invocation rule (native on V2, ignored on V1), a V1-shaped MCP snippet that is only
printed (the config may be JSONC, so no file is ever edited), and the five isolation variables."""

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
from tests.install.support.runner import FakeRunner
from tests.install.support.stubs import StubSpec, install_stubs
from yakiire.install.adapters.base import RELOAD_MESSAGES, DirectoryApplier
from yakiire.install.adapters.opencode import (
    DUPLICATE_SKILL_NOTE,
    IGNORED_FIELD_NOTE,
    OpenCodeAdapter,
    mcp_snippet,
    opencode_line,
)
from yakiire.install.capabilities import CAPABILITIES
from yakiire.install.errors import InstallError
from yakiire.install.exitmap import WARNING_CODES
from yakiire.install.roots import Roots, is_within
from yakiire.install.runner import Runner
from yakiire.install.seam import (
    AgentDetection,
    CatalogItem,
    McpServerRecord,
    ModeRequest,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GATEWAY = "http://127.0.0.1:8765/mcp"
CANARY = "-".join(("tok", "9f8e7d6c5b4a", "VALUE", "0123456789"))
SERVER = McpServerRecord("yakiire", GATEWAY)
BIN = Path("/bin/opencode")
V1 = AgentDetection(True, BIN, "1.14.33", True)
V2 = AgentDetection(True, BIN, "2.4.1", True)
UNKNOWN_MAJOR = AgentDetection(True, BIN, "3.0.0", True)
KILLED = AgentDetection(True, BIN, None, False, "killed")
XDG = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME")


def opencode(
    runner: FakeRunner | None = None,
    applier: DirectoryApplier | None = None,
    config_dir: Path | None = None,
) -> OpenCodeAdapter:
    return OpenCodeAdapter(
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
    return opencode().plan_item(item, ref, roots_of(world), PlanOptions(mode=mode))


def expected_entry(
    url: str = GATEWAY, variable: str = "YAKIIRE_GATEWAY_TOKEN"
) -> dict[str, object]:
    header = "Bearer {env:" + variable + "}"
    remote = {"type": "remote", "url": url, "oauth": False, "headers": {"Authorization": header}}
    return {"mcp": {"yakiire": remote}}


def test_the_capabilities_are_the_opencode_row_of_the_table() -> None:
    caps = opencode().capabilities()
    assert caps == CAPABILITIES["opencode"]
    assert (caps.reads_agents_skills, caps.reads_claude_skills) == (True, True)
    assert (caps.native_plugin, caps.install_modes) == ("none", ("skills-dir",))
    assert (caps.disable_model_invocation, caps.listing_cap) == ("v2-only", "none-found")
    assert opencode().agent_id == "opencode"


@pytest.mark.parametrize(
    ("version", "line"), [("1.14.33", "v1"), ("1.19.6", "v1"), ("2.0.1", "v2"), ("2.4.1", "v2")]
)
def test_detect_tells_the_line_from_the_major_of_the_version(
    world: TempWorld, version: str, line: str
) -> None:
    install_stubs(world, [StubSpec("opencode", version)])
    found = OpenCodeAdapter(Runner(env=world.env, cwd=world.home)).detect(world.env)
    assert found == AgentDetection(True, world.bin_dir / "opencode", version, True, None)
    assert opencode_line(found.version) == line


@pytest.mark.parametrize(
    ("version", "line"),
    [
        ("1.14.33", "v1"),
        ("2.4.1", "v2"),
        ("0.9.0", None),
        ("3.0.0", None),
        ("10.1.1", None),
        ("1.2", None),
        ("1.2.3-beta", None),
        ("v1.2.3", None),
        ("", None),
        (None, None),
        ("9" * 5000 + ".1.1", None),
    ],
)
def test_opencode_line_knows_only_the_majors_one_and_two(
    version: str | None, line: str | None
) -> None:
    assert opencode_line(version) == line


@pytest.mark.parametrize(
    ("detection", "expected"),
    [(V1, "none"), (V2, "native"), (KILLED, "none"), (UNKNOWN_MAJOR, "none")],
)
def test_disable_model_invocation_is_native_on_v2_only(
    detection: AgentDetection, expected: str
) -> None:
    assert opencode().disable_model_invocation(detection) == expected


@pytest.mark.parametrize(
    ("detection", "opts_out", "notes"),
    [
        (V1, True, (IGNORED_FIELD_NOTE,)),
        (KILLED, True, (IGNORED_FIELD_NOTE,)),
        (UNKNOWN_MAJOR, True, (IGNORED_FIELD_NOTE,)),
        (V2, True, ()),
        (V1, False, ()),
        (V2, False, ()),
        (KILLED, False, ()),
    ],
)
def test_only_a_skill_that_opts_out_on_a_binary_that_ignores_it_gets_the_warning(
    detection: AgentDetection, opts_out: bool, notes: tuple[str, ...]
) -> None:
    assert opencode().degrade_notes(detection, opts_out=opts_out) == notes


def test_the_warning_note_names_the_ignored_field_warning_code() -> None:
    code, _, field = IGNORED_FIELD_NOTE.partition(":")
    assert code in WARNING_CODES
    assert field == "disable-model-invocation"


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_skill_and_a_plugin_are_skills_dir_ops_under_agents_skills_only(
    world: TempWorld, scope: str
) -> None:
    root = scope_of(world, scope).scope_root
    (skill_op,) = plan(world, catalog_skill(), scope)
    plugin_ops = plan(world, catalog_plugin(skills=("sql", "charts")), scope)
    assert (skill_op.op, skill_op.agent, skill_op.mode) == ("install", "opencode", "skills-dir")
    assert [(op.plugin, op.skill) for op in plugin_ops] == [
        ("data-analyst", "sql"),
        ("data-analyst", "charts"),
    ]
    for op in (skill_op, *plugin_ops):
        assert op.scope_root == root
        assert all(target.parent == root / ".agents" / "skills" for target in op.targets)
        assert all(not is_within(root / ".claude", target) for target in op.targets)


def test_a_native_request_is_flattened_with_a_note_not_refused(world: TempWorld) -> None:
    ops = plan(world, catalog_plugin(skills=("sql",)), mode="native")
    assert [(op.mode, op.notes) for op in ops] == [("skills-dir", ("native-unavailable",))]


def test_the_reload_hint_says_to_restart_because_reload_is_unverified(world: TempWorld) -> None:
    (op,) = plan(world, catalog_skill())
    hint = opencode().reload_hint(op)
    assert (hint.agent, hint.kind) == ("opencode", CAPABILITIES["opencode"].reload)
    assert hint.message == RELOAD_MESSAGES["unverified"]
    assert "restart" in hint.message.lower()


def test_a_clean_op_is_handed_to_the_applier(world: TempWorld) -> None:
    applier = FakeApplier()
    (op,) = plan(world, catalog_skill())
    assert opencode(applier=applier).apply(op).ok
    assert applier.ops == [op]


@pytest.mark.parametrize("scope", ["user", "project"])
def test_mcp_entry_is_the_v1_shaped_snippet(world: TempWorld, scope: str) -> None:
    edit = opencode().mcp_entry(SERVER, scope_of(world, scope), roots_of(world))
    assert (edit.agent, edit.server) == ("opencode", "yakiire")
    assert json.loads(edit.entry_json) == expected_entry()
    canonical = json.dumps(expected_entry(), sort_keys=True, separators=(",", ":"))
    assert edit.entry_json == canonical
    expected = (
        world.home / ".config" / "opencode" / "opencode.json"
        if scope == "user"
        else world.root / "repo" / "opencode.json"
    )
    assert edit.path == expected


def test_the_header_names_the_variable_the_record_gives() -> None:
    entry = json.loads(mcp_snippet(McpServerRecord("yakiire", GATEWAY, "MY_GATEWAY_TOKEN")))
    assert entry == expected_entry(variable="MY_GATEWAY_TOKEN")


def test_a_config_dir_given_to_the_adapter_wins_for_the_user_scope(world: TempWorld) -> None:
    other = world.root / "elsewhere"
    edit = opencode(config_dir=other).mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    assert edit.path == other / "opencode.json"


def test_the_credential_value_is_in_no_snippet_or_file(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_GATEWAY_TOKEN", CANARY)
    edit = opencode().mcp_entry(SERVER, scope_of(world, "user"), roots_of(world))
    assert CANARY not in edit.entry_json
    assert files_containing(world.root, CANARY.encode()) == []


@pytest.mark.parametrize(
    ("record", "code", "never_echoed"),
    [
        (McpServerRecord("yakiire", "ftp://host/x"), "E_URL_SCHEME", ("ftp://host/x",)),
        (
            McpServerRecord("yakiire", "http://u:pw@host/x"),
            "E_URL_SCHEME",
            ("http://u:pw@host/x", "u:pw", "pw@"),
        ),
        (McpServerRecord("yakiire", "http://host/x?a=b"), "E_URL_SCHEME", ("http://host/x?a=b",)),
        (
            McpServerRecord("yakiire", GATEWAY, "not-a-variable-name"),
            "E_GATEWAY_BAD_ARGS",
            ("not-a-variable-name",),
        ),
        (McpServerRecord("yakiire", GATEWAY, ""), "E_GATEWAY_BAD_ARGS", ()),
        (McpServerRecord("--bad", GATEWAY), "E_UNKNOWN_PLUGIN", ()),
    ],
)
def test_a_record_that_could_carry_a_secret_or_an_option_is_refused(
    world: TempWorld, record: McpServerRecord, code: str, never_echoed: tuple[str, ...]
) -> None:
    with pytest.raises(InstallError) as caught:
        opencode().mcp_entry(record, scope_of(world, "user"), roots_of(world))
    assert caught.value.code == code
    assert "pw" not in caught.value.message.split()
    assert_never_echoed(caught.value, *never_echoed)


@pytest.mark.parametrize("bad", ["--url", "-x", "a b", "", "x" * 101, "a/b", "a;b"])
def test_the_exported_snippet_builder_refuses_a_name_that_could_be_an_option_or_a_path(
    bad: str,
) -> None:
    """`mcp_snippet` is public: it vets the server name itself, not only through `mcp_entry`."""
    with pytest.raises(InstallError) as caught:
        mcp_snippet(McpServerRecord(bad, GATEWAY))
    assert caught.value.code == "E_UNKNOWN_PLUGIN"


def test_no_config_file_is_edited_not_even_a_jsonc_one(world: TempWorld) -> None:
    config = world.home / ".config" / "opencode"
    config.mkdir(parents=True)
    (config / "opencode.jsonc").write_text('// keep me\n{ /* x */ "theme": "dark", }\n')
    (config / "opencode.json").write_text('{"theme": "light"}\n')
    repo = world.root / "repo"
    repo.mkdir(exist_ok=True)
    (repo / "opencode.json").write_text('{"mcp": {}}\n')
    before = tree_snapshot(world.root)
    runner, applier = FakeRunner(), FakeApplier()
    adapter = opencode(runner, applier)
    for scope in ("user", "project"):
        for item in (catalog_skill(), catalog_plugin()):
            for op in adapter.plan_item(
                item, scope_of(world, scope), roots_of(world), PlanOptions()
            ):
                adapter.reload_hint(op)
                adapter.apply(op)
        adapter.mcp_entry(SERVER, scope_of(world, scope), roots_of(world))
    adapter.list_installed(roots_of(world))
    adapter.isolate_env(world.root / "isolated")
    assert tree_snapshot(world.root) == before
    assert runner.calls == ()
    assert len(applier.ops) > 0


def test_isolate_env_sets_home_and_the_four_xdg_variables(tmp_path: Path) -> None:
    assert opencode().isolate_env(tmp_path) == {
        "HOME": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / ".config"),
        "XDG_DATA_HOME": str(tmp_path / ".local" / "share"),
        "XDG_STATE_HOME": str(tmp_path / ".local" / "state"),
        "XDG_CACHE_HOME": str(tmp_path / ".cache"),
    }


@pytest.mark.parametrize("name", XDG)
def test_each_xdg_variable_is_set_and_lies_inside_the_folder(tmp_path: Path, name: str) -> None:
    env = opencode().isolate_env(tmp_path)
    assert name in env
    assert is_within(tmp_path, Path(env[name]))


def test_the_isolated_env_is_what_the_opencode_binary_sees(world: TempWorld) -> None:
    names = ["HOME", *XDG]
    body = f"import json, os\nprint(json.dumps({{n: os.environ.get(n) for n in {names!r}}}))\n"
    write_stub(world, "opencode", body)
    area = world.root / "isolated"
    area.mkdir()
    env = {"PATH": world.env["PATH"], **opencode().isolate_env(area)}
    result = Runner(env=env, cwd=world.home).run([str(world.bin_dir / "opencode"), "--version"])
    seen = json.loads(result.stdout)
    assert set(seen) == set(names)
    assert all(value is not None and is_within(area, Path(value)) for value in seen.values())


def test_list_installed_reads_both_skill_roots(world: TempWorld) -> None:
    (world.home / ".agents" / "skills" / "shared").mkdir(parents=True)
    (world.home / ".claude" / "skills").mkdir(parents=True)
    (world.home / ".claude" / "skills" / "linked").symlink_to("../../.agents/skills/shared")
    items = opencode().list_installed(roots_of(world))
    assert [(item.name, item.mode) for item in items] == [
        ("shared", "skills-dir"),
        ("linked", "symlink"),
    ]


def test_the_duplicate_listing_of_one_skill_stays_a_documented_unknown() -> None:
    assert "K-S03-17" in DUPLICATE_SKILL_NOTE
    assert ".agents/skills" in DUPLICATE_SKILL_NOTE
    assert ".claude/skills" in DUPLICATE_SKILL_NOTE
    assert "unverified" in DUPLICATE_SKILL_NOTE


def test_an_op_replaced_with_another_agent_keeps_its_directory_targets(world: TempWorld) -> None:
    (op,) = plan(world, catalog_skill())
    assert replace(op, op="update").targets == op.targets
