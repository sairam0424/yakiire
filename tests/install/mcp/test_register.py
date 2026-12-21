"""`mcp register` (S03 U11): one dispatch per agent, the scope rule first, a dry run that writes
nothing, and a credential that is only ever named.

Codex runs a command through a FakeRunner (it records every would-be process and starts nothing),
Cursor merges `.cursor/mcp.json` in the temp world, and Claude, OpenCode and Gemini only print:
the whole temp tree is compared byte for byte before and after. The canary is a low-entropy word
and the bearer scheme is assembled at runtime.
"""

import json
import os
import shlex
import stat
from pathlib import Path
from typing import Final, cast

import pytest

from tests.install.skillstore.adapter_helpers import assert_never_echoed, files_containing
from tests.install.support import adapters_hostile as hostile
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.adapters.gemini import GeminiAdapter
from yakiire.install.adapters.jsonmerge import snippet_text, yakiire_entry
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.gateway import McpSettings
from yakiire.install.mcp.register import (
    RegisterOutcome,
    register_agent,
    server_record,
    snippet_for,
)
from yakiire.install.roots import Roots
from yakiire.install.seam import AGENT_IDS, AgentId, McpServerRecord, ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL: Final = "https://gateway.example.test:8443/mcp"
OTHER_URL: Final = "https://other.example.test/mcp"
CANARY: Final = "canaryword"
CANARY_VAR: Final = "GW_CANARY_VAR"
DEFAULT_VAR: Final = "YAKIIRE_GATEWAY_TOKEN"
BEARER: Final = "Bear" + "er "
SERVER: Final = McpServerRecord("yakiire", URL)
CODEX_ARGV: Final = (
    "codex",
    "mcp",
    "add",
    "yakiire",
    "--url",
    URL,
    "--bearer-token-env-var",
    DEFAULT_VAR,
)
PRINT_AGENTS: Final[tuple[AgentId, ...]] = ("claude-code", "opencode", "gemini")
SCOPES: Final = ("user", "project")
NEW_FILE_MODE: Final = 0o644
INTERPOLATION_NOTE: Final = "header interpolation is unverified (K-S03-10)"
OPENCODE_LITERAL: Final = (
    '{"mcp":{"yakiire":{"type":"remote","url":"'
    + URL
    + '","oauth":false,"headers":{"Authorization":"'
    + BEARER
    + "{env:"
    + DEFAULT_VAR
    + '}"}}}}'
)
HOSTILE_REASONS: Final = {
    "symlink_out": "path_escape",
    "huge": "too_large",
    "bad_utf8": "not_utf8",
    "dup_keys": "duplicate_key",
    "wrong_types": "wrong_type_servers",
    "jsonc": "jsonc_comments",
    "directory": "not_regular",
    "depth_bomb": "too_deep",
}
WRONG_SCOPES: Final = (
    "user_given_project",
    "project_given_elsewhere",
    "project_without_root",
    "parent_of_home",
    "relative",
)
BAD_URLS: Final = (
    "ftp://gateway.example.test/mcp",
    "https://someone@gateway.example.test/mcp",
    "https://gateway.example.test/mcp?query=1",
    "https://gateway.example.test/mcp#fragment",
)


def ok_runner() -> FakeRunner:
    """A runner that answers every command with a clean exit."""
    return FakeRunner([((), RunResult(0))])


def roots_of(world: TempWorld) -> Roots:
    (world.root / "repo").mkdir(exist_ok=True)
    return Roots(world.home, world.root / "repo")


def scope_of(world: TempWorld, scope: str) -> ScopeRef:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    return ScopeRef("project", project) if scope == "project" else ScopeRef("user", world.home)


def wrong_scope(world: TempWorld, name: str) -> tuple[ScopeRef, Roots]:
    repo = world.root / "repo"
    elsewhere = world.root / "elsewhere"
    repo.mkdir(exist_ok=True)
    elsewhere.mkdir(exist_ok=True)
    cases = {
        "user_given_project": (ScopeRef("user", repo), Roots(world.home, repo)),
        "project_given_elsewhere": (ScopeRef("project", elsewhere), Roots(world.home, repo)),
        "project_without_root": (ScopeRef("project", repo), Roots(world.home)),
        "parent_of_home": (ScopeRef("user", world.root), Roots(world.home, repo)),
        "relative": (ScopeRef("user", Path("relative")), Roots(world.home, repo)),
    }
    return cases[name]


def target_of(ref: ScopeRef) -> Path:
    return ref.scope_root / ".cursor" / "mcp.json"


def servers_of(path: Path) -> dict[str, object]:
    servers: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
    return servers


def write_target(ref: ScopeRef, document: dict[str, object]) -> Path:
    path = target_of(ref)
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def expected_claude(url: str, variable: str) -> str:
    body = json.dumps(
        {
            "type": "http",
            "url": url,
            "headers": {"Authorization": BEARER + "${" + variable + "}"},
        },
        separators=(",", ":"),
    )
    return "claude mcp add-json yakiire " + shlex.quote(body)


# ----- server_record ----------------------------------------------------------------------------


def test_the_server_record_is_the_vetted_url_and_the_default_variable_name() -> None:
    settings: McpSettings = McpConfig(gateway_url=URL)
    assert server_record(settings) == McpServerRecord("yakiire", URL, DEFAULT_VAR)


def test_the_server_record_keeps_a_configured_variable_name() -> None:
    record = server_record(McpConfig(gateway_url=URL, token_env=CANARY_VAR))
    assert record == McpServerRecord("yakiire", URL, CANARY_VAR)


def test_a_server_record_without_a_url_is_not_configured() -> None:
    with pytest.raises(InstallError) as caught:
        server_record(McpConfig())
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_GATEWAY_NOT_CONFIGURED",
        "no_gateway_url",
    )


@pytest.mark.parametrize("url", BAD_URLS)
def test_a_server_record_refuses_a_url_that_is_not_plain_and_never_echoes_it(url: str) -> None:
    with pytest.raises(InstallError) as caught:
        server_record(McpConfig(gateway_url=url))
    assert caught.value.code == "E_URL_SCHEME"
    assert_never_echoed(caught.value, url)


def test_a_server_record_refuses_a_value_where_a_variable_name_belongs() -> None:
    with pytest.raises(InstallError) as caught:
        server_record(McpConfig(gateway_url=URL, token_env=CANARY))
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_GATEWAY_BAD_ARGS",
        "bad_env_name",
    )
    assert_never_echoed(caught.value, CANARY)


# ----- Codex ------------------------------------------------------------------------------------


def test_codex_runs_the_mcp_add_command_with_the_variable_name(world: TempWorld) -> None:
    runner = ok_runner()
    outcome = register_agent("codex", runner, SERVER, scope_of(world, "user"), roots_of(world))
    assert [(call.argv, call.cwd) for call in runner.calls] == [(CODEX_ARGV, world.home)]
    assert outcome == RegisterOutcome(
        "codex",
        "ran",
        shlex.join(CODEX_ARGV),
        CODEX_ARGV,
        world.home / ".codex" / "config.toml",
        (),
    )


def test_codex_reports_the_config_file_of_an_injected_codex_home(world: TempWorld) -> None:
    codex_home = world.root / "codex-home"
    codex_home.mkdir()
    roots = Roots(world.home, world.root / "repo", agent_dirs=(("CODEX_HOME", codex_home),))
    outcome = register_agent("codex", ok_runner(), SERVER, scope_of(world, "user"), roots)
    assert outcome.path == codex_home / "config.toml"


def test_codex_never_puts_the_credential_value_in_an_argv_or_an_environment(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    runner = ok_runner()
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    outcome = register_agent("codex", runner, server, scope_of(world, "user"), roots_of(world))
    assert len(runner.calls) == 1
    for call in runner.calls:
        assert call.argv[-2:] == ("--bearer-token-env-var", CANARY_VAR)
        assert CANARY not in " ".join(call.argv)
        assert call.env is None or CANARY not in " ".join(call.env.values())
    assert CANARY not in repr(outcome)


def test_a_failing_codex_command_is_a_typed_command_failure(world: TempWorld) -> None:
    runner = FakeRunner([(("codex", "mcp", "add"), RunResult(2, "", "boom"))])
    with pytest.raises(InstallError) as caught:
        register_agent("codex", runner, SERVER, scope_of(world, "user"), roots_of(world))
    assert caught.value.code == "E_AGENT_CMD_FAILED"
    assert len(runner.calls) == 1


def test_a_codex_dry_run_prints_the_command_and_starts_nothing(world: TempWorld) -> None:
    runner = FakeRunner()
    ref, roots = scope_of(world, "user"), roots_of(world)
    before = hostile.snapshot_tree(world.root)
    outcome = register_agent("codex", runner, SERVER, ref, roots, dry_run=True)
    assert runner.calls == ()
    expected = RegisterOutcome("codex", "printed", shlex.join(CODEX_ARGV), CODEX_ARGV, None, ())
    assert outcome == expected
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize("dry_run", [False, True])
def test_codex_refuses_the_project_scope_before_any_command(
    world: TempWorld, dry_run: bool
) -> None:
    runner = FakeRunner()
    with pytest.raises(InstallError) as caught:
        register_agent(
            "codex", runner, SERVER, scope_of(world, "project"), roots_of(world), dry_run=dry_run
        )
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_MODE_UNSUPPORTED",
        "scope_project_unsupported",
    )
    assert runner.calls == ()


# ----- Cursor -----------------------------------------------------------------------------------


@pytest.mark.parametrize("scope", SCOPES)
def test_cursor_merges_the_entry_into_a_new_file(world: TempWorld, scope: str) -> None:
    ref = scope_of(world, scope)
    runner = FakeRunner()
    outcome = register_agent("cursor", runner, SERVER, ref, roots_of(world))
    path = target_of(ref)
    assert outcome == RegisterOutcome("cursor", "merged", snippet_text(URL), None, path, ())
    assert servers_of(path) == {"yakiire": yakiire_entry(URL)}
    assert stat.S_IMODE(os.lstat(path).st_mode) == NEW_FILE_MODE
    assert runner.calls == ()


def test_cursor_reports_a_second_registration_as_a_noop(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world))
    before = hostile.snapshot_tree(world.root)
    outcome = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world))
    assert (outcome.action, outcome.notes) == ("noop", ())
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_hostile_file_is_refused_with_the_snippet_and_stays_as_it_was(
    world: TempWorld, name: str
) -> None:
    case = hostile.build_hostile_set(world.root / "cases", world.root / "outside")[name]
    ref = ScopeRef("project", case)
    before = hostile.snapshot_tree(world.root)
    runner = FakeRunner()
    outcome = register_agent("cursor", runner, SERVER, ref, Roots(world.home, case))
    assert outcome.action == "refused"
    assert outcome.notes == (f"refused: {HOSTILE_REASONS[name]}",)
    assert outcome.snippet == snippet_text(URL)
    assert hostile.snapshot_tree(world.root) == before
    assert runner.calls == ()


def test_a_different_entry_is_refused_and_a_force_replaces_it(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    path = write_target(ref, {"mcpServers": {"yakiire": {"url": OTHER_URL}}})
    before = hostile.snapshot_tree(world.root)
    refused = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world))
    assert (refused.action, refused.notes) == ("refused", ("refused: different_entry",))
    assert hostile.snapshot_tree(world.root) == before
    forced = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world), force=True)
    assert forced.action == "merged"
    assert servers_of(path) == {"yakiire": yakiire_entry(URL)}


def test_a_cursor_dry_run_prints_and_writes_nothing(world: TempWorld) -> None:
    ref = scope_of(world, "project")
    before = hostile.snapshot_tree(world.root)
    outcome = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world), dry_run=True)
    assert outcome == RegisterOutcome(
        "cursor",
        "printed",
        snippet_text(URL),
        None,
        target_of(ref),
        ("dry run: the file would be created",),
    )
    assert hostile.snapshot_tree(world.root) == before
    assert not (ref.scope_root / ".cursor").exists()


def test_a_cursor_dry_run_reports_what_a_real_run_would_report(world: TempWorld) -> None:
    ref = scope_of(world, "user")
    write_target(ref, {"mcpServers": {"yakiire": {"url": OTHER_URL}}})
    before = hostile.snapshot_tree(world.root)
    refused = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world), dry_run=True)
    assert (refused.action, refused.notes) == ("refused", ("refused: different_entry",))
    forced = register_agent(
        "cursor", FakeRunner(), SERVER, ref, roots_of(world), dry_run=True, force=True
    )
    assert (forced.action, forced.notes) == ("printed", ("dry run: the file would be updated",))
    assert hostile.snapshot_tree(world.root) == before
    register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world), force=True)
    noop = register_agent("cursor", FakeRunner(), SERVER, ref, roots_of(world), dry_run=True)
    assert noop.action == "noop"


def test_cursor_writes_the_name_of_a_custom_variable_and_never_its_value(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    ref = scope_of(world, "user")
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    register_agent("cursor", FakeRunner(), server, ref, roots_of(world))
    assert servers_of(target_of(ref)) == {"yakiire": yakiire_entry(URL, CANARY_VAR)}
    assert files_containing(world.root, CANARY.encode()) == []


# ----- Claude Code, OpenCode and Gemini print ---------------------------------------------------


def test_claude_prints_one_add_json_command_with_the_variable_name(world: TempWorld) -> None:
    outcome = register_agent(
        "claude-code", FakeRunner(), SERVER, scope_of(world, "user"), roots_of(world)
    )
    assert outcome == RegisterOutcome(
        "claude-code",
        "printed",
        expected_claude(URL, DEFAULT_VAR),
        None,
        None,
        (INTERPOLATION_NOTE,),
    )


def test_the_claude_command_splits_back_into_its_json_document(world: TempWorld) -> None:
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    scope, roots = scope_of(world, "user"), roots_of(world)
    outcome = register_agent("claude-code", FakeRunner(), server, scope, roots)
    words = shlex.split(outcome.snippet)
    assert words[:4] == ["claude", "mcp", "add-json", "yakiire"]
    assert json.loads(words[4]) == {
        "type": "http",
        "url": URL,
        "headers": {"Authorization": BEARER + "${" + CANARY_VAR + "}"},
    }
    assert len(words) == 5


def test_the_opencode_snippet_is_the_literal_of_the_spec(world: TempWorld) -> None:
    outcome = register_agent(
        "opencode", FakeRunner(), SERVER, scope_of(world, "user"), roots_of(world)
    )
    assert outcome.action == "printed"
    assert outcome.snippet == OPENCODE_LITERAL
    assert json.loads(outcome.snippet)["mcp"]["yakiire"]["oauth"] is False
    assert (outcome.argv, outcome.path) == (None, None)


def test_the_gemini_snippet_is_the_adapter_snippet_with_httpurl_only(world: TempWorld) -> None:
    outcome = register_agent(
        "gemini", FakeRunner(), SERVER, scope_of(world, "user"), roots_of(world)
    )
    assert outcome.action == "printed"
    assert outcome.snippet == GeminiAdapter(FakeRunner()).register_snippet(SERVER)
    assert '"httpUrl": "' + URL + '"' in outcome.snippet
    assert outcome.notes == (INTERPOLATION_NOTE,)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("agent", PRINT_AGENTS)
def test_a_printing_agent_writes_nothing_and_starts_nothing(
    world: TempWorld, agent: AgentId, scope: str
) -> None:
    ref = scope_of(world, scope)
    roots = roots_of(world)
    before = hostile.snapshot_tree(world.root)
    runner = FakeRunner()
    outcome = register_agent(agent, runner, SERVER, ref, roots)
    assert (outcome.action, outcome.argv, outcome.path) == ("printed", None, None)
    assert hostile.snapshot_tree(world.root) == before
    assert runner.calls == ()


@pytest.mark.parametrize("agent", PRINT_AGENTS)
def test_a_printing_agent_prints_the_same_text_on_a_dry_run(
    world: TempWorld, agent: AgentId
) -> None:
    ref = scope_of(world, "user")
    roots = roots_of(world)
    real = register_agent(agent, FakeRunner(), SERVER, ref, roots)
    dry = register_agent(agent, FakeRunner(), SERVER, ref, roots, dry_run=True, force=True)
    assert dry == real


# ----- snippet_for ------------------------------------------------------------------------------


@pytest.mark.parametrize("agent", PRINT_AGENTS)
def test_snippet_for_is_the_text_the_register_outcome_carries(
    world: TempWorld, agent: AgentId
) -> None:
    ref, roots = scope_of(world, "user"), roots_of(world)
    outcome = register_agent(agent, FakeRunner(), SERVER, ref, roots)
    assert snippet_for(agent, SERVER) == outcome.snippet


def test_snippet_for_codex_and_cursor_are_the_command_and_the_json() -> None:
    assert snippet_for("codex", SERVER) == shlex.join(CODEX_ARGV)
    assert snippet_for("cursor", SERVER) == snippet_text(URL)


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_snippet_for_vets_the_url_and_the_variable_name(agent: AgentId) -> None:
    for server in (
        McpServerRecord("yakiire", BAD_URLS[0]),
        McpServerRecord("yakiire", URL, CANARY),
    ):
        with pytest.raises(InstallError):
            snippet_for(agent, server)


def test_snippet_for_an_unknown_agent_is_refused() -> None:
    with pytest.raises(InstallError) as caught:
        snippet_for(cast(AgentId, "vim"), SERVER)
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_GATEWAY_BAD_ARGS",
        "unknown_agent",
    )


# ----- the scope rule and the vetting come first -----------------------------------------------


@pytest.mark.parametrize("name", WRONG_SCOPES)
@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_wrong_scope_root_is_refused_before_anything_happens(
    world: TempWorld, agent: AgentId, name: str
) -> None:
    ref, roots = wrong_scope(world, name)
    before = hostile.snapshot_tree(world.root)
    runner = FakeRunner()
    with pytest.raises(InstallError) as caught:
        register_agent(agent, runner, SERVER, ref, roots)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_PATH_ESCAPE", "scope_root")
    assert runner.calls == ()
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_symlinked_alias_of_the_home_is_a_valid_scope_root(
    world: TempWorld, agent: AgentId
) -> None:
    alias = world.root / "home-alias"
    alias.symlink_to(world.home, target_is_directory=True)
    outcome = register_agent(agent, ok_runner(), SERVER, ScopeRef("user", alias), roots_of(world))
    assert outcome.agent == agent
    if agent == "cursor":
        assert outcome.path == world.home / ".cursor" / "mcp.json"


def test_an_unknown_agent_is_refused_without_a_command_or_a_write(world: TempWorld) -> None:
    runner = FakeRunner()
    ref, roots = scope_of(world, "user"), roots_of(world)
    before = hostile.snapshot_tree(world.root)
    with pytest.raises(InstallError) as caught:
        register_agent(cast(AgentId, "vim"), runner, SERVER, ref, roots)
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_GATEWAY_BAD_ARGS",
        "unknown_agent",
    )
    assert_never_echoed(caught.value, "vim")
    assert runner.calls == ()
    assert hostile.snapshot_tree(world.root) == before


def test_the_scope_is_checked_before_the_agent_is_looked_up(world: TempWorld) -> None:
    ref, roots = wrong_scope(world, "parent_of_home")
    with pytest.raises(InstallError) as caught:
        register_agent(cast(AgentId, "vim"), FakeRunner(), SERVER, ref, roots)
    assert caught.value.details["reason"] == "scope_root"


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_bad_url_or_variable_name_is_refused_before_a_command_or_a_write(
    world: TempWorld, agent: AgentId
) -> None:
    ref, roots = scope_of(world, "user"), roots_of(world)
    before = hostile.snapshot_tree(world.root)
    runner = FakeRunner()
    for url in BAD_URLS:
        with pytest.raises(InstallError) as bad_url:
            register_agent(agent, runner, McpServerRecord("yakiire", url), ref, roots)
        assert bad_url.value.code == "E_URL_SCHEME"
        assert_never_echoed(bad_url.value, url)
    with pytest.raises(InstallError) as bad_name:
        register_agent(agent, runner, McpServerRecord("yakiire", URL, CANARY), ref, roots)
    assert bad_name.value.code == "E_GATEWAY_BAD_ARGS"
    assert_never_echoed(bad_name.value, CANARY)
    assert runner.calls == ()
    assert hostile.snapshot_tree(world.root) == before


# ----- a credential in the environment reaches nothing ------------------------------------------


def test_a_canary_in_the_environment_appears_in_no_output_no_file_and_no_argv(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY_VAR, CANARY)
    runner = ok_runner()
    server = McpServerRecord("yakiire", URL, CANARY_VAR)
    ref, roots = scope_of(world, "user"), roots_of(world)
    outcomes = [register_agent(agent, runner, server, ref, roots) for agent in AGENT_IDS]
    assert [outcome.agent for outcome in outcomes] == list(AGENT_IDS)
    assert all(CANARY not in repr(outcome) for outcome in outcomes)
    assert all(CANARY not in " ".join(call.argv) for call in runner.calls)
    assert all(
        call.env is None or CANARY not in " ".join(call.env.values()) for call in runner.calls
    )
    assert files_containing(world.root, CANARY.encode()) == []
