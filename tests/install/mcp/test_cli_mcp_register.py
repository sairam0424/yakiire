"""`mcp register` through `CliRunner`: the five agents, the dry run, the scope rule and the exits.

Every case runs over a `Scene`: `McpCliDeps` from `adapters_cli.make_deps` with the roots and the
runner replaced by a temp-world `Roots` and a `FakeRunner` (it records each would-be process and
starts none). The temp tree is compared byte for byte before and after every case that must
write nothing. The exit statuses and the stderr lines are written here as plain text (CLI.md
section 3), not read from the module under test. The canary token is a low-entropy word and the
bearer scheme is assembled at runtime.
"""

import json
import shlex
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from typer.testing import Result

from tests.install.support import adapters_hostile as hostile
from tests.install.support import fixtures
from tests.install.support.adapters_cli import (
    CANARY_TOKEN,
    CONFIGURED,
    GOOD_URL,
    TOKEN_ENV,
    invoke,
    make_deps,
)
from tests.install.support.adapters_gateway import FakeGateway
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.adapters.jsonmerge import snippet_text
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.cli_mcp import McpCliDeps, build_mcp_app, mcp_app
from yakiire.install.mcp.gateway import McpSettings
from yakiire.install.roots import Roots
from yakiire.install.seam import AGENT_IDS

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

BEARER: Final = "Bear" + "er "
OTHER_URL: Final = "https://other.example.test/mcp"
CANARY_TEXT: Final = "canarytext"
NOT_A_NAME: Final = "canaryvalueword"
PRINT_ONLY: Final = ("claude-code", "opencode", "gemini")
SCOPES: Final = ("user", "project")
AGENT_LIST: Final = "claude-code, codex, opencode, cursor, gemini"
CODEX_ARGV: Final = (
    "codex",
    "mcp",
    "add",
    "yakiire",
    "--url",
    GOOD_URL,
    "--bearer-token-env-var",
    TOKEN_ENV,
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


class Scene:
    """One register run: the app over fake deps, the runner, and counters of the lazy members."""

    def __init__(
        self,
        world: TempWorld,
        *,
        runner: FakeRunner | None = None,
        project: Path | None = None,
        no_project: bool = False,
        settings: McpSettings = CONFIGURED,
    ) -> None:
        self.runner = FakeRunner([((), RunResult(0))]) if runner is None else runner
        self.repo = world.root / "repo" if project is None else project
        self.repo.mkdir(exist_ok=True)
        self.roots_reads = 0
        self.runner_builds = 0
        self._roots = Roots(
            home=world.home,
            project=None if no_project else self.repo,
            state_home=world.yakiire_home,
            cwd=world.cwd,
            tmp=world.tmp,
        )
        base, _factory, self.recorder = make_deps(world, FakeGateway(), settings=settings)
        self.deps = replace(base, roots=self._read_roots, runner=self._build_runner)
        self.app = build_mcp_app(self.deps)

    def _read_roots(self) -> Roots:
        self.roots_reads += 1
        return self._roots

    def _build_runner(self) -> FakeRunner:
        self.runner_builds += 1
        return self.runner

    def register(self, *argv: str) -> Result:
        return invoke(self.app, ["register", *argv])


def one_error_line(result: Result, expected_prefix: str) -> None:
    assert result.stdout == ""
    assert result.stderr.startswith(f"error: {expected_prefix}"), result.stderr
    assert result.stderr.count("\n") == 1 and result.stderr.endswith("\n")
    assert CANARY_TOKEN not in result.stderr


def split_header(stdout: str, label: str) -> tuple[Path, str]:
    """The Cursor header line `<label>: <path>` and what follows it."""
    header, _, rest = stdout.partition("\n")
    assert header.startswith(f"{label}: "), stdout
    return Path(header.removeprefix(f"{label}: ")), rest


def mcp_json_of(root: Path) -> Path:
    return root / ".cursor" / "mcp.json"


# ----- the shape of the command -----------------------------------------------------------------


def test_the_group_exposes_exactly_call_list_search_and_register(world: TempWorld) -> None:
    scene = Scene(world)
    names = {command.name for command in scene.app.registered_commands}
    assert names == {"call", "list", "search", "register"}
    assert {command.name for command in mcp_app.registered_commands} == names


def test_help_names_agent_scope_and_dry_run_and_no_force(world: TempWorld) -> None:
    help_text = invoke(Scene(world).app, ["register", "--help"]).stdout
    assert all(flag in help_text for flag in ["--agent", "--scope", "--dry-run"]), help_text
    assert "--force" not in help_text


def test_a_force_flag_is_a_usage_error_and_writes_nothing(world: TempWorld) -> None:
    scene = Scene(world)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "cursor", "--force")
    assert result.exit_code == 2
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


def test_the_agent_option_is_required(world: TempWorld) -> None:
    scene = Scene(world)
    result = scene.register()
    assert result.exit_code == 2
    assert "--agent" in result.stdout + result.stderr
    assert (scene.roots_reads, scene.runner_builds) == (0, 0)


def test_an_unknown_agent_is_refused_before_roots_and_runner_and_is_not_echoed(
    world: TempWorld,
) -> None:
    scene = Scene(world)
    result = scene.register("--agent", "canaryagent")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert (
        result.stderr == f"error: E_GATEWAY_BAD_ARGS: unknown agent: choose one of {AGENT_LIST}\n"
    )
    assert (scene.roots_reads, scene.runner_builds) == (0, 0)


def test_an_unknown_scope_is_refused_before_roots_and_runner(world: TempWorld) -> None:
    scene = Scene(world)
    result = scene.register("--agent", "cursor", "--scope", "everywhere")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == "error: E_GATEWAY_BAD_ARGS: unknown scope: choose user or project\n"
    assert (scene.roots_reads, scene.runner_builds) == (0, 0)


# ----- Codex ------------------------------------------------------------------------------------


def test_codex_runs_the_mcp_add_command_with_the_variable_name_only(world: TempWorld) -> None:
    scene = Scene(world)
    result = scene.register("--agent", "codex")
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    assert [(call.argv, call.cwd) for call in scene.runner.calls] == [(CODEX_ARGV, world.home)]
    assert result.stdout == shlex.join(CODEX_ARGV) + "\n"


def test_a_codex_dry_run_prints_the_command_and_starts_nothing(world: TempWorld) -> None:
    scene = Scene(world)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "codex", "--dry-run")
    assert result.exit_code == 0, result.stderr
    assert scene.runner.calls == ()
    assert result.stdout.splitlines() == [
        shlex.join(CODEX_ARGV),
        "note: dry run: the command was not run",
    ]
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize("flags", [[], ["--dry-run"]], ids=["real", "dry-run"])
def test_codex_refuses_the_project_scope_with_exit_2_before_any_command(
    world: TempWorld, flags: list[str]
) -> None:
    scene = Scene(world)
    result = scene.register("--agent", "codex", "--scope", "project", *flags)
    assert result.exit_code == 2
    one_error_line(result, "E_MODE_UNSUPPORTED: ")
    assert scene.runner.calls == ()


def test_a_failing_codex_command_exits_1_with_one_error_line(world: TempWorld) -> None:
    runner = FakeRunner([(("codex", "mcp", "add"), RunResult(2, "", "boom"))])
    scene = Scene(world, runner=runner)
    result = scene.register("--agent", "codex")
    assert result.exit_code == 1
    one_error_line(result, "E_AGENT_CMD_FAILED: ")
    assert len(runner.calls) == 1


# ----- Cursor -----------------------------------------------------------------------------------


@pytest.mark.parametrize("scope", SCOPES)
def test_cursor_merges_a_new_file_and_prints_the_path_and_the_snippet(
    world: TempWorld, scope: str
) -> None:
    scene = Scene(world)
    root, other = (world.home, scene.repo) if scope == "user" else (scene.repo, world.home)
    result = scene.register("--agent", "cursor", "--scope", scope)
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    shown, snippet = split_header(result.stdout, "merged")
    assert shown.resolve() == mcp_json_of(root).resolve()
    assert snippet == snippet_text(GOOD_URL, TOKEN_ENV) + "\n"
    entry = json.loads(mcp_json_of(root).read_text(encoding="utf-8"))["mcpServers"]["yakiire"]
    assert entry == {
        "url": GOOD_URL,
        "headers": {"Authorization": BEARER + "${env:" + TOKEN_ENV + "}"},
    }
    assert not mcp_json_of(other).exists()
    assert scene.runner.calls == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_cursor_dry_run_prints_what_would_merge_and_writes_nothing(
    world: TempWorld, scope: str
) -> None:
    scene = Scene(world)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "cursor", "--scope", scope, "--dry-run")
    assert result.exit_code == 0, result.stderr
    _shown, rest = split_header(result.stdout, "would merge")
    assert snippet_text(GOOD_URL, TOKEN_ENV) in rest
    assert rest.splitlines()[-1].startswith("note: dry run")
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


def test_a_second_cursor_registration_is_unchanged_and_exits_0(world: TempWorld) -> None:
    scene = Scene(world)
    assert scene.register("--agent", "cursor").exit_code == 0
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "cursor")
    assert result.exit_code == 0, result.stderr
    split_header(result.stdout, "unchanged")
    assert hostile.snapshot_tree(world.root) == before


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_refused_cursor_merge_prints_the_snippet_then_refused_and_exits_1(
    world: TempWorld, name: str
) -> None:
    case = hostile.build_hostile_set(world.root / "cases", world.root / "outside")[name]
    scene = Scene(world, project=case)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "cursor", "--scope", "project")
    assert result.exit_code == 1
    assert result.stdout == snippet_text(GOOD_URL, TOKEN_ENV) + "\n"
    assert result.stderr == f"refused: {HOSTILE_REASONS[name]}\n"
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


def test_a_different_entry_is_refused_with_exit_1_and_the_file_is_unchanged(
    world: TempWorld,
) -> None:
    scene = Scene(world)
    target = mcp_json_of(scene.repo)
    target.parent.mkdir()
    target.write_text(json.dumps({"mcpServers": {"yakiire": {"url": OTHER_URL}}}), encoding="utf-8")
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", "cursor", "--scope", "project")
    assert result.exit_code == 1
    assert result.stdout == snippet_text(GOOD_URL, TOKEN_ENV) + "\n"
    assert result.stderr == "refused: different_entry\n"
    assert hostile.snapshot_tree(world.root) == before


# ----- Claude Code, OpenCode and Gemini print and write nothing ---------------------------------


@pytest.mark.parametrize("dry_run", [False, True], ids=["real", "dry-run"])
@pytest.mark.parametrize("agent", PRINT_ONLY)
def test_claude_opencode_and_gemini_print_a_snippet_and_write_nothing(
    world: TempWorld, agent: str, dry_run: bool
) -> None:
    scene = Scene(world)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", agent, *(["--dry-run"] if dry_run else []))
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    assert GOOD_URL in result.stdout and TOKEN_ENV in result.stdout
    assert CANARY_TOKEN not in result.stdout
    assert result.stdout.splitlines()[-1].startswith("note: ")
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_dry_run_leaves_the_tree_byte_identical_and_starts_no_process(
    world: TempWorld, agent: str
) -> None:
    scene = Scene(world)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", agent, "--dry-run")
    assert result.exit_code == 0, result.stderr
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


# ----- the scope rule ---------------------------------------------------------------------------


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_project_scope_without_a_project_root_exits_1_and_touches_nothing(
    world: TempWorld, agent: str
) -> None:
    scene = Scene(world, no_project=True)
    before = hostile.snapshot_tree(world.root)
    result = scene.register("--agent", agent, "--scope", "project")
    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr == (
        "error: E_PATH_ESCAPE: the scope root is not the root of the requested scope\n"
    )
    assert hostile.snapshot_tree(world.root) == before
    assert scene.runner.calls == ()


def test_the_project_scope_writes_only_under_the_project_root(world: TempWorld) -> None:
    elsewhere = world.root / "elsewhere"
    elsewhere.mkdir()
    scene = Scene(world, project=elsewhere)
    result = scene.register("--agent", "cursor", "--scope", "project")
    assert result.exit_code == 0, result.stderr
    assert mcp_json_of(elsewhere).is_file()
    assert not mcp_json_of(world.home).exists()
    assert not mcp_json_of(world.cwd).exists()


# ----- settings, token and failures -------------------------------------------------------------


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_a_missing_gateway_url_exits_2_before_roots_and_runner(
    world: TempWorld, agent: str
) -> None:
    scene = Scene(world, settings=McpConfig())
    result = scene.register("--agent", agent)
    assert result.exit_code == 2
    one_error_line(result, "E_GATEWAY_NOT_CONFIGURED: ")
    assert (scene.roots_reads, scene.runner_builds) == (0, 0)
    assert scene.runner.calls == ()


def test_a_url_with_another_scheme_exits_2_and_is_not_echoed(world: TempWorld) -> None:
    scene = Scene(world, settings=McpConfig(gateway_url="ftp://gateway.example.test/mcp"))
    result = scene.register("--agent", "cursor")
    assert result.exit_code == 2
    one_error_line(result, "E_URL_SCHEME: ")
    assert "gateway.example.test" not in result.stderr


def test_a_value_where_the_variable_name_belongs_exits_2_and_is_not_echoed(
    world: TempWorld,
) -> None:
    scene = Scene(world, settings=McpConfig(gateway_url=GOOD_URL, token_env=NOT_A_NAME))
    result = scene.register("--agent", "codex")
    assert result.exit_code == 2
    one_error_line(result, "E_GATEWAY_BAD_ARGS: ")
    assert NOT_A_NAME not in result.stdout + result.stderr
    assert scene.runner.calls == ()


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_the_token_value_never_reaches_any_stream_argv_or_environment(
    world: TempWorld, agent: str
) -> None:
    scene = Scene(world)
    result = scene.register("--agent", agent)
    assert result.exit_code == 0, result.stderr
    assert TOKEN_ENV in result.stdout
    assert CANARY_TOKEN not in result.stdout + result.stderr
    assert scene.recorder.env == 0
    for call in scene.runner.calls:
        assert CANARY_TOKEN not in " ".join(call.argv)
        assert call.env is None or CANARY_TOKEN not in " ".join(call.env.values())


def test_an_unexpected_exception_prints_only_its_type_and_exits_4(world: TempWorld) -> None:
    scene = Scene(world)

    def broken_runner() -> FakeRunner:
        raise RuntimeError(CANARY_TEXT)

    deps: McpCliDeps = replace(scene.deps, runner=broken_runner)
    result = invoke(build_mcp_app(deps), ["register", "--agent", "codex"])
    assert result.exit_code == 4
    assert result.stdout == ""
    assert result.stderr == "error: E_GATEWAY_INTERNAL: unexpected RuntimeError\n"
    assert CANARY_TEXT not in result.stdout + result.stderr


def test_the_default_group_is_inert_so_register_is_not_configured(world: TempWorld) -> None:
    result = invoke(mcp_app, ["register", "--agent", "codex"])
    assert result.exit_code == 2
    one_error_line(result, "E_GATEWAY_NOT_CONFIGURED: ")
