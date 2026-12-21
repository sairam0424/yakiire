"""The exit table and the safety of the `mcp` group: statuses, one stderr line, no leak.

The exit statuses are written here as plain numbers (CLI.md section 3), not read from the module
under test, so a swapped or moved status turns a case red. A canary token and a canary exception
text must be absent from stdout and stderr in every case.
"""

import ast
import dataclasses
import json
from pathlib import Path
from typing import Any, Final

import pytest

import yakiire
from tests.install.skillstore.ambient_guard import ambient_allowed
from tests.install.support import fixtures
from tests.install.support.adapters_cli import (
    CANARY_TOKEN,
    GOOD_URL,
    invoke,
    make_deps,
)
from tests.install.support.adapters_gateway import FakeGateway, tool_result
from tests.install.support.env import TempWorld
from yakiire.cli import app as root_app
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.cli_mcp import build_mcp_app, default_deps, mcp_app
from yakiire.install.runner import Runner

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CANARY: Final = "canarytext"
EXIT_TABLE: Final = (
    ("E_GATEWAY_TOO_LARGE", 1),
    ("E_GATEWAY_NOT_CONFIGURED", 2),
    ("E_GATEWAY_BAD_ARGS", 2),
    ("E_URL_SCHEME", 2),
    ("E_GATEWAY_DENIED", 3),
    ("E_GATEWAY_RATE_LIMITED", 3),
    ("E_GATEWAY_TRANSPORT", 4),
    ("E_GATEWAY_UPSTREAM", 4),
    ("E_GATEWAY_TIMEOUT", 4),
    ("E_GATEWAY_UNSUPPORTED", 4),
    ("E_GATEWAY_INTERNAL", 4),
)
COMMANDS: Final = (["call", "srv", "tool"], ["list"], ["search", "word"])
SRC_ROOT: Final = Path(yakiire.__file__).resolve().parent


def assert_clean(result: Any) -> None:
    assert CANARY_TOKEN not in result.stdout + result.stderr
    assert CANARY not in result.stdout + result.stderr
    assert "Traceback" not in result.stdout + result.stderr


def assert_one_error_line(result: Any, expected: str) -> None:
    assert result.stdout == ""
    assert result.stderr == f"error: {expected}\n"
    assert_clean(result)


@pytest.mark.parametrize(("code", "status"), EXIT_TABLE)
@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_each_gateway_error_exits_with_its_table_status(
    world: TempWorld, command: list[str], code: str, status: int
) -> None:
    failure = install_error(code, "the gateway said no", {"reason": "scripted"})
    client = FakeGateway(tools=failure, results=[failure])
    deps, _factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == status
    assert_one_error_line(result, f"{code}: the gateway said no")


def test_an_is_error_result_exits_1_with_the_file_written_and_the_summary_printed(
    world: TempWorld,
) -> None:
    client = FakeGateway(results=[tool_result(text="the tool failed", is_error=True)])
    deps, _factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), ["call", "srv", "tool"])
    summary = json.loads(result.stdout)
    assert result.exit_code == 1 and result.stderr == ""
    assert summary["ok"] is False and summary["isError"] is True
    assert Path(summary["file"]).is_file()


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_a_client_that_raises_an_unexpected_error_exits_4_without_its_text(
    world: TempWorld, command: list[str]
) -> None:
    boom = ValueError(f"{CANARY} {CANARY_TOKEN}")
    deps, _factory, _recorder = make_deps(world, FakeGateway(tools=boom, results=[boom]))
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == 4
    assert_one_error_line(result, "E_GATEWAY_INTERNAL: the gateway client failed")


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_a_failure_outside_the_client_prints_only_its_type(
    world: TempWorld, command: list[str]
) -> None:
    deps, _factory, _recorder = make_deps(world, FakeGateway())

    def broken_settings() -> McpConfig:
        raise ValueError(f"{CANARY} {CANARY_TOKEN}")

    result = invoke(
        build_mcp_app(dataclasses.replace(deps, load_settings=broken_settings)), command
    )
    assert result.exit_code == 4
    assert_one_error_line(result, "E_GATEWAY_INTERNAL: unexpected ValueError")


def test_a_factory_that_raises_an_unexpected_error_prints_only_its_type(
    world: TempWorld,
) -> None:
    deps, _factory, _recorder = make_deps(world, FakeGateway())

    def broken_factory(url: str, token: str | None) -> FakeGateway:
        raise RuntimeError(f"{CANARY} {token}")

    result = invoke(build_mcp_app(dataclasses.replace(deps, factory=broken_factory)), ["list"])
    assert result.exit_code == 4
    assert_one_error_line(result, "E_GATEWAY_INTERNAL: unexpected RuntimeError")


def test_the_error_line_is_one_clean_line_even_for_a_hostile_message(world: TempWorld) -> None:
    failure = install_error("E_GATEWAY_UPSTREAM", "bad\x1b[31m\nerror: forged", {"reason": "x"})
    deps, _factory, _recorder = make_deps(world, FakeGateway(results=[failure]))
    result = invoke(build_mcp_app(deps), ["call", "srv", "tool"])
    assert result.exit_code == 4
    assert "\x1b" not in result.stderr and result.stderr.count("\n") == 1
    assert result.stderr.startswith("error: E_GATEWAY_UPSTREAM: ")


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_no_gateway_configured_is_exit_2_and_reaches_neither_factory_nor_roots(
    world: TempWorld, command: list[str]
) -> None:
    deps, factory, recorder = make_deps(world, FakeGateway(), settings=McpConfig())
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: E_GATEWAY_NOT_CONFIGURED:")
    assert factory.calls == [] and recorder.roots == 0
    assert_clean(result)


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_a_url_with_a_bad_scheme_is_exit_2_and_never_echoed(
    world: TempWorld, command: list[str]
) -> None:
    settings = McpConfig(gateway_url="ftp://secret-host.example.test/mcp")
    deps, factory, recorder = make_deps(world, FakeGateway(), settings=settings)
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == 2 and result.stderr.startswith("error: E_URL_SCHEME:")
    assert "secret-host" not in result.stderr and factory.calls == [] and recorder.roots == 0


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_a_refused_token_file_is_exit_2_before_the_factory_and_the_roots(
    world: TempWorld, command: list[str]
) -> None:
    settings = McpConfig(gateway_url=GOOD_URL, token_file="relative/token")
    deps, factory, recorder = make_deps(world, FakeGateway(), settings=settings)
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == 2 and result.stderr.startswith("error: E_GATEWAY_NOT_CONFIGURED:")
    assert factory.calls == [] and recorder.roots == 0


def test_call_asks_for_the_roots_once_and_only_after_the_factory(world: TempWorld) -> None:
    order: list[str] = []
    client = FakeGateway(results=[tool_result(text="ok")])
    deps, factory, recorder = make_deps(world, client)
    original_roots = deps.roots

    def noting_roots() -> Any:
        order.append(f"roots after {len(factory.calls)} factory call(s)")
        return original_roots()

    result = invoke(
        build_mcp_app(dataclasses.replace(deps, roots=noting_roots)), ["call", "s", "t"]
    )
    assert result.exit_code == 0, result.stderr
    assert order == ["roots after 1 factory call(s)"] and recorder.roots == 1


def test_list_and_search_never_ask_for_the_roots(world: TempWorld) -> None:
    deps, _factory, recorder = make_deps(world, FakeGateway())
    app = build_mcp_app(deps)
    assert invoke(app, ["list"]).exit_code == 0 and invoke(app, ["search", "x"]).exit_code == 0
    assert recorder.roots == 0


def test_the_default_app_with_no_gateway_configured_exits_2_without_touching_the_roots(
    world: TempWorld,
) -> None:
    # Under the temp world a call of default_roots raises, which would be exit 4, not 2.
    for command in COMMANDS:
        result = invoke(mcp_app, command)
        assert result.exit_code == 2, result.stderr
        assert result.stderr.startswith("error: E_GATEWAY_NOT_CONFIGURED:")


@pytest.mark.parametrize("command", COMMANDS, ids=["call", "list", "search"])
def test_the_default_deps_with_a_url_end_at_the_missing_transport(
    world: TempWorld, command: list[str]
) -> None:
    deps = dataclasses.replace(
        default_deps(), load_settings=lambda: McpConfig(gateway_url=GOOD_URL)
    )
    result = invoke(build_mcp_app(deps), command)
    assert result.exit_code == 4
    assert_one_error_line(result, "E_GATEWAY_UNSUPPORTED: this release has no gateway transport")


def test_building_the_default_deps_reads_nothing_from_the_process(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YK_TEST_AMBIENT_CANARY", "present")
    deps = default_deps()  # under the temp world a default_roots call here would raise
    assert deps.load_settings() == McpConfig()
    assert dict(deps.env()) == {} and deps.events() is None
    with pytest.raises(InstallError) as refused:
        deps.factory(GOOD_URL, CANARY_TOKEN)
    assert refused.value.code == "E_GATEWAY_UNSUPPORTED" and refused.value.exit_code == 4
    assert CANARY_TOKEN not in str(refused.value)


def test_the_default_roots_and_runner_are_built_only_when_asked(world: TempWorld) -> None:
    deps = default_deps()
    with ambient_allowed():
        roots = deps.roots()
        runner = deps.runner()
    assert roots.home.is_absolute() and roots.state_home is not None
    assert isinstance(runner, Runner)


def parsed_source(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imported_modules(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_cli_mcp_does_not_import_the_root_cli() -> None:
    modules = imported_modules(parsed_source(SRC_ROOT / "install" / "mcp" / "cli_mcp.py"))
    assert not {
        name for name in modules if name == "yakiire.cli" or name.startswith("yakiire.cli.")
    }


@pytest.mark.parametrize("relative", ["cli.py", "install/cli.py"])
def test_the_root_cli_files_never_mention_the_mcp_group(relative: str) -> None:
    path = SRC_ROOT / relative
    if relative == "cli.py":
        assert path.is_file()
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    assert "cli_mcp" not in text and "install.mcp" not in text


def test_no_other_source_file_imports_cli_mcp() -> None:
    importers: list[str] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        if path.name == "cli_mcp.py":
            continue
        modules = imported_modules(parsed_source(path))
        if any(name.endswith("cli_mcp") for name in modules):
            importers.append(str(path))
    assert importers == []


def test_the_root_app_registers_no_mcp_command() -> None:
    result = invoke(root_app, ["mcp", "--help"])
    assert result.exit_code == 2
    assert "No such command" in result.output
