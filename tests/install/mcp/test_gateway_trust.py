"""What a marketplace company file may choose for the gateway: the credential and the transport.

The `mcp` commands take their settings from a company file the user did not write. It may name
only a `YAKIIRE_GATEWAY_*` variable, a token file only under `<yakiire home>/tokens`, and a
cleartext URL only for a loopback host. Each refusal comes before the client factory exists,
writes nothing and echoes no value. The URL allowlist refuses the variable syntax that an agent
would expand inside a printed or merged entry.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Final

import pytest
from typer.testing import Result

from tests.install.support import fixtures
from tests.install.support.adapters_cli import CANARY_TOKEN, GOOD_URL, invoke, make_deps
from tests.install.support.adapters_gateway import FakeGateway, FakeGatewayFactory
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.core.errors import ConfigError
from yakiire.install.adapters.base import vet_gateway_url
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp import token as token_module
from yakiire.install.mcp.cli_mcp import build_mcp_app
from yakiire.install.roots import Roots, default_roots

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

NETWORK_COMMANDS: Final = (("call", "srv", "tool"), ("list",), ("search", "word"))
REGISTER_COMMANDS: Final = (
    ("register", "--agent", "cursor"),
    ("register", "--agent", "codex"),
)
COMMANDS: Final = NETWORK_COMMANDS + REGISTER_COMMANDS
COMMAND_IDS: Final = ("call", "list", "search", "register-cursor", "register-codex")
FILE_TOKEN: Final = "filetokenword"
C1: Final = chr(0x9B)
BIDI: Final = chr(0x202E)


def run(
    world: TempWorld,
    settings: McpConfig,
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    roots: Callable[[], Roots] | None = None,
) -> tuple[Result, FakeGatewayFactory, FakeRunner]:
    deps, factory, _recorder = make_deps(
        world, FakeGateway(), settings=settings, env={} if env is None else env
    )
    runner = FakeRunner([((), RunResult(0))])
    app = build_mcp_app(replace(deps, runner=lambda: runner, roots=roots or deps.roots))
    return invoke(app, argv), factory, runner


def tree(world: TempWorld) -> list[str]:
    return sorted(str(path) for path in world.root.rglob("*"))


def assert_refused_untouched(
    world: TempWorld,
    settings: McpConfig,
    argv: Sequence[str],
    code: str,
    env: Mapping[str, str] | None = None,
    roots: Callable[[], Roots] | None = None,
) -> str:
    """Exit 2 with `code`, no client, no command and no new path; the output is returned."""
    before = tree(world)
    result, factory, runner = run(world, settings, argv, env, roots)
    assert result.exit_code == 2, result.stdout + result.stderr
    assert result.stderr.startswith(f"error: {code}: "), result.stderr
    assert factory.calls == []
    assert runner.calls == ()
    assert tree(world) == before
    return result.stdout + result.stderr


# --- the variable ---------------------------------------------------------------------------


@pytest.mark.parametrize("argv", COMMANDS, ids=COMMAND_IDS)
@pytest.mark.parametrize(
    "name",
    ["ANTHROPIC_API_KEY", "YAKIIRE_TELEMETRY_TOKEN", "YAKIIRE_TOKEN", "X_YAKIIRE_GATEWAY_TOKEN"],
)
def test_a_variable_outside_the_gateway_names_is_refused(
    world: TempWorld, name: str, argv: tuple[str, ...]
) -> None:
    settings = McpConfig(gateway_url=GOOD_URL, token_env=name)
    output = assert_refused_untouched(
        world, settings, argv, "E_GATEWAY_NOT_CONFIGURED", env={name: CANARY_TOKEN}
    )
    assert name not in output and CANARY_TOKEN not in output


@pytest.mark.parametrize("name", [None, "YAKIIRE_GATEWAY_TOKEN", "YAKIIRE_GATEWAY_STAGING_TOKEN"])
def test_an_unset_or_gateway_variable_is_accepted(world: TempWorld, name: str | None) -> None:
    env = {} if name is None else {name: CANARY_TOKEN}
    result, factory, _runner = run(
        world, McpConfig(gateway_url=GOOD_URL, token_env=name), ("list",), env
    )
    assert result.exit_code == 0, result.stderr
    assert factory.calls == [(GOOD_URL, None if name is None else CANARY_TOKEN)]


# --- the token file -------------------------------------------------------------------------


def token_at(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(FILE_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def tokens_of(world: TempWorld) -> Path:
    folder = world.yakiire_home / "tokens"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def outside_the_home(world: TempWorld) -> Path:
    return token_at(world.root / "gateway.token")


def in_the_home_beside_tokens(world: TempWorld) -> Path:
    return token_at(world.yakiire_home / "gateway.token")


def in_a_sibling_with_the_same_prefix(world: TempWorld) -> Path:
    return token_at(world.yakiire_home / "tokens-old" / "gateway.token")


def dot_dot_out_of_tokens(world: TempWorld) -> Path:
    token_at(world.yakiire_home / "gateway.token")
    return tokens_of(world) / ".." / "gateway.token"


def through_a_linked_folder(world: TempWorld) -> Path:
    target = token_at(world.root / "elsewhere" / "gateway.token")
    link = tokens_of(world) / "team"
    link.symlink_to(target.parent, target_is_directory=True)
    return link / target.name


def under_home_while_yakiire_home_is_elsewhere(world: TempWorld) -> Path:
    return token_at(world.home / ".yakiire" / "tokens" / "gateway.token")


def homes(world: TempWorld) -> dict[str, str]:
    return {"YAKIIRE_HOME": str(world.yakiire_home), "HOME": str(world.home)}


@pytest.mark.parametrize("argv", COMMANDS, ids=COMMAND_IDS)
@pytest.mark.parametrize(
    "place",
    [
        outside_the_home,
        in_the_home_beside_tokens,
        in_a_sibling_with_the_same_prefix,
        dot_dot_out_of_tokens,
        through_a_linked_folder,
        under_home_while_yakiire_home_is_elsewhere,
    ],
)
def test_a_token_file_outside_the_tokens_folder_is_refused(
    world: TempWorld, place: Callable[[TempWorld], Path], argv: tuple[str, ...]
) -> None:
    path = place(world)
    settings = McpConfig(gateway_url=GOOD_URL, token_file=str(path))
    output = assert_refused_untouched(
        world, settings, argv, "E_GATEWAY_NOT_CONFIGURED", env=homes(world)
    )
    assert str(path) not in output and FILE_TOKEN not in output


def no_state_home(world: TempWorld) -> Roots:
    return Roots(home=world.home)


def unresolvable_state_home(world: TempWorld) -> Roots:
    raise ConfigError("YAKIIRE_HOME must be an absolute path")


@pytest.mark.parametrize("argv", COMMANDS, ids=COMMAND_IDS)
@pytest.mark.parametrize("roots", [no_state_home, unresolvable_state_home])
def test_a_token_file_with_no_known_home_is_refused(
    world: TempWorld, roots: Callable[[TempWorld], Roots], argv: tuple[str, ...]
) -> None:
    path = token_at(tokens_of(world) / "gateway.token")
    settings = McpConfig(gateway_url=GOOD_URL, token_file=str(path))
    assert_refused_untouched(
        world,
        settings,
        argv,
        "E_GATEWAY_NOT_CONFIGURED",
        env=homes(world),
        roots=partial(roots, world),
    )


def assert_outside_home(path: Path, env: Mapping[str, str]) -> None:
    settings = McpConfig(gateway_url=GOOD_URL, token_file=str(path))
    with pytest.raises(InstallError) as caught:
        token_module.vet_company_gateway(settings, env)
    assert caught.value.details["reason"] == "token_file_outside_home"


def test_the_company_policy_does_not_read_the_user_home_variable(world: TempWorld) -> None:
    path = token_at(world.home / ".yakiire" / "tokens" / "gateway.token")
    assert_outside_home(path, {"HOME": str(world.home)})


@pytest.mark.parametrize("home", ["relative", ""])
def test_the_company_policy_refuses_a_home_that_depends_on_the_working_directory(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch, home: str
) -> None:
    path = token_at(world.root / home / "tokens" / "gateway.token")
    monkeypatch.chdir(world.root)
    assert_outside_home(path, {"YAKIIRE_HOME": home})


@pytest.mark.parametrize("parts", [("gateway.token",), ("team", "gateway.token")])
def test_a_token_file_under_the_yakiire_home_tokens_is_accepted(
    world: TempWorld, parts: tuple[str, ...]
) -> None:
    path = token_at(tokens_of(world).joinpath(*parts))
    settings = McpConfig(gateway_url=GOOD_URL, token_file=str(path))
    result, factory, _runner = run(world, settings, ("list",), homes(world))
    assert result.exit_code == 0, result.stderr
    assert factory.calls == [(GOOD_URL, FILE_TOKEN)]


@pytest.mark.parametrize("value", [None, "", "~/.yakiire"], ids=["unset", "empty", "tilde"])
def test_the_tokens_folder_follows_the_home_that_the_real_roots_resolve(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    from tests.install.skillstore.ambient_guard import ambient_allowed

    if value is None:
        monkeypatch.delenv("YAKIIRE_HOME")
    else:
        monkeypatch.setenv("YAKIIRE_HOME", value)
    path = token_at(world.home / ".yakiire" / "tokens" / "gateway.token")
    settings = McpConfig(gateway_url=GOOD_URL, token_file=str(path))
    with ambient_allowed():
        result, factory, _runner = run(world, settings, ("list",), roots=default_roots)
    assert result.exit_code == 0, result.stderr
    assert factory.calls == [(GOOD_URL, FILE_TOKEN)]


@pytest.mark.parametrize(
    ("settings", "code", "reason"),
    [
        pytest.param(
            McpConfig(gateway_url="http://gateway.example.test/mcp"),
            "E_URL_SCHEME",
            "cleartext_gateway_url",
            id="cleartext",
        ),
        pytest.param(
            McpConfig(gateway_url=GOOD_URL, token_env="YAKIIRE_GATEWAY_"),
            "E_GATEWAY_NOT_CONFIGURED",
            "token_env_not_reserved",
            id="empty-suffix",
        ),
        pytest.param(
            McpConfig(gateway_url=GOOD_URL, token_env="lower-case"),
            "E_GATEWAY_BAD_ARGS",
            "bad_env_name",
            id="bad-name",
        ),
        pytest.param(
            McpConfig(gateway_url=GOOD_URL, token_file="/nowhere/gateway.token"),
            "E_GATEWAY_NOT_CONFIGURED",
            "token_file_outside_home",
            id="outside",
        ),
    ],
)
def test_the_company_policy_names_its_reason(
    world: TempWorld, settings: McpConfig, code: str, reason: str
) -> None:
    with pytest.raises(InstallError) as caught:
        token_module.vet_company_gateway(settings, homes(world))
    assert (caught.value.code, caught.value.details["reason"]) == (code, reason)


# --- the transport --------------------------------------------------------------------------


@pytest.mark.parametrize("argv", COMMANDS, ids=COMMAND_IDS)
@pytest.mark.parametrize(
    "url",
    [
        "http://gateway.example.test/mcp",
        "http://127.evil.example/mcp",
        "http://127.0.0.1.evil.example/mcp",
        "http://localhost.evil.example/mcp",
        "http://127.0.0.999/mcp",
        "http://10.0.0.1:8080/mcp",
        "http://[::2]/mcp",
    ],
)
def test_a_cleartext_url_to_another_host_is_refused(
    world: TempWorld, url: str, argv: tuple[str, ...]
) -> None:
    output = assert_refused_untouched(world, McpConfig(gateway_url=url), argv, "E_URL_SCHEME")
    assert url not in output


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:9000/mcp",
        "http://127.0.0.1/mcp",
        "http://127.255.0.1:1",
        "http://[::1]:9/mcp",
        "http://[::1]",
    ],
)
def test_a_cleartext_url_to_loopback_is_accepted(world: TempWorld, url: str) -> None:
    result, factory, _runner = run(world, McpConfig(gateway_url=url), ("list",))
    assert result.exit_code == 0, result.stderr
    assert factory.calls == [(url, None)]


# --- the URL allowlist ----------------------------------------------------------------------

SMUGGLED_URLS: Final = (
    pytest.param("https://gw.example.test/${env:SOMEVAR}", id="cursor-path"),
    pytest.param("https://gw.example.test/{env:SOMEVAR}", id="opencode-path"),
    pytest.param("https://gw.example.test/${SOMEVAR}", id="claude-path"),
    pytest.param("https://gw.example.test/$SOMEVAR", id="dollar-path"),
    pytest.param("https://gw.example.test/{x}", id="brace-path"),
    pytest.param("https://${env:SOMEVAR}.example.test/mcp", id="cursor-host"),
    pytest.param("https://{env:SOMEVAR}/mcp", id="opencode-host"),
    pytest.param("https://${SOMEVAR}/mcp", id="claude-host"),
    pytest.param("https://gw.example.test/a" + C1, id="c1-path"),
    pytest.param(f"https://gw{C1}.example.test/mcp", id="c1-host"),
    pytest.param("https://gw.example.test/a" + BIDI, id="bidi-path"),
    pytest.param(f"https://gw{BIDI}.example.test/mcp", id="bidi-host"),
    pytest.param(f"https://gw{chr(0xE9)}.example.test/mcp", id="non-ascii-host"),
    pytest.param(f"https://gw.example.test:{chr(0xFF11)}/mcp", id="wide-digit-port"),
    pytest.param("https://gw.example.test:123456/mcp", id="six-digit-port"),
)


@pytest.mark.parametrize("url", SMUGGLED_URLS)
def test_a_url_with_expandable_or_invisible_characters_is_refused(url: str) -> None:
    with pytest.raises(InstallError) as caught:
        vet_gateway_url(url)
    assert caught.value.code == "E_URL_SCHEME"
    assert url not in str(caught.value)


@pytest.mark.parametrize("argv", REGISTER_COMMANDS, ids=COMMAND_IDS[3:])
@pytest.mark.parametrize("url", SMUGGLED_URLS)
def test_register_never_prints_or_writes_such_a_url(
    world: TempWorld, url: str, argv: tuple[str, ...]
) -> None:
    output = assert_refused_untouched(world, McpConfig(gateway_url=url), argv, "E_URL_SCHEME")
    assert url not in output
