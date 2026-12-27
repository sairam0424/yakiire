"""Helpers of the `mcp` CLI tests: deps over a fake client, a recorder, and one invoke function.

`make_deps` builds `McpCliDeps` whose every member is a recorder or a fake: the settings, the
environment and the roots are plain values, the factory is `FakeGatewayFactory`, and the runner
fails loudly when anything builds it (the call, list and search commands never need a process).
`Recorder` counts how often each lazy member was called, so a test can prove an order: a refused
command never reaches `roots()` or the factory.
"""

from collections.abc import Mapping, Sequence
from typing import Final

import typer
from typer.testing import CliRunner, Result

from tests.install.support.adapters_gateway import FakeGatewayFactory
from tests.install.support.env import TempWorld
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.call import CallEvents
from yakiire.install.mcp.cli_mcp import McpCliDeps
from yakiire.install.mcp.gateway import GatewayClient, McpSettings
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandRunner

GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
TOKEN_ENV: Final = "YAKIIRE_GATEWAY_TEST_TOKEN"
CANARY_TOKEN: Final = "canarytokenword"
CONFIGURED: Final = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_ENV)


class Recorder:
    """How many times each lazy member of the deps was called."""

    def __init__(self) -> None:
        self.settings = 0
        self.env = 0
        self.roots = 0
        self.events = 0


def make_deps(
    world: TempWorld,
    client: GatewayClient,
    *,
    settings: McpSettings = CONFIGURED,
    env: Mapping[str, str] | None = None,
    events: CallEvents | None = None,
) -> tuple[McpCliDeps, FakeGatewayFactory, Recorder]:
    """Deps over `client`; the roots point into the temp world, the env defaults to the canary."""
    factory = FakeGatewayFactory(client)
    recorder = Recorder()
    environment = {TOKEN_ENV: CANARY_TOKEN} if env is None else dict(env)
    roots = Roots(home=world.home, state_home=world.yakiire_home, cwd=world.cwd, tmp=world.tmp)

    def load_settings() -> McpSettings:
        recorder.settings += 1
        return settings

    def read_env() -> Mapping[str, str]:
        recorder.env += 1
        return environment

    def read_roots() -> Roots:
        recorder.roots += 1
        return roots

    def read_events() -> CallEvents | None:
        recorder.events += 1
        return events

    def no_runner() -> CommandRunner:
        raise AssertionError("the call, list and search commands never build a runner")

    deps = McpCliDeps(
        load_settings=load_settings,
        env=read_env,
        roots=read_roots,
        runner=no_runner,
        factory=factory,
        events=read_events,
    )
    return deps, factory, recorder


# Plain, wide help: a runner that forces colour (GitHub Actions does) makes Rich split `--args` into
# `-` and `-args` between escape codes, and a narrow terminal wraps a flag across two lines.
PLAIN_HELP_ENV: Final[Mapping[str, str | None]] = {
    "FORCE_COLOR": None,
    "NO_COLOR": "1",
    "TERM": "dumb",
    "COLUMNS": "200",
}


def invoke(app: typer.Typer, argv: Sequence[str]) -> Result:
    """Run `argv` through the app; stdout and stderr are kept apart on the result."""
    return CliRunner().invoke(app, list(argv), env=dict(PLAIN_HELP_ENV))
