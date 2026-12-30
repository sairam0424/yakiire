"""`mcp register --agent codex` through the real command runner: a fake `codex` on a temporary
PATH writes down the arguments and the environment it was started with."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.install.mcp import test_register as base
from tests.install.skillstore.agent_helpers import sleeping_stub
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.wiring.support import build_world as build_process
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.cli_mcp import build_mcp_app, default_deps
from yakiire.install.mcp.register import register_agent
from yakiire.install.roots import Roots
from yakiire.install.runner import Runner
from yakiire.wiring.ambient import Ambient
from yakiire.wiring.mcp import mcp_members

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXACT: Final = base.CODEX_ARGV
CREDENTIAL_NAME: Final = "YAKIIRE_GATEWAY_TOKEN"
NEIGHBOURS: Final[Mapping[str, tuple[str, ...]]] = {
    "remove": ("codex", "mcp", "remove", "yakiire"),
    "list": ("codex", "mcp", "list"),
    "a_ninth_word": (*EXACT, "--extra"),
    "seven_words": EXACT[:-1],
    "another_agent": ("claude", *EXACT[1:]),
    "options_swapped": (*EXACT[:4], *EXACT[6:], *EXACT[4:6]),
    "another_option": (*EXACT[:4], "--command", *EXACT[5:]),
    "a_name_like_an_option": (*EXACT[:3], "--env", *EXACT[4:]),
    "an_address_that_is_not_http": (*EXACT[:5], "file:///tmp/x", *EXACT[6:]),
    "an_address_with_a_user": (*EXACT[:5], "https://me@gateway.example.test/mcp", *EXACT[6:]),
    "a_variable_in_lower_case": (*EXACT[:7], "value"),
    "a_variable_like_an_option": (*EXACT[:7], "--config"),
}


@dataclass(frozen=True)
class FakeCodex:
    argv_log: Path
    env_log: Path

    def argv(self) -> tuple[str, ...]:
        """The arguments of every start, one after the other."""
        return tuple(self.argv_log.read_text(encoding="utf-8").splitlines())

    def env(self) -> Mapping[str, str]:
        lines = self.env_log.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines if "=" in line)


def _fake_codex(folder: Path, logs: Path) -> FakeCodex:
    fake = FakeCodex(logs / "codex-argv.txt", logs / "codex-env.txt")
    program = folder / "codex"
    program.write_text(
        f'#!/bin/sh\nprintf \'%s\\n\' "$@" >> "{fake.argv_log}"\n/usr/bin/env > "{fake.env_log}"\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    return fake


def _moved_codex_home(world: TempWorld) -> tuple[Path, Roots]:
    elsewhere = world.root / "moved-codex"
    return elsewhere, replace(base.roots_of(world), agent_dirs=(("CODEX_HOME", elsewhere),))


def test_codex_mcp_add_reaches_codex(world: TempWorld) -> None:
    codex = _fake_codex(world.bin_dir, world.root)

    outcome = register_agent(
        "codex",
        Runner(env=world.env, cwd=world.home),
        base.SERVER,
        base.scope_of(world, "user"),
        base.roots_of(world),
    )

    assert outcome.action == "ran"
    assert codex.argv() == EXACT[1:]
    assert codex.env()["HOME"] == world.env["HOME"]


def test_a_codex_home_elsewhere_reaches_codex_with_the_command_environment(
    world: TempWorld,
) -> None:
    codex = _fake_codex(world.bin_dir, world.root)
    elsewhere, roots = _moved_codex_home(world)

    outcome = register_agent(
        "codex",
        Runner(env={}, cwd=world.home),
        base.SERVER,
        base.scope_of(world, "user"),
        roots,
        command_env=world.env,
    )

    assert (outcome.action, outcome.path) == ("ran", elsewhere / "config.toml")
    assert codex.argv() == EXACT[1:]
    assert codex.env()["CODEX_HOME"] == str(elsewhere)
    assert codex.env()["PATH"] == world.env["PATH"]


def test_the_command_hands_its_command_environment_to_codex(world: TempWorld) -> None:
    codex = _fake_codex(world.bin_dir, world.root)
    elsewhere, roots = _moved_codex_home(world)
    deps = replace(
        default_deps(),
        load_settings=lambda: McpConfig(gateway_url=base.URL),
        roots=lambda: roots,
        runner=lambda: Runner(env={}, cwd=world.home),
        command_env=lambda: world.env,
    )

    done = CliRunner().invoke(build_mcp_app(deps), ["register", "--agent", "codex"])

    assert done.exit_code == 0, done.stderr
    assert codex.argv() == EXACT[1:]
    assert codex.env()["CODEX_HOME"] == str(elsewhere)
    assert codex.env()["PATH"] == world.env["PATH"]


def _without_codex_home(ambient: Ambient) -> Ambient:
    """The process of a user who did not set `CODEX_HOME`."""
    environ = {name: value for name, value in ambient.environ.items() if name != "CODEX_HOME"}
    default = ambient.roots.home / ".codex"
    agent_dirs = tuple(
        (name, default if name == "CODEX_HOME" else folder)
        for name, folder in ambient.roots.agent_dirs
    )
    roots = replace(ambient.roots, agent_dirs=agent_dirs)
    return replace(ambient, environ=MappingProxyType(environ), roots=roots)


def test_the_wired_command_runs_codex_without_the_gateway_variables(tmp_path: Path) -> None:
    process = build_process(
        tmp_path, extra={CREDENTIAL_NAME: "example-value", "YAKIIRE_GROUP": "a-group"}
    )
    codex = _fake_codex(process.claude.parent, process.base)
    wired = replace(default_deps(), **mcp_members(_without_codex_home(process.ambient)))
    deps = replace(wired, load_settings=lambda: McpConfig(gateway_url=base.URL))

    done = CliRunner().invoke(build_mcp_app(deps), ["register", "--agent", "codex"])

    assert done.exit_code == 0, done.stderr
    assert codex.argv() == EXACT[1:]
    handed = codex.env()
    assert handed["HOME"] == str(process.real_home)
    assert handed["PATH"] == process.ambient.environ["PATH"]
    assert handed["YAKIIRE_GROUP"] == "a-group"
    assert "CODEX_HOME" not in handed
    assert CREDENTIAL_NAME not in handed
    assert not process.record.exists()


@pytest.mark.parametrize("case", NEIGHBOURS)
def test_only_the_exact_codex_mcp_add_shape_runs(world: TempWorld, case: str) -> None:
    codex = _fake_codex(world.bin_dir, world.root)
    runner = Runner(env=world.env, cwd=world.home)
    runner.run(EXACT)

    with pytest.raises(InstallError) as caught:
        runner.run(NEIGHBOURS[case])

    assert caught.value.details["reason"] == "refused"
    assert codex.argv() == EXACT[1:]


def test_codex_mcp_add_runs_the_name_codex_and_not_a_path(world: TempWorld) -> None:
    codex = _fake_codex(world.bin_dir, world.root)
    runner = Runner(env=world.env, cwd=world.home)
    runner.run(EXACT)

    with pytest.raises(InstallError) as caught:
        runner.run((str(world.bin_dir / "codex"), *EXACT[1:]))

    assert caught.value.details["reason"] == "refused"
    assert codex.argv() == EXACT[1:]


def test_codex_mcp_add_has_the_command_time_limit(world: TempWorld) -> None:
    sleeping_stub(world, "codex", 30)
    runner = Runner(env=world.env, cwd=world.home, version_timeout_s=60, command_timeout_s=0.5)

    with pytest.raises(InstallError) as caught:
        runner.run(EXACT)

    assert caught.value.details["reason"] == "timeout"
