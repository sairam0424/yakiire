"""The `mcp` commands over one reading of the process: the settings, the gateway variables, the
roots and the command runner."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.install.support.market import build_acme
from tests.wiring.support import World, build_world
from yakiire.install.mcp.cli_mcp import McpCliDeps, build_mcp_app, default_deps
from yakiire.wiring.ambient import Ambient
from yakiire.wiring.mcp import mcp_members

SHA12: Final = "0123456789ab"
GATEWAY: Final = "https://gw.example.com/mcp"
GATEWAY_BLOCK: Final = f"mcp: {{gateway_url: '{GATEWAY}'}}\n"
CREDENTIAL_NAME: Final = "YAKIIRE_GATEWAY_TOKEN"


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    """A world with fake agent programs. The `PATH` of this process holds those alone, and its
    `HOME` is a folder that stays empty: no command writes under it."""
    built = build_world(tmp_path)
    untouched = built.base / "untouched-home"
    untouched.mkdir()
    monkeypatch.setenv("HOME", str(untouched))
    monkeypatch.setenv("PATH", str(built.claude.parent))
    yield built
    assert list(untouched.iterdir()) == []


def _fake_codex(world: World) -> Path:
    """A `codex` beside the fake `claude`; the file it returns exists once it was started."""
    marker = world.base / "codex-ran.txt"
    program = world.claude.parent / "codex"
    program.write_text(f'#!/bin/sh\necho "$@" >> "{marker}"\n', encoding="utf-8")
    program.chmod(0o755)
    return marker


def _state(world: World) -> Path:
    return Path(world.ambient.environ["YAKIIRE_HOME"])


def _company(world: World, block: str = GATEWAY_BLOCK) -> None:
    """A synced acme release whose company file ends in `block`, named by `local.yaml`."""
    market = _state(world) / "marketplaces" / "acme"
    release = market / "releases" / SHA12
    release.mkdir(parents=True)
    build_acme(release)
    company = release / "config" / "company.yaml"
    company.write_text(company.read_text("utf-8") + block, encoding="utf-8")
    (market / "current").symlink_to(Path("releases") / SHA12)
    (_state(world) / "local.yaml").write_text(
        "version: 1\nmarketplace: {name: acme, url: 'https://git.example.com/acme.git'}\n",
        encoding="utf-8",
    )


def _with_environ(ambient: Ambient, extra: Mapping[str, str]) -> Ambient:
    return replace(ambient, environ=MappingProxyType({**ambient.environ, **extra}))


def _deps(ambient: Ambient) -> McpCliDeps:
    """`default_deps()` with the members for `ambient` in place."""
    return replace(default_deps(), **mcp_members(ambient))


def _invoke(world: World, *args: str, ambient: Ambient | None = None) -> Result:
    chosen = world.ambient if ambient is None else ambient
    return CliRunner().invoke(build_mcp_app(_deps(chosen)), list(args))


def _tree(folder: Path) -> tuple[str, ...]:
    return tuple(sorted(str(path.relative_to(folder)) for path in folder.rglob("*")))


# --- the settings ---------------------------------------------------------------------------------


def test_without_a_gateway_url_a_network_command_says_none_is_configured(world: World) -> None:
    done = _invoke(world, "list")

    assert done.exit_code == 2
    assert "E_GATEWAY_NOT_CONFIGURED" in done.stderr
    assert not world.record.exists()


@pytest.mark.parametrize(
    "command", [("list",), ("search", "issues"), ("call", "tracker", "find")], ids=lambda c: c[0]
)
def test_the_network_commands_answer_that_there_is_no_transport(
    world: World, command: tuple[str, ...]
) -> None:
    _company(world)
    codex = _fake_codex(world)
    before = _tree(_state(world))

    done = _invoke(world, *command)

    assert done.exit_code != 0
    assert "E_GATEWAY_UNSUPPORTED" in done.stderr
    assert _tree(_state(world)) == before
    assert not world.record.exists()
    assert not codex.exists()


def test_the_rules_for_a_company_gateway_apply(world: World) -> None:
    _company(world, "mcp: {gateway_url: 'http://gw.example.com/mcp'}\n")

    done = _invoke(world, "register", "--agent", "claude-code")

    assert done.exit_code != 0
    assert "E_URL_SCHEME" in done.stderr
    assert done.stdout == ""


def test_a_project_file_cannot_set_the_gateway(world: World) -> None:
    (world.work / ".git").mkdir()
    folder = world.work / ".yakiire"
    folder.mkdir()
    (folder / "yakiire.yaml").write_text(f"version: 1\n{GATEWAY_BLOCK}", encoding="utf-8")

    done = _invoke(world, "register", "--agent", "claude-code")

    assert done.exit_code != 0
    assert "E_CONFIG_FORBIDDEN_KEY" in done.stderr


def test_building_the_commands_reads_no_layer_file(world: World) -> None:
    _state(world).mkdir(parents=True)
    (_state(world) / "local.yaml").write_text(": not a mapping", encoding="utf-8")

    done = _invoke(world, "--help")

    assert done.exit_code == 0
    assert "register" in done.stdout


# --- register -------------------------------------------------------------------------------------


def test_register_prints_the_claude_command_and_starts_nothing(world: World) -> None:
    _company(world)

    done = _invoke(world, "register", "--agent", "claude-code")

    assert done.exit_code == 0, done.stderr
    assert done.stdout.startswith("claude mcp add-json yakiire ")
    assert GATEWAY in done.stdout
    assert not world.record.exists()


def test_a_codex_dry_run_shows_the_command_and_starts_nothing(world: World) -> None:
    _company(world)
    codex = _fake_codex(world)

    done = _invoke(world, "register", "--agent", "codex", "--dry-run")

    assert done.exit_code == 0, done.stderr
    assert f"codex mcp add yakiire --url {GATEWAY}" in done.stdout
    assert CREDENTIAL_NAME in done.stdout
    assert "dry run: the command was not run" in done.stdout
    assert not codex.exists()


def test_codex_without_a_dry_run_is_refused_before_any_program_starts(world: World) -> None:
    _company(world)
    codex = _fake_codex(world)

    done = _invoke(world, "register", "--agent", "codex")

    assert done.exit_code != 0
    assert "E_AGENT_CMD_FAILED" in done.stderr
    assert "was refused" in done.stderr
    assert not codex.exists()
    assert not (world.real_home / "moved-codex").exists()


def test_register_merges_the_cursor_file_under_the_home_of_the_reading(world: World) -> None:
    _company(world)

    done = _invoke(world, "register", "--agent", "cursor")

    assert done.exit_code == 0, done.stderr
    written = world.real_home / ".cursor" / "mcp.json"
    assert done.stdout.startswith(f"merged: {written}")
    assert GATEWAY in written.read_text("utf-8")


def test_project_scope_is_the_repository_around_the_working_folder(world: World) -> None:
    _company(world)
    below = world.work / "below"
    below.mkdir()
    (world.work / ".git").mkdir()
    inside = replace(world.ambient, roots=replace(world.ambient.roots, cwd=below))

    done = _invoke(world, "register", "--agent", "cursor", "--scope", "project", ambient=inside)

    assert done.exit_code == 0, done.stderr
    assert GATEWAY in (world.work / ".cursor" / "mcp.json").read_text("utf-8")
    assert not (world.real_home / ".cursor").exists()


def test_project_scope_without_a_repository_is_refused(world: World) -> None:
    _company(world)

    done = _invoke(world, "register", "--agent", "cursor", "--scope", "project")

    assert done.exit_code != 0
    assert "E_PATH_ESCAPE" in done.stderr
    assert not (world.work / ".cursor").exists()


# --- what the commands are handed -----------------------------------------------------------------


def test_the_environment_of_the_commands_holds_the_gateway_variables_alone(world: World) -> None:
    ambient = _with_environ(world.ambient, {CREDENTIAL_NAME: "example-value"})

    handed = _deps(ambient).env()

    assert dict(handed) == {CREDENTIAL_NAME: "example-value"}


def test_a_program_runs_in_the_folders_of_the_roots_without_the_gateway_variables(
    world: World,
) -> None:
    ambient = _with_environ(world.ambient, {CREDENTIAL_NAME: "example-value"})

    _deps(ambient).runner().run([str(world.claude), "--version"])

    recorded = world.recorded()
    assert recorded["HOME"] == str(world.real_home)
    assert recorded["CODEX_HOME"] == str(world.real_home / "moved-codex")
    assert CREDENTIAL_NAME not in recorded
    assert world.recorded_cwd() == world.work


def test_importing_the_module_loads_no_command_or_engine_module() -> None:
    script = (
        "import sys\n"
        "import yakiire.wiring.mcp\n"
        "wanted = ('typer', 'asyncio', 'yakiire.install.mcp.cli_mcp', 'yakiire.install.layers',"
        " 'yakiire.install.runner', 'yakiire.core.proc')\n"
        "print([name for name in wanted if name in sys.modules])\n"
    )

    done = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, env={}, check=True
    )

    assert done.stdout.strip() == "[]"
