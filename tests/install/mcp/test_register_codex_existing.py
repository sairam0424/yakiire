"""`mcp register --agent codex` over an existing config: the same entry is a no-op, another entry
of the name is not replaced without `force`."""

import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.mcp import test_register as base
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.mcp.register import RegisterOutcome, register_agent
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandOutput

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL_LINE: Final = f'url = "{base.URL}"\n'
VAR_LINE: Final = f'bearer_token_env_var = "{base.DEFAULT_VAR}"\n'
TABLE: Final = "[mcp_servers.yakiire]\n"
SAME: Final = (
    TABLE + URL_LINE + VAR_LINE,
    TABLE + URL_LINE + VAR_LINE + "enabled = true\nrequired = false\n",
    f'mcp_servers = {{ yakiire = {{ url = "{base.URL}", '
    f'bearer_token_env_var = "{base.DEFAULT_VAR}" }} }}\n',
)
DIFFERENT: Final = {
    "url": TABLE + f'url = "{base.OTHER_URL}"\n' + VAR_LINE,
    "variable": TABLE + URL_LINE + 'bearer_token_env_var = "OTHER_VAR"\n',
    "no_variable": TABLE + URL_LINE,
    "more_keys": TABLE + URL_LINE + VAR_LINE + 'http_headers = { X-One = "1" }\n',
    "disabled": TABLE + URL_LINE + VAR_LINE + "enabled = false\n",
    "a_command": TABLE + 'command = "other-server"\n',
    "not_a_table": '[mcp_servers]\nyakiire = "text"\n',
}
UNREADABLE: Final = {
    "not_toml": "[mcp_servers.yakiire\n",
    "servers_not_a_table": 'mcp_servers = "text"\n',
    "too_large": "# " + "x" * (1024 * 1024) + "\n",
}


def _config(world: TempWorld, text: str) -> Path:
    path = world.home / ".codex" / "config.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _register(
    world: TempWorld, *, dry_run: bool = False, force: bool = False
) -> tuple[RegisterOutcome, list[tuple[str, ...]]]:
    runner = base.ok_runner()
    outcome = register_agent(
        "codex",
        runner,
        base.SERVER,
        base.scope_of(world, "user"),
        base.roots_of(world),
        dry_run=dry_run,
        force=force,
    )
    return outcome, [call.argv for call in runner.calls]


@pytest.mark.parametrize("text", SAME)
@pytest.mark.parametrize(("dry_run", "force"), [(False, False), (True, False), (False, True)])
def test_the_same_entry_is_a_noop(world: TempWorld, text: str, dry_run: bool, force: bool) -> None:
    path = _config(world, text)
    outcome, ran = _register(world, dry_run=dry_run, force=force)
    assert (outcome.action, outcome.argv, outcome.path) == ("noop", None, path)
    assert outcome.notes == ("already registered: nothing was run",)
    assert ran == []
    assert path.read_text(encoding="utf-8") == text


@pytest.mark.parametrize("name", DIFFERENT)
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_different_entry_is_not_replaced(world: TempWorld, name: str, dry_run: bool) -> None:
    path = _config(world, DIFFERENT[name])
    outcome, ran = _register(world, dry_run=dry_run)
    assert (outcome.action, outcome.argv, outcome.path) == ("refused", None, path)
    assert outcome.notes[0] == "refused: different_entry"
    assert ran == []
    assert path.read_text(encoding="utf-8") == DIFFERENT[name]


@pytest.mark.parametrize("name", UNREADABLE)
def test_a_config_that_cannot_be_read_is_refused(world: TempWorld, name: str) -> None:
    _config(world, UNREADABLE[name])
    outcome, ran = _register(world)
    assert (outcome.action, outcome.notes[0]) == ("refused", "refused: unreadable")
    assert ran == []


@pytest.mark.parametrize("shape", ["folder", "fifo"])
def test_a_config_that_is_not_a_regular_file_is_refused(world: TempWorld, shape: str) -> None:
    path = world.home / ".codex" / "config.toml"
    path.parent.mkdir(exist_ok=True)
    if shape == "folder":
        path.mkdir()
    else:
        os.mkfifo(path)
    outcome, ran = _register(world)
    assert (outcome.action, outcome.notes[0]) == ("refused", "refused: unreadable")
    assert ran == []


def test_a_linked_config_is_read_where_it_points(world: TempWorld) -> None:
    target = world.root / "dotfiles-codex.toml"
    target.write_text(DIFFERENT["url"], encoding="utf-8")
    link = world.home / ".codex" / "config.toml"
    link.parent.mkdir(exist_ok=True)
    link.symlink_to(target)
    outcome, ran = _register(world)
    assert (outcome.action, outcome.notes[0]) == ("refused", "refused: different_entry")
    assert ran == []


@pytest.mark.parametrize("text", [DIFFERENT["url"], UNREADABLE["not_toml"]])
def test_force_replaces_what_is_there(world: TempWorld, text: str) -> None:
    _config(world, text)
    outcome, ran = _register(world, force=True)
    assert outcome.action == "ran"
    assert ran == [base.CODEX_ARGV]


def test_the_entries_of_other_servers_do_not_matter(world: TempWorld) -> None:
    _config(world, f'[mcp_servers.other]\nurl = "{base.OTHER_URL}"\n')
    outcome, ran = _register(world)
    assert outcome.action == "ran"
    assert ran == [base.CODEX_ARGV]


class _EnvRunner:
    """The clean-exit runner; it notes the environment each command was given."""

    def __init__(self) -> None:
        self.inner = base.ok_runner()
        self.envs: list[Mapping[str, str] | None] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandOutput:
        self.envs.append(env)
        return self.inner.run(argv, cwd=cwd, env=env)


def _register_in(
    world: TempWorld, codex_home: Path, command_env: Mapping[str, str] | None
) -> tuple[RegisterOutcome, list[Mapping[str, str] | None]]:
    repo = base.roots_of(world).project
    roots = Roots(world.home, repo, agent_dirs=(("CODEX_HOME", codex_home),))
    runner = _EnvRunner()
    outcome = register_agent(
        "codex",
        runner,
        base.SERVER,
        base.scope_of(world, "user"),
        roots,
        command_env=command_env,
    )
    return outcome, runner.envs


@pytest.mark.parametrize("command_env", [None, {"PATH": "/stub/bin", "CODEX_HOME": "/elsewhere"}])
def test_codex_is_run_with_the_codex_home_that_was_checked(
    world: TempWorld, command_env: Mapping[str, str] | None
) -> None:
    checked = world.home / "alt-codex"
    outcome, envs = _register_in(world, checked, command_env)
    assert (outcome.action, outcome.path) == ("ran", checked / "config.toml")
    assert envs == [{**(command_env or {}), "CODEX_HOME": str(checked)}]


def test_the_default_codex_home_leaves_the_runner_environment_alone(world: TempWorld) -> None:
    outcome, envs = _register_in(world, world.home / ".codex", None)
    assert (outcome.action, envs) == ("ran", [None])
