"""S05 pipeline M3, unit U8: `token create` and the collision-guarded registration.

The token value is read back from the file the command wrote; it must appear nowhere else: not on
stdout, not on stderr, not in the database, not in any other file of the state folder.
"""

from __future__ import annotations

import base64
import os
import re
import stat
from pathlib import Path
from typing import Any, Final

import pytest
import typer
import typer.main
from typer.testing import CliRunner

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.core.config import db_path
from yakiire.telemetry.cli_pipeline import (
    PIPELINE_COMMAND_NAMES,
    pipeline_app,
    register_pipeline_commands,
)

EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
TOKEN_FILE: Final[str] = "collector.token"
TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_-]{43}\n")
TOKEN_BYTES: Final[int] = 32


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _create(home: Path, *args: str) -> Any:
    return cs.run("token", "create", "--home", str(home), *args)


def _commands(app: typer.Typer) -> dict[str, Any]:
    found = getattr(typer.main.get_command(app), "commands", None)
    assert isinstance(found, dict), "the app collapsed into a single command"
    return found


# --- token create -------------------------------------------------------------------------------


def test_create_prints_exactly_the_path_and_writes_a_private_token(tmp_path: Path) -> None:
    home = tmp_path / "fresh"
    result = _create(home)
    token_file = home / "telemetry" / TOKEN_FILE
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == f"{token_file}\n"
    assert result.stderr == ""
    assert _mode(token_file) == 0o600
    assert _mode(home / "telemetry") == 0o700
    text = token_file.read_text()
    assert TOKEN_PATTERN.fullmatch(text)
    assert len(base64.urlsafe_b64decode(text.strip() + "=")) == TOKEN_BYTES


def test_an_existing_telemetry_folder_keeps_its_mode(tmp_path: Path) -> None:
    folder = tmp_path / "home" / "telemetry"
    folder.mkdir(parents=True)
    folder.chmod(0o755)
    assert _create(tmp_path / "home").exit_code == EXIT_OK
    assert _mode(folder) == 0o755


def test_two_homes_get_two_different_tokens(tmp_path: Path) -> None:
    _create(tmp_path / "one")
    _create(tmp_path / "two")
    first = (tmp_path / "one" / "telemetry" / TOKEN_FILE).read_text()
    second = (tmp_path / "two" / "telemetry" / TOKEN_FILE).read_text()
    assert first != second


def test_the_token_value_is_nowhere_but_in_its_file(tmp_path: Path) -> None:
    home = cs.t5_home(tmp_path)
    database = db_path(home).read_bytes()
    result = _create(home)
    token_file = home / "telemetry" / TOKEN_FILE
    token = token_file.read_text().strip()
    assert result.exit_code == EXIT_OK, result.stderr
    assert token not in result.stdout + result.stderr + result.output
    assert db_path(home).read_bytes() == database
    others = [path for path in home.rglob("*") if path.is_file() and path != token_file]
    assert others, "the T5 home must hold files to check"
    assert all(token.encode() not in path.read_bytes() for path in others)


def test_a_second_create_without_rotate_exits_2_and_changes_nothing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _create(home)
    token_file = home / "telemetry" / TOKEN_FILE
    before = token_file.read_bytes()
    result = _create(home)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr == f"token file exists: {token_file} (pass --rotate to replace it)\n"
    assert token_file.read_bytes() == before
    assert before.decode().strip() not in result.stderr


def test_rotate_replaces_the_value_atomically_and_keeps_the_mode(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _create(home)
    token_file = home / "telemetry" / TOKEN_FILE
    old = token_file.read_text()
    token_file.chmod(0o644)
    result = _create(home, "--rotate")
    new = token_file.read_text()
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == f"{token_file}\n"
    assert new != old
    assert TOKEN_PATTERN.fullmatch(new)
    assert _mode(token_file) == 0o600
    assert [path.name for path in token_file.parent.iterdir()] == [TOKEN_FILE]
    assert new.strip() not in result.stdout + result.stderr


def test_rotate_without_an_existing_file_creates_it(tmp_path: Path) -> None:
    home = tmp_path / "home"
    result = _create(home, "--rotate")
    token_file = home / "telemetry" / TOKEN_FILE
    assert result.exit_code == EXIT_OK, result.stderr
    assert TOKEN_PATTERN.fullmatch(token_file.read_text())
    assert _mode(token_file) == 0o600
    assert _mode(token_file.parent) == 0o700


@pytest.mark.parametrize("rotate", [False, True])
def test_a_symlink_destination_is_refused_and_its_target_untouched(
    tmp_path: Path, rotate: bool
) -> None:
    home = tmp_path / "home"
    folder = home / "telemetry"
    folder.mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    link = folder / TOKEN_FILE
    link.symlink_to(victim)
    result = _create(home, *(["--rotate"] if rotate else []))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert victim.read_text() == "keep"
    assert link.is_symlink()
    assert os.readlink(link) == str(victim)


@pytest.mark.parametrize("rotate", [False, True])
def test_a_dangling_symlink_is_refused_and_its_target_never_created(
    tmp_path: Path, rotate: bool
) -> None:
    home = tmp_path / "home"
    folder = home / "telemetry"
    folder.mkdir(parents=True)
    missing = tmp_path / "missing.txt"
    (folder / TOKEN_FILE).symlink_to(missing)
    result = _create(home, *(["--rotate"] if rotate else []))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert not missing.exists()


@pytest.mark.parametrize("rotate", [False, True])
def test_a_folder_in_place_of_the_file_is_refused(tmp_path: Path, rotate: bool) -> None:
    home = tmp_path / "home"
    (home / "telemetry" / TOKEN_FILE).mkdir(parents=True)
    result = _create(home, *(["--rotate"] if rotate else []))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert (home / "telemetry" / TOKEN_FILE).is_dir()


def test_token_file_option_writes_elsewhere_and_prints_that_path(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere" / "my.token"
    target.parent.mkdir()
    home = tmp_path / "home"
    result = _create(home, "--token-file", str(target))
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == f"{target}\n"
    assert TOKEN_PATTERN.fullmatch(target.read_text())
    assert _mode(target) == 0o600
    assert not home.exists(), "a token file outside the telemetry folder must not make it"


def test_token_file_in_a_missing_folder_is_a_runtime_failure(tmp_path: Path) -> None:
    target = tmp_path / "missing-folder" / "my.token"
    result = _create(tmp_path / "home", "--token-file", str(target))
    assert result.exit_code == EXIT_RUNTIME
    assert result.stdout == ""
    assert result.stderr.startswith("cannot create the token file: ")
    assert str(target) in result.stderr
    assert not target.parent.exists()


def test_yakiire_home_variable_names_the_home_when_no_option_is_given(tmp_path: Path) -> None:
    home = tmp_path / "from-env"
    result = cs.run("token", "create", env={"YAKIIRE_HOME": str(home)})
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == f"{home / 'telemetry' / TOKEN_FILE}\n"


def test_a_relative_yakiire_home_is_a_usage_refusal() -> None:
    result = cs.run("token", "create", env={"YAKIIRE_HOME": "relative/dir"})
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""


# --- the token group ------------------------------------------------------------------------------


def test_token_group_has_a_callback_so_create_stays_a_sub_command() -> None:
    result = cs.run("token", "--help")
    assert result.exit_code == EXIT_OK
    assert "create" in result.stdout
    token = _commands(pipeline_app)["token"]
    assert sorted(token.commands) == ["create"]


# --- register_pipeline_commands -------------------------------------------------------------------


def test_registering_on_a_fresh_typer_binds_otel_env_and_token() -> None:
    target = typer.Typer()
    register_pipeline_commands(target)
    assert {"otel-env", "token"} <= set(_commands(target))
    result = CliRunner().invoke(target, ["otel-env", "--user-ref", "carol"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert "enduser.id=carol" in result.stdout


def test_registering_keeps_the_commands_the_target_already_has() -> None:
    target = typer.Typer()

    @target.command()
    def status() -> None:
        typer.echo("fine")

    register_pipeline_commands(target)
    assert {"status", "otel-env", "token"} <= set(_commands(target))


@pytest.mark.parametrize("name", PIPELINE_COMMAND_NAMES)
def test_an_existing_command_is_never_replaced(name: str) -> None:
    target = typer.Typer()

    def mine() -> None:
        typer.echo("mine")

    target.command(name)(mine)
    with pytest.raises(ValueError, match=name):
        register_pipeline_commands(target)
    assert [command.callback for command in target.registered_commands] == [mine]
    assert target.registered_groups == []
    assert CliRunner().invoke(target, []).stdout == "mine\n"


@pytest.mark.parametrize("name", PIPELINE_COMMAND_NAMES)
def test_an_existing_group_is_never_replaced(name: str) -> None:
    target = typer.Typer()
    group = typer.Typer()

    @group.command()
    def inner() -> None:
        typer.echo("inner")

    target.add_typer(group, name=name)
    with pytest.raises(ValueError, match=name):
        register_pipeline_commands(target)
    assert target.registered_commands == []
    assert len(target.registered_groups) == 1


def test_a_command_named_by_its_callback_is_found() -> None:
    target = typer.Typer()

    @target.command()
    def otel_env() -> None:
        typer.echo("mine")

    with pytest.raises(ValueError, match="otel-env"):
        register_pipeline_commands(target)
    assert len(target.registered_commands) == 1
    assert target.registered_groups == []


def test_a_group_named_by_its_own_typer_is_found() -> None:
    target = typer.Typer()
    target.add_typer(typer.Typer(name="token"))
    with pytest.raises(ValueError, match="token"):
        register_pipeline_commands(target)
    assert target.registered_commands == []
    assert len(target.registered_groups) == 1


def _token_typer(app: typer.Typer) -> typer.Typer:
    groups = [group for group in app.registered_groups if group.name == "token"]
    assert len(groups) == 1
    instance = groups[0].typer_instance
    assert instance is not None
    return instance


def test_the_token_typer_on_its_own_keeps_create_as_a_sub_command(tmp_path: Path) -> None:
    home = tmp_path / "solo"
    result = CliRunner().invoke(_token_typer(pipeline_app), ["create", "--home", str(home)])
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == f"{home / 'telemetry' / TOKEN_FILE}\n"


def test_every_registration_binds_a_fresh_token_typer() -> None:
    first, second = typer.Typer(), typer.Typer()
    register_pipeline_commands(first)
    register_pipeline_commands(second)
    assert _token_typer(first) is not _token_typer(second)
    assert _token_typer(first) is not _token_typer(pipeline_app)
