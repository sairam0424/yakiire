"""R2 (ARCH-3): an empty PATH is a usage error for every `lint` command that takes paths.

`yakiire lint check ""` used to lint the working folder, because `Path("")` is `.`: an unset shell
variable in a CI step (`yakiire lint check "$SKILLS_DIR"`) checked the wrong folder and passed. The
command now refuses the empty argument as `yakiire scan skill ""` does: exit code 2, one line
`error: empty path: name a folder to <verb> (use . for the working folder)` on standard error,
nothing on standard output, nothing linted and nothing written. `lint check` and `lint stages`
take paths; `lint rules` and `lint explain` do not. A single dot still names the working folder,
and a blank path is not an empty one: it is a folder that does not exist, as before.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import bad_colon, good_skill, lint, plain

COMMANDS: Final = ("check", "stages")
EMPTY_PATH: Final = "error: empty path: name a folder to {verb} (use . for the working folder)"
VERBS: Final = {"check": "check", "stages": "measure"}


def _refusal(command: str) -> str:
    return EMPTY_PATH.format(verb=VERBS[command]) + "\n"


@pytest.fixture
def working_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A skill that passes every rule, as the working folder: `.` names it, and so did `""`."""
    monkeypatch.chdir(good_skill(tmp_path))
    return tmp_path


@pytest.mark.parametrize("command", COMMANDS)
def test_an_empty_path_is_a_usage_error_and_never_the_working_folder(
    command: str, working_folder: Path
) -> None:
    result = lint(command, "")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == _refusal(command)


PLACEMENTS: Final = {
    "first": ("", ".", "."),
    "middle": (".", "", "."),
    "last": (".", ".", ""),
}


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("placed", PLACEMENTS.values(), ids=PLACEMENTS)
def test_an_empty_path_among_good_ones_stops_the_whole_command(
    command: str, placed: tuple[str, ...], working_folder: Path
) -> None:
    result = lint(command, *placed)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == _refusal(command)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("flags", [("--json",), ("--format", "json"), ("--format", "text")])
def test_the_refusal_is_the_same_for_every_output_format(
    command: str, flags: tuple[str, ...], working_folder: Path
) -> None:
    result = lint(command, *flags, "")
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", _refusal(command))


@pytest.mark.parametrize("command", COMMANDS)
def test_several_empty_paths_are_still_one_line(command: str, working_folder: Path) -> None:
    result = lint(command, "", "")
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", _refusal(command))


def test_nothing_is_written_when_the_path_is_empty(working_folder: Path) -> None:
    report = working_folder / "report.json"
    state = working_folder / "state"
    result = lint("check", "--output", str(report), "--record", "--home", str(state), "")
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", _refusal("check"))
    assert not report.exists()
    assert not state.exists()
    assert sorted(path.name for path in working_folder.iterdir()) == ["checking-api-health"]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_single_dot_still_names_the_working_folder(command: str, working_folder: Path) -> None:
    result = lint(command, ".")
    assert result.exit_code == 0
    assert "empty path" not in result.stderr
    assert result.stdout != ""


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("blank", [" ", "\t", "  "])
def test_a_blank_path_is_not_an_empty_one(command: str, blank: str, working_folder: Path) -> None:
    result = lint(command, blank)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "empty path" not in result.stderr
    assert plain(result.stderr).startswith("error: no such folder")


@pytest.mark.parametrize("command", COMMANDS)
def test_a_folder_that_cannot_be_read_is_still_a_usage_error_with_nothing_on_stdout(
    command: str, tmp_path: Path
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads a folder whatever its mode")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        result = lint(command, str(locked))
    finally:
        locked.chmod(0o755)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "empty path" not in result.stderr


@pytest.mark.parametrize("order", [("one", "bad-colon"), ("bad-colon", "one")])
def test_every_folder_that_is_named_is_checked(
    order: tuple[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good_skill(tmp_path, "one")
    bad_colon(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint("check", *order)
    assert result.exit_code == 1
    assert "bad-colon/SKILL.md" in result.stdout
    assert "empty path" not in result.stderr


@pytest.mark.parametrize("order", [("one", "two"), ("two", "one")])
def test_every_folder_that_is_named_is_measured(
    order: tuple[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good_skill(tmp_path, "one")
    good_skill(tmp_path, "two")
    monkeypatch.chdir(tmp_path)
    result = lint("stages", *order)
    assert result.exit_code == 0
    assert [line.split()[0] for line in result.stdout.splitlines()] == ["one", "two"]


def test_the_commands_that_take_no_path_are_not_asked_for_one(working_folder: Path) -> None:
    assert lint("rules").exit_code == 0
    assert lint("explain", "SK-REF-001").exit_code == 0
