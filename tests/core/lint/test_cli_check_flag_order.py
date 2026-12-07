"""Flags that are repeated are read in the order they were given, and a command ends with the
exit code of the error it met.

`--select` and `--ignore` take a list. When two of the values are wrong, the one the message names
is the first one on the command line, so the order of the flags must reach the engine unchanged.
`lint` turns a `YakiireError` into `error: <message>` and the exit code that error carries, and the
exit code of a command that went well is the number its action returned.
"""

from pathlib import Path
from typing import ClassVar

import pytest

from tests.core.lint.cli_helpers import good_skill, lint
from yakiire.core.errors import YakiireError
from yakiire.core.lint import commands

SKILL = "checking-api-health"


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    good_skill(tmp_path)
    return tmp_path


class _ExitsWithSeven(YakiireError):
    exit_code: ClassVar[int] = 7


def test_the_first_unknown_select_value_is_the_one_the_message_names(in_tmp: Path) -> None:
    result = lint("check", SKILL, "--select", "SK-AAA", "--select", "SK-BBB")
    assert result.exit_code == 2
    assert result.stderr.splitlines() == [
        "error: unknown rule id or prefix 'SK-AAA'; a prefix ends at a hyphen, like SK-FM"
    ]
    again = lint("check", SKILL, "--select", "SK-BBB", "--select", "SK-AAA")
    assert "'SK-BBB'" in again.stderr and "SK-AAA" not in again.stderr


def test_a_good_select_value_does_not_hide_a_bad_one_that_follows_it(in_tmp: Path) -> None:
    result = lint("check", SKILL, "--select", "SK-FM", "--select", "SK-AAA")
    assert result.exit_code == 2 and "'SK-AAA'" in result.stderr


def test_the_first_wrong_ignore_value_is_the_one_the_message_names(in_tmp: Path) -> None:
    result = lint("check", SKILL, "--ignore", "SK-AAA", "--ignore", "SK-BBB")
    assert result.exit_code == 2
    assert result.stderr.splitlines() == ["error: unknown rule id for --ignore: 'SK-AAA'"]
    again = lint("check", SKILL, "--ignore", "SK-BBB", "--ignore", "SK-AAA")
    assert "'SK-BBB'" in again.stderr and "SK-AAA" not in again.stderr


def test_an_error_rule_given_before_an_unknown_one_is_the_one_refused(in_tmp: Path) -> None:
    first = lint("check", SKILL, "--ignore", "SK-FM-003", "--ignore", "SK-AAA")
    assert first.stderr.splitlines() == ["error: SK-FM-003 is an error rule and cannot be ignored"]
    second = lint("check", SKILL, "--ignore", "SK-AAA", "--ignore", "SK-FM-003")
    assert second.stderr.splitlines() == ["error: unknown rule id for --ignore: 'SK-AAA'"]


@pytest.mark.parametrize("command", [["rules"], ["stages", SKILL]])
def test_a_command_ends_with_the_exit_code_of_the_error_it_met(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    def refuse(*_args: object) -> int:
        raise _ExitsWithSeven("it went wrong")

    monkeypatch.setattr(commands, f"run_{command[0]}", refuse)
    result = lint(*command)
    assert result.exit_code == 7
    assert result.stdout == "" and result.stderr == "error: it went wrong\n"


@pytest.mark.parametrize("command", [["rules"], ["stages", SKILL]])
def test_a_command_ends_with_the_exit_code_its_action_returned(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    monkeypatch.setattr(commands, f"run_{command[0]}", lambda *_args: 5)
    result = lint(*command)
    assert result.exit_code == 5 and result.stdout == "" and result.stderr == ""
