"""`scan explain` with blank, empty and very long rule arguments.

The unknown-rule message repeats what the user typed, so it is held to the same two limits as every
other text that comes from outside: it is shown with escapes (never raw), and a long argument is
cut with a mark. The messages themselves are those of test_cli_rules.py.
"""

from typing import Final

import pytest

from tests.security.cli_helpers import UNSAFE, run
from yakiire.security.names import ELLIPSIS, NAME_MAX

BLANK_ONLY: Final = {"empty": "", "blank": " ", "tab": "\t", "newline": "\n"}
LONG: Final = 20_000


@pytest.mark.parametrize("blank", list(BLANK_ONLY.values()), ids=list(BLANK_ONLY))
def test_a_blank_or_empty_rule_is_unknown_and_never_a_crash(blank: str) -> None:
    result = run("explain", blank)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.startswith("error: unknown rule '")
    assert result.stderr.count("\n") == 1
    assert UNSAFE.search(result.stderr.replace("\n", "")) is None


def test_a_tab_and_a_newline_are_shown_as_escapes() -> None:
    assert "unknown rule '\\t'" in run("explain", "\t").stderr
    assert "unknown rule '\\n'" in run("explain", "\n").stderr


def test_a_very_long_rule_is_cut_in_the_message() -> None:
    result = run("explain", "x" * LONG)
    assert result.exit_code == 2
    assert f"unknown rule '{'x' * (NAME_MAX - 1)}{ELLIPSIS}'" in result.stderr
    assert len(result.stderr) < 2 * NAME_MAX + 100


def test_a_very_long_lint_rule_is_cut_in_the_message_and_in_the_hint() -> None:
    result = run("explain", "SK-" + "x" * LONG)
    assert result.exit_code == 2
    shown = "SK-" + "x" * (NAME_MAX - 3 - 1) + ELLIPSIS
    assert f"unknown rule '{shown}'" in result.stderr
    assert f"yakiire lint explain {shown}" in result.stderr
    assert len(result.stderr) < 3 * NAME_MAX + 100


def test_a_rule_of_the_limit_is_not_cut() -> None:
    result = run("explain", "x" * NAME_MAX)
    assert f"unknown rule '{'x' * NAME_MAX}'" in result.stderr
    assert ELLIPSIS not in result.stderr


def test_a_long_rule_with_an_escape_is_cut_before_it_is_escaped() -> None:
    """The limit counts the characters typed, so an escape cannot push the message past it."""
    result = run("explain", "\x1b" * LONG)
    assert result.stderr.count("\\x1b") == NAME_MAX - 1
    assert UNSAFE.search(result.stderr.replace("\n", "")) is None


@pytest.mark.parametrize("padded", [" SCAN-NET-001 ", "\tscan-net-001\n", "\nSCAN-NET-001"])
def test_blanks_around_a_rule_id_are_ignored(padded: str) -> None:
    result = run("explain", padded)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == run("explain", "SCAN-NET-001").stdout
