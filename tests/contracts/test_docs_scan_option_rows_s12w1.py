"""A new option of `scan` is tied to BOTH scan commands in every ledger entry that ties it at all.

`scan skill` and `scan plugin` take the same six options that the scan extension added (`--output`,
`--record`, `--home`, `--baseline`, `--tier`, `--skillspector`). The token ledger ties an inline
`--home` to the code with an `opt` row that names the command whose option it is. The completeness
test of `test_docs_ledger.py` only asks that some row of the entry holds the token, so a row for
ONE command is enough to keep it green: take `--home` out of the `scan plugin` row and the
`scan skill` row still holds it. Nothing then fails when a later source change drops `--home` from
`scan plugin`, because the row that would notice is the one that was removed.

What is pinned here: in each entry of the ledger of each document, a new option that is tied to one
scan command is tied to the other as well; each new option is tied to both commands somewhere in
the README ledger (so the rule is not met by there being no rows); and the check itself reports the
lopsided entry that results when one command's row loses one option, for every option and both
commands.
"""

from collections.abc import Mapping
from dataclasses import replace
from typing import Final

import pytest

from tests.contracts.ledger_wave2.loader import wave2_tokens
from tests.contracts.test_docs_ledger_support import Entry, Group
from tests.contracts.test_docs_ledger_tokens_changelog import CHANGELOG_TOKENS
from tests.contracts.test_docs_ledger_tokens_readme import README_TOKENS
from tests.contracts.test_docs_ledger_tokens_readme_more import README_TOKENS_MORE
from tests.contracts.test_docs_ledger_tokens_security import SECURITY_TOKENS
from tests.contracts.test_docs_support import option_names

NEW_OPTIONS: Final = (
    "--output",
    "--record",
    "--home",
    "--baseline",
    "--tier",
    "--skillspector",
)
SCAN_COMMANDS: Final = ("scan skill", "scan plugin")
LEDGERS: Final[Mapping[str, tuple[Entry, ...]]] = {
    "README.md": (*README_TOKENS, *README_TOKENS_MORE, *wave2_tokens("README.md")),
    "CHANGELOG.md": (*CHANGELOG_TOKENS, *wave2_tokens("CHANGELOG.md")),
    "SECURITY.md": (*SECURITY_TOKENS, *wave2_tokens("SECURITY.md")),
}


def tied_commands(entry: Entry, option: str) -> frozenset[str]:
    """The scan commands for which an `opt` row of `entry` holds `option`."""
    return frozenset(
        group.scope
        for group in entry.groups
        if group.kind == "opt" and group.scope in SCAN_COMMANDS and option in group.tokens
    )


def lopsided_options(entry: Entry) -> list[str]:
    """One line for each new option that `entry` ties to one scan command and not to the other."""
    problems: list[str] = []
    for option in NEW_OPTIONS:
        tied = tied_commands(entry, option)
        if tied and tied != frozenset(SCAN_COMMANDS):
            absent = ", ".join(sorted(frozenset(SCAN_COMMANDS) - tied))
            problems.append(f"{option} is tied to {', '.join(sorted(tied))} but not to {absent}")
    return problems


def without_option(entry: Entry, command: str, option: str) -> Entry:
    """A copy of `entry` whose `opt` rows of `command` no longer hold `option`."""

    def cut(group: Group) -> Group:
        if group.kind != "opt" or group.scope != command:
            return group
        return replace(group, tokens=tuple(token for token in group.tokens if token != option))

    return replace(entry, groups=tuple(cut(group) for group in entry.groups))


def entries_tying_both(option: str) -> tuple[Entry, ...]:
    """The README entries that tie `option` to both scan commands."""
    return tuple(
        entry
        for entry in LEDGERS["README.md"]
        if tied_commands(entry, option) == frozenset(SCAN_COMMANDS)
    )


@pytest.mark.parametrize("command", SCAN_COMMANDS)
def test_every_new_option_is_a_real_option_of_the_command(command: str) -> None:
    declared = option_names(*command.split())
    assert [option for option in NEW_OPTIONS if option not in declared] == []


@pytest.mark.parametrize("name", tuple(LEDGERS))
def test_no_ledger_entry_ties_a_new_option_to_only_one_scan_command(name: str) -> None:
    problems = [
        f"{entry.anchor!r}: {problem}"
        for entry in LEDGERS[name]
        for problem in lopsided_options(entry)
    ]
    assert problems == []


@pytest.mark.parametrize("option", NEW_OPTIONS)
def test_each_new_option_is_tied_to_both_scan_commands_in_the_readme_ledger(option: str) -> None:
    assert len(entries_tying_both(option)) > 0


@pytest.mark.parametrize("command", SCAN_COMMANDS)
@pytest.mark.parametrize("option", NEW_OPTIONS)
def test_a_row_that_loses_one_option_of_one_command_is_reported(option: str, command: str) -> None:
    other = next(name for name in SCAN_COMMANDS if name != command)
    for entry in entries_tying_both(option):
        mutant = without_option(entry, command, option)
        assert tied_commands(mutant, option) == frozenset({other})
        assert f"{option} is tied to {other} but not to {command}" in lopsided_options(mutant)
