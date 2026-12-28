"""CT-22: the help of a new command group in the code is the description of its README row."""

from typing import Final

import pytest

from tests.contracts.w2_ct_cli import NEW_GROUPS, command_at, readme_rows


def summary(text: str) -> str:
    """The first paragraph of a help string: the line a parent's `--help` shows for the group,
    and the words the README table quotes."""
    return " ".join(text.split("\n\n")[0].split())


REGISTERED: Final = tuple(group for group in NEW_GROUPS if command_at(group) is not None)
NOT_REGISTERED: Final = tuple(group for group in NEW_GROUPS if group not in REGISTERED)


@pytest.mark.parametrize("group", REGISTERED)
def test_the_help_of_a_registered_group_is_its_readme_row(group: str) -> None:
    command = command_at(group)
    row = readme_rows().get(group)

    assert row is not None, f"`{group}` is registered and has no README row"
    assert summary(command.help) == row
    parent, _, name = group.rpartition(" ")
    mounted = command_at(parent).commands[name]
    assert summary(mounted.short_help or mounted.help) == row


@pytest.mark.parametrize("group", NOT_REGISTERED)
def test_a_group_that_is_not_registered_has_no_readme_row(group: str) -> None:
    """A check of absence: there is no help string to compare for these."""
    assert readme_rows().get(group) is None, f"the README describes `{group}`"
