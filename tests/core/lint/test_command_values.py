"""The small values of `lint stages` and `lint check` are frozen and slotted.

`StageEntry` (one skill of `lint stages`), `CheckOptions` (the command line of `lint check`) and
`Settings` (the flags and the config file put together) are handed from one function to the next;
none may be changed on the way, and none keeps a `__dict__` that would let a stray attribute in.
"""

import dataclasses
from pathlib import Path

import pytest

from tests.core.lint.store_helpers import stage_report
from yakiire.cli_common import OutputFormat
from yakiire.core.lint.commands import CheckOptions, Settings
from yakiire.core.lint.report import StageEntry


def _assert_frozen_and_slotted(made: object, names: tuple[str, ...]) -> None:
    assert not hasattr(made, "__dict__")
    for name in names:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(made, name, None)


def test_a_stage_entry_is_frozen_and_slotted() -> None:
    _assert_frozen_and_slotted(
        StageEntry("skills/demo", "demo", stage_report()), ("path", "name", "stages")
    )


def test_the_settings_are_frozen_and_slotted() -> None:
    _assert_frozen_and_slotted(
        Settings(tier="domain", targets=("codex",), ignore=(), notes=()),
        ("tier", "targets", "ignore", "notes"),
    )


def test_the_options_of_the_command_are_frozen_and_slotted() -> None:
    made = CheckOptions(
        paths=(Path("x"),),
        tier=None,
        targets=(),
        select=(),
        ignore=(),
        fmt=OutputFormat.TEXT,
        output=None,
        fail_on="blocking",
        claude_validate=False,
        record=False,
        home=None,
        config=None,
        max_findings=200,
    )
    _assert_frozen_and_slotted(
        made,
        (
            "paths",
            "tier",
            "targets",
            "select",
            "ignore",
            "fmt",
            "output",
            "fail_on",
            "claude_validate",
            "record",
            "home",
            "config",
            "max_findings",
        ),
    )
