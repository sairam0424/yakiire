"""The sentence at the foot of `yakiire --help` says what writes, and each part of it is checked.

The plan proposes this text for the root epilog once `lint check`, `scan skill` and `scan plugin`
can write (`--output`, `--record`) and every other command only reads. `tests/test_root_aliases.py`
pins four substrings of it ('top, unused and scan only read', 'yakiire telemetry init', 'is the only
part that writes', 'experimental') and stays as it is; these tests pin the whole text and then
check each claim in it against the commands.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_support import help_text, option_names, run_in_repo, squash
from yakiire.cli import app
from yakiire.install.auto_sync import SYNC_CALLERS

PROPOSED: Final = (
    "top, unused and scan only read, and lint also only reads, unless you pass --output or "
    "--record to lint check, scan skill or scan plugin. "
    "Apart from the background sync that install and agent run may start where the company "
    "settings of a marketplace turn sync.auto_update on, the experimental hook collector "
    "(yakiire telemetry init, enable, disable, hooks, status) is the only part that writes "
    "without being asked, and only to its own state folder (~/.yakiire by default)."
)
WRITING_COMMANDS: Final = (("lint", "check"), ("scan", "skill"), ("scan", "plugin"))
WRITING_OPTIONS: Final = ("--output", "--record", "--baseline", "--tier", "--skillspector")
SCAN_COMMANDS: Final = ("hash", "text", "rules", "explain")
FIXTURE_SKILL: Final = "tests/fixtures/skills/plug-skill"
FIXTURE_SCAN: Final = "tests/fixtures/security/f02-curlbash"


def test_the_root_epilog_is_the_text_the_plan_proposes() -> None:
    assert app.info.epilog == PROPOSED


def test_the_root_help_shows_the_whole_epilog() -> None:
    assert squash(PROPOSED) in help_text()


@pytest.mark.parametrize("words", WRITING_COMMANDS, ids=lambda words: " ".join(words))
def test_the_epilog_names_the_commands_that_write_and_they_have_the_options(
    words: tuple[str, ...],
) -> None:
    assert " ".join(words) in PROPOSED
    assert {"--output", "--record"} <= option_names(*words)


def test_the_epilog_names_every_command_that_may_start_the_background_sync() -> None:
    assert SYNC_CALLERS - {"sync"} == {"install", "agent run"}
    assert "the background sync that install and agent run may start" in PROPOSED


@pytest.mark.parametrize("command", SCAN_COMMANDS)
def test_no_scan_command_has_an_option_that_writes_or_stores(command: str) -> None:
    assert not set(WRITING_OPTIONS) & option_names("scan", command), command


@pytest.mark.parametrize("command", ("skill", "plugin"))
def test_scan_skill_and_plugin_have_the_options_that_write_or_store(command: str) -> None:
    assert set(WRITING_OPTIONS) <= option_names("scan", command)


@pytest.mark.parametrize(
    "arguments",
    [
        ("lint", "check", FIXTURE_SKILL),
        ("lint", "stages", FIXTURE_SKILL),
        ("lint", "rules"),
        ("scan", "skill", FIXTURE_SCAN),
        ("scan", "plugin", "tests/fixtures/plugins/minimal"),
        ("scan", "rules"),
    ],
    ids=lambda arguments: " ".join(arguments[:2]),
)
def test_a_command_the_epilog_calls_reading_creates_nothing(
    arguments: tuple[str, ...], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    printed = run_in_repo(monkeypatch, tmp_path, *arguments)
    assert printed.exit_code in {0, 1}, printed.stderr
    assert sorted(path.name for path in tmp_path.rglob("*")) == ["home"], arguments
