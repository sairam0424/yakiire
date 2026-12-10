"""The examples in the README are real runs, and its command lists are the real command lists.

The honesty rule of the repository: an example output is pasted from a run, never written by hand.
Each `$ yakiire ...` block of the new sections is run here on the committed fixtures and has to
print, byte for byte, what the README shows, end with the exit status the block names, and leave
standard error empty (so a note that a later change adds is a reason to read the README again).
The tables that list the commands are compared with the commands Typer has registered and with
the words of their `--help`, so a command added or renamed without a word in the README, or a help
text changed without the table, is a red test.
"""

import re
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_support import (
    GROUPS,
    examples_in,
    help_text,
    mismatch,
    read_doc,
    registered_commands,
    run_in_repo,
    section,
    squash,
)
from tests.support.paths import FIXTURES, REPO_ROOT

README: Final = "README.md"
CHECK_SECTION: Final = "Check a skill folder"
SCAN_SECTION: Final = "Scan a skill"
FINGERPRINT_SECTION: Final = "A fingerprint for a skill folder"
SECTIONS_WITH_EXAMPLES: Final = (CHECK_SECTION, SCAN_SECTION, FINGERPRINT_SECTION)
COMMAND_ROW: Final = re.compile(
    r"^\| `yakiire((?: [a-z]+)+)(?: [^`]*)?` \| (.+?) \|$", re.MULTILINE
)
FIXTURE_PREFIX: Final = "tests/fixtures/"


def _listed(document: str) -> dict[tuple[str, ...], str]:
    """The rows of the command tables of `document`: the words of the command and its text."""
    return {
        tuple(match.group(1).split()): squash(match.group(2))
        for match in COMMAND_ROW.finditer(document)
    }


@pytest.mark.parametrize("title", SECTIONS_WITH_EXAMPLES)
def test_a_section_that_shows_output_holds_an_example(title: str) -> None:
    assert examples_in(section(read_doc(README), title)), title


@pytest.mark.parametrize("title", SECTIONS_WITH_EXAMPLES)
def test_every_example_output_is_what_the_command_prints(
    title: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for example in examples_in(section(read_doc(README), title)):
        printed = run_in_repo(monkeypatch, tmp_path, *example.arguments)
        assert mismatch(example, printed) is None


@pytest.mark.parametrize("title", SECTIONS_WITH_EXAMPLES)
def test_the_examples_run_on_committed_fixtures(title: str) -> None:
    for example in examples_in(section(read_doc(README), title)):
        paths = [argument for argument in example.arguments if "/" in argument]
        assert paths, f"{example.command} names no folder"
        for argument in paths:
            assert argument.startswith(FIXTURE_PREFIX), example.command
            assert (REPO_ROOT / argument).resolve().is_relative_to(FIXTURES), example.command
            assert (REPO_ROOT / argument).is_dir(), f"{argument} is not a committed folder"


def test_the_command_tables_list_every_command_and_only_real_ones() -> None:
    assert registered_commands() == set(_listed(read_doc(README)))


def test_the_command_tables_carry_the_words_of_the_help() -> None:
    rows = _listed(read_doc(README))
    assert len(rows) == len(registered_commands())
    for words, description in rows.items():
        assert description in help_text(*words[:-1]), words


def test_the_tables_are_not_empty_for_either_group() -> None:
    rows = _listed(read_doc(README))
    for group in GROUPS:
        assert sum(words[0] == group and len(words) == 2 for words in rows) >= 4, group
