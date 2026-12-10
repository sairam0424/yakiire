"""Helpers of the docs-claims tests, and the tests that keep those helpers honest.

A docs test that finds nothing passes by finding nothing, so the readers of the Markdown here are
tested on small documents of their own, and the tests that use them ask for a number of examples
and rows that is not zero. The documents (`README.md`, `CHANGELOG.md`, `SECURITY.md`) are read from
the repository root, and a command in an example is run in this process through Typer's runner
(`yakiire.cli.app`, the same entry point the console script reaches) with the repository root as
the working folder, so a path in an example such as `tests/fixtures/skills/plug-skill` means the
same folder to the reader of the README and to the test.
"""

import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
import typer.core
import typer.main
from typer.testing import CliRunner

from tests.support.paths import REPO_ROOT
from yakiire.cli import app

RUNNER: Final = CliRunner()
TERMINAL_COLUMNS: Final = "200"
ANSI_CODES: Final = re.compile(r"\x1b\[[0-9;]*m")
FENCE: Final = "`" * 3
PROMPT: Final = "$ yakiire "
EXIT_LINE: Final = re.compile(r"# exit status (\d+)")
HEADING: Final = re.compile(r"(#{1,6}) +(.+?) *$")
BOX_CHARACTERS: Final = ("│", "╭", "╰", "─", "╮", "╯")

MIB: Final = 1024 * 1024
KIB: Final = 1024
GROUPS: Final = ("lint", "scan")


def read_doc(name: str) -> str:
    """The text of a document at the repository root."""
    return (REPO_ROOT / name).read_text(encoding="utf-8")


def squash(text: str) -> str:
    """`text` with every run of white space as one blank, so a wrapped sentence can be searched."""
    return " ".join(text.split())


@dataclass(frozen=True, slots=True)
class Claim:
    """A phrase that a document has to hold, and why."""

    document: str
    needle: str
    why: str


def missing_claims(claims: Sequence[Claim], documents: dict[str, str]) -> list[str]:
    """One line for each claim whose needle is not in its document (white space squashed)."""
    squashed = {name: squash(text) for name, text in documents.items()}
    return [
        f"{claim.document}: {claim.needle!r} ({claim.why})"
        for claim in claims
        if claim.needle not in squashed[claim.document]
    ]


def read_docs(*names: str) -> dict[str, str]:
    """The documents `names`, by name."""
    return {name: read_doc(name) for name in names}


def section(document: str, title: str) -> str:
    """The lines under the heading `title`, up to the next heading of the same or a higher level.

    Fails the test, naming the headings that exist, when there is no such heading.
    """
    lines = document.splitlines()
    inside = False
    level = 0
    kept: list[str] = []
    in_fence = False
    seen: list[str] = []
    for line in lines:
        if line.startswith(FENCE):
            in_fence = not in_fence
        found = None if in_fence else HEADING.fullmatch(line)
        if found is not None:
            seen.append(found.group(2))
            if inside and len(found.group(1)) <= level:
                break
            if not inside and found.group(2) == title:
                inside, level = True, len(found.group(1))
                continue
        if inside:
            kept.append(line)
    if not inside:
        pytest.fail(f"no heading {title!r}; the headings are {seen}")
    return "\n".join(kept)


def fenced_blocks(text: str) -> list[list[str]]:
    """The lines of every fenced block of `text`, without the fences."""
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith(FENCE):
            if current is None:
                current = []
            else:
                blocks.append(current)
                current = None
        elif current is not None:
            current.append(line)
    return blocks


@dataclass(frozen=True, slots=True)
class Example:
    """One `$ yakiire ...` block: the arguments, the output shown and the exit status named."""

    arguments: tuple[str, ...]
    output: str
    exit_status: int | None

    @property
    def command(self) -> str:
        return PROMPT + " ".join(shlex.quote(argument) for argument in self.arguments)


def examples_in(text: str) -> tuple[Example, ...]:
    """The blocks of `text` that start with the prompt `$ yakiire `, as examples."""
    found: list[Example] = []
    for block in fenced_blocks(text):
        if not block or not block[0].startswith(PROMPT):
            continue
        arguments = tuple(shlex.split(block[0][len(PROMPT) :]))
        shown = block[1:]
        status = None
        closing = EXIT_LINE.fullmatch(shown[-1]) if shown else None
        if closing is not None:
            status = int(closing.group(1))
            shown = shown[:-1]
        found.append(Example(arguments, "\n".join(shown), status))
    return tuple(found)


@dataclass(frozen=True, slots=True)
class Printed:
    """What a command wrote and the exit status it ended with."""

    exit_code: int
    stdout: str
    stderr: str


def run_in_repo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *arguments: str) -> Printed:
    """`yakiire <arguments>` with the repository root as the working folder and an empty home."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("YAKIIRE_HOME", str(home / ".yakiire"))
    monkeypatch.chdir(REPO_ROOT)
    result = RUNNER.invoke(app, list(arguments), env={"COLUMNS": TERMINAL_COLUMNS})
    return Printed(result.exit_code, result.stdout, result.stderr)


def mismatch(example: Example, printed: Printed) -> str | None:
    """Why `printed` is not what `example` shows, or None when it is: the text of the standard
    output, the exit status the block names (a block must name one), and an empty standard error."""
    if example.exit_status is None:
        return f"{example.command} names no exit status"
    if printed.stdout.rstrip("\n") != example.output:
        return f"{example.command} prints other text than the README shows"
    if printed.exit_code != example.exit_status:
        return f"{example.command} ends with {printed.exit_code}, not {example.exit_status}"
    if printed.stderr != "":
        return f"{example.command} prints notes the README does not show"
    return None


def help_text(*arguments: str) -> str:
    """The `--help` of a command as one line of words: no colours, no frame, no wrapping."""
    result = RUNNER.invoke(app, [*arguments, "--help"], env={"COLUMNS": TERMINAL_COLUMNS})
    plain = ANSI_CODES.sub("", result.output)
    for character in BOX_CHARACTERS:
        plain = plain.replace(character, " ")
    return squash(plain)


def command_at(*words: str) -> typer.core.TyperGroup | typer.core.TyperCommand:
    """The Typer command (or group) that the words name, from the root of `yakiire`."""
    current = typer.main.get_command(app)
    for word in words:
        assert isinstance(current, typer.core.TyperGroup), words
        current = current.commands[word]
    assert isinstance(current, typer.core.TyperGroup | typer.core.TyperCommand), words
    return current


def option_names(*words: str) -> frozenset[str]:
    """Every spelling of every option of a command: `--tier`, `--record`, `--no-record`, `-h`."""
    return frozenset(
        name
        for param in command_at(*words).params
        if isinstance(param, typer.core.TyperOption)
        for name in (*param.opts, *param.secondary_opts)
    )


def registered_commands() -> set[tuple[str, ...]]:
    """The words of every command of the root and of the `lint` and `scan` groups."""
    root = command_at()
    assert isinstance(root, typer.core.TyperGroup)
    found: set[tuple[str, ...]] = {(name,) for name in root.commands}
    for group in GROUPS:
        sub = command_at(group)
        assert isinstance(sub, typer.core.TyperGroup)
        found.update((group, name) for name in sub.commands)
    return found


# --- the helpers, tested on documents of their own --------------------------------------------


SAMPLE: Final = (
    "# Title\n\n## One\n\ntext one\n\n### Inner\n\nin the inner part\n\n## Two\n\ntext two\n\n"
    f"{FENCE}\n$ yakiire lint rules\nID  TITLE\n# exit status 0\n{FENCE}\n\n"
    f"{FENCE}\n# a comment inside a block, not a heading\n{FENCE}\n"
)


def test_a_section_runs_to_the_next_heading_of_the_same_level() -> None:
    one = section(SAMPLE, "One")
    assert "text one" in one and "in the inner part" in one and "text two" not in one
    assert "in the inner part" in section(SAMPLE, "Inner")
    assert "text one" not in section(SAMPLE, "Inner")


def test_a_hash_line_inside_a_fence_is_not_a_heading() -> None:
    assert "a comment inside a block" in section(SAMPLE, "Two")


def test_a_missing_heading_fails_and_names_the_headings_there_are() -> None:
    with pytest.raises(pytest.fail.Exception, match="no heading 'Nine'.*'Inner'"):
        section(SAMPLE, "Nine")


def test_an_example_is_a_block_that_starts_with_the_prompt() -> None:
    found = examples_in(SAMPLE)
    assert found == (Example(("lint", "rules"), "ID  TITLE", 0),)
    assert found[0].command == "$ yakiire lint rules"


def test_an_example_without_an_exit_line_names_no_status() -> None:
    document = f"{FENCE}\n$ yakiire top\nrow\n{FENCE}\n"
    assert examples_in(document) == (Example(("top",), "row", None),)


def test_a_plain_block_is_not_an_example() -> None:
    assert examples_in(f"{FENCE}\nuv tool install .\n{FENCE}\n") == ()


def test_an_example_matches_when_text_status_and_an_empty_stderr_agree() -> None:
    example = Example(("scan", "rules"), "a\nb", 0)
    assert mismatch(example, Printed(0, "a\nb\n", "")) is None


@pytest.mark.parametrize(
    ("printed", "word"),
    [
        (Printed(0, "a\nc\n", ""), "other text"),
        (Printed(1, "a\nb\n", ""), "ends with 1, not 0"),
        (Printed(0, "a\nb\n", "note: x\n"), "notes"),
    ],
    ids=["text", "status", "stderr"],
)
def test_an_example_that_differs_in_one_way_is_reported(printed: Printed, word: str) -> None:
    assert word in str(mismatch(Example(("scan", "rules"), "a\nb", 0), printed))


def test_an_example_that_names_no_exit_status_is_reported() -> None:
    assert "names no exit status" in str(
        mismatch(Example(("top",), "row", None), Printed(0, "row", ""))
    )


def test_the_options_of_a_command_include_the_negative_spelling_of_a_switch() -> None:
    names = option_names("lint", "check")
    assert {"--record", "--no-record", "--claude-validate", "--no-claude-validate"} <= names


def test_the_registered_commands_hold_the_root_and_both_groups() -> None:
    found = registered_commands()
    assert {("top",), ("lint",), ("scan",), ("lint", "check"), ("scan", "hash")} <= found
    assert ("lint", "hash") not in found


def test_the_help_of_a_command_is_one_line_of_words_without_a_frame() -> None:
    shown = help_text("lint")
    assert "\n" not in shown and "│" not in shown and "  " not in shown
    assert "Check a skill against the format rules." in shown


def test_a_claim_is_missing_when_its_needle_is_not_in_its_document() -> None:
    documents = {"a.md": "one  two\nthree", "b.md": "four"}
    claims = (
        Claim("a.md", "one two three", "wrapped text is squashed"),
        Claim("a.md", "four", "the needle of the other document"),
        Claim("b.md", "four", "present"),
    )
    assert missing_claims(claims, documents) == ["a.md: 'four' (the needle of the other document)"]


def test_a_command_is_run_from_the_repository_root_wherever_the_test_was_started(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    printed = run_in_repo(
        monkeypatch, tmp_path, "scan", "skill", "tests/fixtures/security/f01-clean"
    )
    assert printed.exit_code == 0 and printed.stdout.startswith("skill demo  folder_hash ")
