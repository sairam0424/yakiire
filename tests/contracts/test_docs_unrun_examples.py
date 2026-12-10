"""Every example output in the documents is either run by a test or named here as made up.

`test_docs_examples` runs the `$ yakiire ...` blocks of three README sections and compares each
one with the real output. The two ledgers (numbers and code tokens) leave out every block that
starts with that prompt, because that comparison is made there. So the four samples of `unused`
and `top`, whose set-ups are synthetic and which the README says are made up, were tied to
nothing, and a new block with an invented output anywhere in the README passed every docs test.

These tests close that gap. An example output that no test runs has to be one of the four samples
listed below, word for word, and has to come before the sentence of the README that says they are
made up. The other documents hold no example output. An example cannot hide from the reader of
the Markdown either (a prompt line outside a backtick fence, a tilde fence, an indented fence).
The lines of a sample that do not depend on the set-up (the headings and the labels) are the
lines that the real command prints, so a heading that the code renames is a red test.
"""

import re
import shlex
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_examples import README, SECTIONS_WITH_EXAMPLES
from tests.contracts.test_docs_support import (
    FENCE,
    PROMPT,
    Example,
    examples_in,
    read_doc,
    run_in_repo,
    section,
)
from tests.support.paths import REPO_ROOT

OTHER_DOCUMENTS: Final = ("CHANGELOG.md", "SECURITY.md")
DOCUMENTS: Final = (README, *OTHER_DOCUMENTS)
NOTE: Final = (
    "(The sample outputs above are made-up examples from different synthetic setups, "
    "not a real one.)"
)
PROMPT_WORD: Final = PROMPT.rstrip()
TILDE_FENCE: Final = "~" * 3
DIGITS: Final = re.compile(r"\d+")
EMPTY_HISTORY_NOTE: Final = "(no skill"


def _sample(command: str, *lines: str) -> Example:
    """A made-up example: the arguments of its command line and the lines it shows."""
    return Example(tuple(shlex.split(command)), "\n".join(lines), None)


MADE_UP: Final = (
    _sample(
        "unused",
        "available     7   (2 switched off and 1 from disabled plugins are not counted)",
        "used          3   in the last 28 days",
        "never used    4   (not seen in the last 28 days)",
        "",
        "skill                                    from",
        "delta-lint                               yours",
        "epsilon-docs                             yours",
        "gamma-format                             yours",
        "team-tools:deploy                        team-tools",
    ),
    _sample(
        "top",
        "skill                             usage  agent  user  attempts  users",
        "alpha-report                          2      2     0         0      1",
        "loop                                  2      0     2         0      1",
        "team-tools:review                     1      1     0         0      1",
        "beta-notes                            0      0     0         1      0",
    ),
    _sample(
        "top --all --by agent",
        "skill                             usage  agent  user  attempts  users from",
        "alpha-report                          6      5     1         0      1 yours",
        "team-tools:review                     3      3     0         0      1 team-tools",
        "release-notes                         6      0     6         0      1 yours",
        "loop                                  2      0     2         0      1 -",
        "beta-notes                            0      0     0         1      0 yours",
        "delta-lint                            0      0     0         0      0 yours",
        "team-tools:deploy                     0      0     0         0      0 team-tools",
    ),
    _sample(
        "top --all --only typed-not-chosen",
        "skill                             usage  agent  user  attempts  users from",
        "release-notes                         6      0     6         0      1 yours",
        "(typed in the last 28 days, not chosen or attempted by the model; typing takes the "
        "choice from the model, so this alone does not show a weak description, and skills "
        "you are meant to run yourself are listed too; counts of two or three say little: a "
        "lead, not a verdict)",
        "(not listed because they are not among the skills found: 1 typed name(s) the model "
        "did not choose, such as built-in or plugin commands, switched-off skills, project "
        "skills without --skills-dir)",
    ),
)


def run_by_tests(document: str) -> frozenset[Example]:
    """The examples of the README sections whose commands `test_docs_examples` runs."""
    return frozenset(
        example
        for title in SECTIONS_WITH_EXAMPLES
        for example in examples_in(section(document, title))
    )


def unrun_examples(text: str, run: frozenset[Example]) -> tuple[Example, ...]:
    """The examples of `text`, in order, that are not equal to an example that a test runs.

    An example that equals a run one in its command, its text and its status is a copy of a
    checked output, so it says nothing that the run does not.
    """
    return tuple(example for example in examples_in(text) if example not in run)


def stray_lines(text: str) -> list[str]:
    """The lines outside a backtick fence that could be part of an example output the readers
    of `examples_in` cannot see: a line that starts with the prompt (after blanks), a tilde
    fence, or an indented backtick fence."""
    stray: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.startswith(FENCE):
            inside = not inside
        elif not inside and line.strip().startswith((PROMPT_WORD, TILDE_FENCE, FENCE)):
            stray.append(line)
    return stray


def split_at_note(text: str) -> tuple[str, str]:
    """The text before and after the sentence that says the samples are made up.

    Fails the test when the sentence is not there: the samples would then be undisclosed.
    """
    before, note, after = text.partition(NOTE)
    if not note:
        pytest.fail("the README no longer says that the sample outputs are made up")
    return before, after


def _masked(line: str) -> str:
    return DIGITS.sub("#", line)


# --- the README: what no test runs is the four samples, and it says so ---------------------------


def test_the_examples_that_no_test_runs_are_the_four_made_up_samples() -> None:
    text = read_doc(README)
    assert unrun_examples(text, run_by_tests(text)) == MADE_UP


def test_the_made_up_samples_come_before_the_sentence_that_says_they_are_made_up() -> None:
    text = read_doc(README)
    before, after = split_at_note(text)
    assert unrun_examples(before, run_by_tests(text)) == MADE_UP
    assert unrun_examples(after, run_by_tests(text)) == ()


@pytest.mark.parametrize("name", OTHER_DOCUMENTS)
def test_the_other_documents_hold_no_example_output(name: str) -> None:
    assert examples_in(read_doc(name)) == ()


@pytest.mark.parametrize("name", DOCUMENTS)
def test_no_example_hides_outside_a_backtick_fence(name: str) -> None:
    assert stray_lines(read_doc(name)) == []


def test_the_fixed_lines_of_a_made_up_sample_are_the_lines_the_command_prints(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = tmp_path / "claude"
    (config / "projects").mkdir(parents=True)
    for sample in MADE_UP:
        ran = run_in_repo(monkeypatch, tmp_path, *sample.arguments, "--config-dir", str(config))
        printed = [
            _masked(line)
            for line in ran.stdout.splitlines()
            if not line.startswith(EMPTY_HISTORY_NOTE)
        ]
        shown = [_masked(line) for line in sample.output.splitlines()]
        assert ran.exit_code == 0, sample.command
        assert printed, f"{sample.command} prints no fixed line on an empty history"
        assert shown[: len(printed)] == printed, sample.command


# --- the readers above, tested on small documents ----------------------------------------------


def _document_with(*blocks: str) -> str:
    """A document whose three tested sections hold `blocks`, one for each section in order."""
    parts = ["# T\n"]
    for title, block in zip(SECTIONS_WITH_EXAMPLES, blocks, strict=True):
        parts.append(f"## {title}\n\n{FENCE}\n{block}\n{FENCE}\n")
    return "\n".join(parts)


RUN_BLOCK: Final = "$ yakiire scan hash a\nout\n# exit status 0"
OTHER_BLOCKS: Final = (
    "$ yakiire lint rules\nrules\n# exit status 0",
    "$ yakiire scan rules\nr\n# exit status 0",
)


def test_the_tested_sections_hold_the_examples_that_are_run() -> None:
    found = run_by_tests(_document_with(RUN_BLOCK, *OTHER_BLOCKS))
    assert {example.arguments for example in found} == {
        ("scan", "hash", "a"),
        ("lint", "rules"),
        ("scan", "rules"),
    }


def test_an_example_equal_to_a_run_one_is_no_unrun_example() -> None:
    run = run_by_tests(_document_with(RUN_BLOCK, *OTHER_BLOCKS))
    copy = f"{FENCE}\n{RUN_BLOCK}\n{FENCE}\n"
    assert unrun_examples(copy, run) == ()


@pytest.mark.parametrize(
    "changed",
    [
        "$ yakiire scan hash a\nother\n# exit status 0",
        "$ yakiire scan hash b\nout\n# exit status 0",
        "$ yakiire scan hash a\nout\n# exit status 1",
        "$ yakiire scan hash a\nout",
    ],
    ids=["text", "command", "status", "no status"],
)
def test_an_example_that_differs_from_a_run_one_in_any_way_is_an_unrun_example(
    changed: str,
) -> None:
    run = run_by_tests(_document_with(RUN_BLOCK, *OTHER_BLOCKS))
    found = unrun_examples(f"{FENCE}\n{changed}\n{FENCE}\n", run)
    assert [example.command for example in found] == [changed.splitlines()[0]]


def test_the_unrun_examples_come_in_the_order_of_the_document() -> None:
    document = f"{FENCE}\n$ yakiire b\nx\n{FENCE}\n\n{FENCE}\n$ yakiire a\ny\n{FENCE}\n"
    assert [example.arguments for example in unrun_examples(document, frozenset())] == [
        ("b",),
        ("a",),
    ]


STRAY_FORMS: Final = {
    "a prompt line": "$ yakiire top",
    "a bare prompt": "$ yakiire",
    "an indented prompt line": "    $ yakiire top",
    "a tilde fence": "~~~\n~~~",
    "an indented fence": f"  {FENCE}\n  {FENCE}",
}


@pytest.mark.parametrize("form", STRAY_FORMS.values(), ids=STRAY_FORMS.keys())
def test_a_line_that_could_hide_an_example_outside_a_fence_is_stray(form: str) -> None:
    assert stray_lines(f"prose\n\n{form}\n\nmore prose\n") == form.splitlines()


@pytest.mark.parametrize(
    "line",
    ["~~struck out~~ words", "a $ yakiire top in a sentence", "yakiire top", "`$ yakiire top`"],
    ids=["strikethrough", "prompt in a sentence", "bare command", "inline code"],
)
def test_prose_that_only_looks_like_an_example_is_not_stray(line: str) -> None:
    assert stray_lines(f"{line}\n") == []


def test_the_lines_inside_a_backtick_fence_are_not_stray() -> None:
    fenced = f"prose\n{FENCE}\n$ yakiire top\n    $ yakiire top\n~~~\n  {FENCE}\n{FENCE}\n"
    assert stray_lines(fenced) == []


def test_the_three_documents_are_the_markdown_files_at_the_root() -> None:
    assert sorted(path.name for path in REPO_ROOT.glob("*.md")) == sorted(DOCUMENTS)


def test_the_note_splits_a_document_into_what_comes_before_and_after_it() -> None:
    assert split_at_note(f"one\n{NOTE}\ntwo") == ("one\n", "\ntwo")


def test_a_document_without_the_note_fails_the_test() -> None:
    with pytest.raises(pytest.fail.Exception, match="no longer says"):
        split_at_note("one\ntwo\n")


def test_a_line_after_a_closed_fence_is_outside_it_again() -> None:
    document = f"{FENCE}\nx\n{FENCE}\n$ yakiire top\n"
    assert stray_lines(document) == ["$ yakiire top"]
