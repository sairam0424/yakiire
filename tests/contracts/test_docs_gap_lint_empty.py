"""An empty path given to `lint check` or `lint stages` is a usage error, as it is for `scan`.

An unset shell variable (`yakiire lint check "$SKILLS_DIR"`) gives an empty argument, and an empty
path used to name the working folder, so a gate could pass on the wrong folder. The README says
what the commands do now: standard error holds one line (`error: empty path: name a folder to
check (use . for the working folder)`, `measure` for `lint stages`), standard output stays empty,
the status is 2, nothing is checked, and no `--output` file or `--record` database is written; one
empty path among good ones stops the whole command, where `scan` still scans the others; `.` names
the working folder; a path of blanks is a folder that does not exist; `lint rules` and `lint
explain` take no path. Each sentence is shown by a real run, with the control that makes it mean
something.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, skill_text
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    LINT,
    README,
    Scoped,
    check,
    in_bullet,
    in_section,
)

USAGE_ERROR: Final = 2
CLEAN: Final = 0
MESSAGE: Final = "error: empty path: name a folder to {verb} (use . for the working folder)\n"
VERBS: Final = {"check": "check", "stages": "measure"}
COMMANDS: Final = tuple(VERBS)
REPORT: Final = "report.json"
STATE: Final = "state"


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    sandbox = Sandbox.create(tmp_path, monkeypatch)
    sandbox.write({"demo/SKILL.md": skill_text("demo")})
    return sandbox


@pytest.mark.parametrize("command", COMMANDS)
def test_an_empty_path_is_one_line_on_stderr_and_nothing_on_stdout(
    box: Sandbox, command: str
) -> None:
    ran = box.run("lint", command, "")
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr == MESSAGE.format(verb=VERBS[command])


@pytest.mark.parametrize("command", COMMANDS)
def test_one_empty_path_among_good_ones_stops_the_whole_command(box: Sandbox, command: str) -> None:
    ran = box.run("lint", command, "demo", "", "demo")
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr == MESSAGE.format(verb=VERBS[command])


def test_scan_refuses_an_empty_path_too_but_still_scans_the_others(box: Sandbox) -> None:
    ran = box.run("scan", "skill", "", "demo")
    assert ran.exit_code == USAGE_ERROR
    assert ran.stdout.startswith("skill demo  folder_hash ")
    assert "error: empty path: name a folder to scan" in ran.stderr


def test_nothing_is_written_for_an_empty_path_with_output_and_record(box: Sandbox) -> None:
    ran = box.run(
        "lint", "check", "", "--output", REPORT, "--record", "--home", str(box.work / STATE)
    )
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr == MESSAGE.format(verb="check")
    assert not (box.work / REPORT).exists()
    assert not (box.work / STATE).exists()


def test_the_same_run_with_a_folder_writes_both_so_the_control_means_something(
    box: Sandbox,
) -> None:
    ran = box.run(
        "lint", "check", "demo", "--output", REPORT, "--record", "--home", str(box.work / STATE)
    )
    assert (ran.exit_code, ran.stdout) == (CLEAN, "")
    assert (box.work / REPORT).is_file()
    assert (box.work / STATE).is_dir()


@pytest.mark.parametrize("command", COMMANDS)
def test_a_single_dot_names_the_working_folder(
    box: Sandbox, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.chdir(box.work / "demo")
    ran = box.run("lint", command, ".")
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")
    assert ran.stdout != ""


@pytest.mark.parametrize("command", COMMANDS)
def test_a_path_of_blanks_is_a_folder_that_does_not_exist_not_an_empty_path(
    box: Sandbox, command: str
) -> None:
    ran = box.run("lint", command, "   ")
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr.startswith("error: no such folder:")
    assert "empty path" not in ran.stderr


def test_the_commands_that_take_no_path_are_unchanged(box: Sandbox) -> None:
    assert box.run("lint", "rules").exit_code == CLEAN
    assert box.run("lint", "explain", "SK-FM-001").exit_code == CLEAN


# --- the documents ------------------------------------------------------------------------------

CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "**An empty path.** `lint check` and `lint stages` refuse an empty `PATH`, which is what "
        "a quoted shell variable that was not set gives: standard error says "
        "`error: empty path: name a folder to check (use . for the working folder)` (`measure` "
        "for `lint stages`), standard output stays empty, the status is 2, nothing is checked, "
        "and no `--output` file or `--record` database is written.",
        "what lint does with an empty path",
    ),
    in_section(
        README,
        LINT,
        "One empty path among good ones stops the whole command, where `scan` also refuses an "
        "empty path but still scans the others. `.` names the working folder, and a path of "
        "blanks is not an empty one: it is a folder that does not exist (status 2 as well). "
        "`lint rules` and `lint explain` take no path.",
        "an empty path among good ones, a dot, blanks, and the commands with no path",
    ),
    in_bullet(
        CHANGELOG,
        "- `lint check` and `lint stages` refuse an empty `PATH`",
        "(a shell variable that was not set) with exit status 2 and nothing on standard output, "
        "as `scan` does.",
        "the changelog line on an empty lint path",
    ),
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_the_documents_say_what_lint_does_with_an_empty_path(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_a_sentence_of_another_section_or_one_that_is_not_there_is_reported() -> None:
    elsewhere = in_section(
        README,
        "Scan a skill",
        "**An empty path.** `lint check` and `lint stages` refuse an empty `PATH`",
        "a sentence of the lint section, asked of the scan section",
    )
    invented = in_section(
        README,
        LINT,
        "an empty path names the working folder",
        "a sentence that the document does not say",
    )
    assert len(check((elsewhere, invented))) == 2
