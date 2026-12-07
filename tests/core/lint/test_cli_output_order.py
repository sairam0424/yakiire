"""Where each note of `lint check` and `lint stages` stands among the lines of the report.

`result.output` holds standard output and standard error in the order they were written, which is
the order a person at a terminal reads them. The tests that split the two streams cannot see a
note that moves from before the report to after it, or the other way round, so these assert the
whole list of lines. The order is: the notes the settings make (a config `ignore` list that a tier
other than domain drops), the notes about `--claude-validate`, the report on standard output (or
the file), the notes of the run (discovery, then internal errors), the cut note, the
report-written note, the recorded-run note. `lint stages` prints its table, then its notes in the
order of the paths on the command line.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import ULID_RE, good_skill, lint, skill_with_unknown_keys
from tests.core.lint.jsonview import parse
from tests.support.trees import copy_fixture

NO_PLUGIN: Final = (
    "note: --claude-validate checks plugin roots only, and no plugin root was found under the "
    "given paths; claude was not run"
)
SKIPPED: Final = (
    "note: plugin: claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"
)
CUT: Final = (
    "note: showing the first 1 of 3 findings (--max-findings 1); the summary counts all of them"
)
RECORDED_PREFIX: Final = "note: recorded run "
NO_CLAUDE_PATH: Final = "/usr/bin:/bin"


def _dangling(path: Path) -> str:
    return f"note: {path}: link does not resolve (dangling); skipped"


def _crowded_skills(tmp_path: Path) -> None:
    """`skills/demo` with three findings of SK-FM-005, and `skills/broken`, a link to nowhere that
    discovery makes a note of."""
    skill_with_unknown_keys(tmp_path / "skills", 3)
    os.symlink("nowhere", tmp_path / "skills" / "broken")


def _is_recorded(line: str) -> bool:
    return line.startswith(RECORDED_PREFIX) and bool(
        ULID_RE.fullmatch(line.removeprefix(RECORDED_PREFIX))
    )


# --- lint check --------------------------------------------------------------------------------


def test_the_claude_note_comes_before_the_report_and_the_notes_of_the_run_after_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint("check", "skills", "--claude-validate", "--select", "SK-FM-005")
    report = result.stdout.splitlines()
    assert len(report) == 7 and report[-1].startswith("1 skill, 0 errors, 3 warnings, 0 infos;")
    assert result.output.splitlines() == [NO_PLUGIN, *report, _dangling(Path("skills/broken"))]


def test_the_cut_note_comes_after_the_notes_of_the_run_and_both_after_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint("check", "skills", "--select", "SK-FM-005", "--max-findings", "1")
    report = result.stdout.splitlines()
    assert len(report) == 3 and report[0].startswith("skills/demo/SKILL.md:")
    assert result.output.splitlines() == [*report, _dangling(Path("skills/broken")), CUT]


def test_the_json_report_is_followed_by_the_notes_of_the_run_and_has_no_cut_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint(
        "check", "skills", "--claude-validate", "--select", "SK-FM-005", "--max-findings", "1"
    )
    json_run = lint(
        "check",
        "skills",
        "--claude-validate",
        "--select",
        "SK-FM-005",
        "--max-findings",
        "1",
        "--json",
    )
    assert result.stderr.splitlines()[0] == NO_PLUGIN
    document = json_run.stdout.splitlines()
    assert len(document) > 10 and parse(json_run.stdout)["schema"] == "yakiire.lint-report/1"
    assert json_run.output.splitlines() == [NO_PLUGIN, *document, _dangling(Path("skills/broken"))]


def test_the_report_written_note_and_the_recorded_note_close_the_notes_of_a_run_with_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint(
        "check",
        "skills",
        "--claude-validate",
        "--select",
        "SK-FM-005",
        "--max-findings",
        "1",
        "--output",
        "report.txt",
        "--record",
        "--home",
        str(tmp_path / "state"),
    )
    lines = result.output.splitlines()
    assert result.stdout == "" and len(lines) == 5 and _is_recorded(lines[4])
    assert lines[:4] == [
        NO_PLUGIN,
        _dangling(Path("skills/broken")),
        CUT,
        "note: report written to report.txt",
    ]


def test_the_settings_note_opens_the_run_and_the_recorded_note_closes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_fixture("plugins/minimal", tmp_path / "plugin")
    skill_with_unknown_keys(tmp_path, 3)
    config = tmp_path / "yakiire-lint.toml"
    config.write_text('tier = "core"\nignore = ["SK-FM-005"]\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", NO_CLAUDE_PATH)
    result = lint(
        "check",
        "plugin",
        "demo",
        "--claude-validate",
        "--select",
        "SK-EXT-001",
        "--select",
        "SK-FM-005",
        "--max-findings",
        "1",
        "--record",
        "--home",
        str(tmp_path / "state"),
    )
    report = result.stdout.splitlines()
    assert len(report) == 3 and report[0].startswith("demo/SKILL.md:")
    lines = result.output.splitlines()
    assert lines[:-1] == [
        f"note: {config}: ignore is honoured only at tier domain, so it is dropped at tier core",
        SKIPPED,
        *report,
        CUT,
    ]
    assert _is_recorded(lines[-1])


def test_claude_missing_from_the_path_gives_the_skipped_note_alone_and_no_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A program that cannot be found is not a program that could not be asked its version: the
    adapter answers None for it, so the only note is the one about the rule that was skipped."""
    copy_fixture("plugins/minimal", tmp_path / "plugin")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", NO_CLAUDE_PATH)
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 0 and result.stderr.splitlines() == [SKIPPED]
    assert parse(result.stdout)["claude_version"] is None
    assert result.output.splitlines()[0] == SKIPPED


# --- lint stages -------------------------------------------------------------------------------


def _folder_with_link(tmp_path: Path, name: str) -> Path:
    """`<name>/skills/demo`, a good skill, and `<name>/skills/<name>-link`, a link to nowhere."""
    folder = tmp_path / name / "skills"
    good_skill(folder, "demo")
    os.symlink("nowhere", folder / f"{name}-link")
    return tmp_path / name


def test_stages_prints_its_table_and_then_its_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint("stages", "skills")
    table = result.stdout.splitlines()
    assert len(table) == 1 and table[0].startswith("demo  stage1 ")
    assert result.output.splitlines() == [*table, _dangling(Path("skills/broken"))]


def test_stages_json_is_followed_by_its_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _crowded_skills(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = lint("stages", "skills", "--json")
    document = result.stdout.splitlines()
    assert parse(result.stdout)["schema"] == "yakiire.lint-stages/1"
    assert result.output.splitlines() == [*document, _dangling(Path("skills/broken"))]


def test_the_notes_of_stages_follow_the_order_of_the_paths_on_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _folder_with_link(tmp_path, "alpha")
    _folder_with_link(tmp_path, "omega")
    monkeypatch.chdir(tmp_path)
    alpha = _dangling(Path("alpha/skills/alpha-link"))
    omega = _dangling(Path("omega/skills/omega-link"))
    forward = lint("stages", "alpha", "omega")
    backward = lint("stages", "omega", "alpha")
    assert forward.stderr.splitlines() == [alpha, omega]
    assert backward.stderr.splitlines() == [omega, alpha]
    assert forward.stdout == backward.stdout
    assert forward.output.splitlines() == [*forward.stdout.splitlines(), alpha, omega]


def test_a_note_that_two_paths_make_is_shown_once_where_it_was_first_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _folder_with_link(tmp_path, "alpha")
    _folder_with_link(tmp_path, "omega")
    monkeypatch.chdir(tmp_path)
    alpha = _dangling(Path("alpha/skills/alpha-link"))
    omega = _dangling(Path("omega/skills/omega-link"))
    result = lint("stages", "alpha", "omega", "alpha")
    assert result.stderr.splitlines() == [alpha, omega]
