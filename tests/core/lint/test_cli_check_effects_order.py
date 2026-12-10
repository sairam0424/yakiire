"""The order of what `lint check` does and prints when its last steps fail.

The report is shown (or written to `--output`) before the run is recorded, and the run is recorded
last. So a database that cannot be opened is a usage error that comes after the whole report and
all its notes, and a report that cannot be written is a usage error that leaves the database
untouched, and says none of the notes of the report that was not written. The report-written note
comes before the error of a database that cannot be opened, because the file was written.
"""

from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import lint, skill_with_unknown_keys

CUT = "note: showing the first 1 of 3 findings (--max-findings 1); the summary counts all of them"
CANNOT_OPEN = "error: cannot open the database "


@pytest.fixture
def three_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """`tmp_path` as the working folder, with the skill `demo` that has three findings, and
    `blocker`, a file where a state folder would have to be made."""
    skill_with_unknown_keys(tmp_path, 3)
    (tmp_path / "blocker").write_text("a file, not a folder\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _check(*extra: str) -> tuple[int, str, str, str]:
    result = lint("check", "demo", "--select", "SK-FM-005", "--max-findings", "1", *extra)
    return result.exit_code, result.stdout, result.stderr, result.output


def test_a_run_that_cannot_be_recorded_has_shown_its_report_and_its_notes_by_then(
    three_findings: Path,
) -> None:
    code, stdout, stderr, output = _check("--record", "--home", str(three_findings / "blocker/x"))
    report = stdout.splitlines()
    assert code == 2 and len(report) == 3 and report[-1].startswith("1 skill, 0 errors, 3 warn")
    lines = stderr.splitlines()
    assert len(lines) == 2 and lines[0] == CUT and lines[1].startswith(CANNOT_OPEN)
    assert output.splitlines() == [*report, *lines]


def test_a_run_that_cannot_be_recorded_has_written_its_file_and_said_so_by_then(
    three_findings: Path,
) -> None:
    code, stdout, stderr, _ = _check(
        "--output", "report.txt", "--record", "--home", str(three_findings / "blocker/x")
    )
    lines = stderr.splitlines()
    assert code == 2 and stdout == "" and len(lines) == 3
    assert lines[:2] == [CUT, "note: report written to report.txt"]
    assert lines[2].startswith(CANNOT_OPEN)
    assert len((three_findings / "report.txt").read_text(encoding="utf-8").splitlines()) == 3


def test_a_report_that_cannot_be_written_is_not_recorded(three_findings: Path) -> None:
    (three_findings / "report.txt").mkdir()
    state = three_findings / "state"
    code, stdout, stderr, _ = _check("--output", "report.txt", "--record", "--home", str(state))
    assert code == 2 and stdout == ""
    assert stderr.splitlines() == ["error: report.txt: not a regular file"]
    assert not state.exists()
