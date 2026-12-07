"""`record` of the lint commands, called directly with a clock the test owns.

The command line tests (`test_cli_check_record.py`) run `lint check --record` on the real clock, so
the two time stamps of a run can only be told apart there by their shape and their order. Here the
report was made at one instant and the clock says another, a day and some seconds later, so each
column shows which of the two it was taken from: `started_at` is when the report was made,
`finished_at` is what the clock says when the run is written (the fraction cut off, not rounded).
"""

import re
import sqlite3
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.store_helpers import STARTED, lint_report, skill_result
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.lint.commands import record
from yakiire.core.lint.models import LintContext

NOTE_PREFIX: Final = "note: recorded run "
ULID_RE: Final = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
LATER_MS: Final = parse_utc("2026-11-27T10:00:03.900Z")
LATER_TEXT: Final = "2026-11-27T10:00:03Z"


def _run_rows(home: Path) -> list[sqlite3.Row]:
    conn = sqlite3.connect(home / "yakiire.db")
    conn.row_factory = sqlite3.Row
    try:
        return list(conn.execute("SELECT * FROM cat_lint_run"))
    finally:
        conn.close()


def _context(now_ms: int) -> LintContext:
    return LintContext(clock=FixedClock(now_ms))


def test_the_run_starts_when_the_report_was_made_and_finishes_when_the_clock_says(
    tmp_path: Path,
) -> None:
    report = lint_report(skill_result())
    assert report.generated_at == STARTED
    record(report, _context(LATER_MS), 1, tmp_path)
    (run,) = _run_rows(tmp_path)
    assert run["started_at"] == STARTED
    assert run["finished_at"] == LATER_TEXT


def test_the_finish_is_cut_to_the_second_of_the_clock_not_rounded_up(tmp_path: Path) -> None:
    record(
        lint_report(skill_result()), _context(parse_utc("2026-11-26T10:00:59.999Z")), 0, tmp_path
    )
    (run,) = _run_rows(tmp_path)
    assert run["finished_at"] == "2026-11-26T10:00:59Z"


def test_a_clock_that_stands_still_makes_a_run_that_finishes_where_it_started(
    tmp_path: Path,
) -> None:
    record(lint_report(skill_result()), _context(parse_utc(STARTED)), 0, tmp_path)
    (run,) = _run_rows(tmp_path)
    assert run["started_at"] == run["finished_at"] == STARTED


@pytest.mark.parametrize("code", [0, 1, 2])
def test_the_exit_code_column_is_the_code_it_is_given(tmp_path: Path, code: int) -> None:
    record(lint_report(skill_result()), _context(LATER_MS), code, tmp_path)
    (run,) = _run_rows(tmp_path)
    assert run["exit_code"] == code


def test_the_note_names_the_run_that_was_written(tmp_path: Path) -> None:
    note = record(lint_report(skill_result()), _context(LATER_MS), 0, tmp_path)
    (run,) = _run_rows(tmp_path)
    assert note == NOTE_PREFIX + run["id"]
    assert ULID_RE.fullmatch(run["id"])
