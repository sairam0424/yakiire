"""`record` closes the database it opened, whether the run was written or refused.

A connection that is dropped without `close` is a `ResourceWarning` on Python 3.13 and nothing at
all on 3.12, and it is invisible in the output, the exit code and the rows. So the test keeps
the connection `open_db` returned (the real one: only the call is watched) and asks it a question
afterwards: a closed connection answers with `sqlite3.ProgrammingError`.
"""

import sqlite3
from pathlib import Path

import pytest

from tests.core.lint.store_helpers import lint_report, skill_result
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.db import open_db
from yakiire.core.lint import commands
from yakiire.core.lint.models import LintContext
from yakiire.core.lint.store import RecordError

LATER_MS = parse_utc("2026-11-27T10:00:03.900Z")


def _watch_open_db(monkeypatch: pytest.MonkeyPatch) -> list[sqlite3.Connection]:
    """Every connection `commands.open_db` hands out from now on, in the order it was asked."""
    opened: list[sqlite3.Connection] = []

    def watching(path: Path | str) -> sqlite3.Connection:
        conn = open_db(path)
        opened.append(conn)
        return conn

    monkeypatch.setattr("yakiire.core.lint.commands.open_db", watching)
    return opened


def _is_closed(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_the_connection_is_closed_once_the_run_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened = _watch_open_db(monkeypatch)
    commands.record(
        lint_report(skill_result()), LintContext(clock=FixedClock(LATER_MS)), 0, tmp_path
    )
    assert len(opened) == 1 and _is_closed(opened[0])


def test_the_connection_is_closed_when_the_database_refuses_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened = _watch_open_db(monkeypatch)
    twice = lint_report(skill_result("skills/demo"), skill_result("skills/demo"))
    with pytest.raises(RecordError):
        commands.record(twice, LintContext(clock=FixedClock(LATER_MS)), 0, tmp_path)
    assert len(opened) == 1 and _is_closed(opened[0])
