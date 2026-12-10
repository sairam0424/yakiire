"""`lint check --record` when the database cannot be opened for a reason of its own.

A state folder that cannot be made is an `OSError` (`test_cli_check_record.py`). A database file
that SQLite refuses is a `sqlite3.Error`, a different family: a file that is not a database, or a
folder where the file should be. Both are the same usage error, `cannot open the database`, with
the reason SQLite gives, and the run is not recorded; the report was shown before that.
"""

from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import SPEC, bad_colon, lint

DB_NAME = "yakiire.db"


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    return tmp_path


def test_a_file_that_is_not_a_database_is_a_usage_error_not_a_crash(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    state = in_tmp / "state"
    state.mkdir()
    (state / DB_NAME).write_text("this is not a database, only text\n" * 20, encoding="utf-8")
    result = lint("check", "bad-colon", *SPEC, "--record", "--home", str(state))
    assert result.exit_code == 2
    reason = "file is not a database"
    assert result.stderr == f"error: cannot open the database {state / DB_NAME}: {reason}\n"
    assert "recorded" not in result.stderr
    assert result.stdout.splitlines()[0].startswith("bad-colon/SKILL.md:3:33: error SK-FM-003")


def test_a_folder_where_the_database_file_should_be_is_a_usage_error_not_a_crash(
    in_tmp: Path,
) -> None:
    bad_colon(in_tmp)
    state = in_tmp / "state"
    (state / DB_NAME).mkdir(parents=True)
    result = lint("check", "bad-colon", *SPEC, "--record", "--home", str(state))
    assert result.exit_code == 2
    reason = "unable to open database file"
    assert result.stderr == f"error: cannot open the database {state / DB_NAME}: {reason}\n"
    assert result.stdout != ""
