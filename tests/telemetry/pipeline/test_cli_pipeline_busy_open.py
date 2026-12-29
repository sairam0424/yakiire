"""A database another program holds is reported as busy, by the commands that write and read it."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from yakiire.core.config import db_path
from yakiire.dash.cli import dash_app
from yakiire.telemetry import store
from yakiire.telemetry.pipeline_types import StoreBusy

#: The opt-out switches of the machine must not decide what `ingest` does here.
NO_SWITCHES: dict[str, str | None] = {"DO_NOT_TRACK": None, "YAKIIRE_TELEMETRY": None}
BUSY_LINE = "the database is busy: retry in a moment\n"
SHORT_TIMEOUT_MS = 50


@pytest.fixture(autouse=True)
def short_busy_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("yakiire.core.db.BUSY_TIMEOUT_MS", SHORT_TIMEOUT_MS)
    monkeypatch.setattr(store, "BUSY_TIMEOUT_MS", SHORT_TIMEOUT_MS)


def body_file(root: Path) -> Path:
    path = root / "body.json"
    path.write_text(json.dumps(t2_body()), encoding="utf-8")
    return path


@contextmanager
def held(database: Path) -> Iterator[None]:
    """Another program holding the database, so that nothing else can read or write it."""
    with closing(sqlite3.connect(database)) as holder:
        holder.execute("PRAGMA locking_mode=EXCLUSIVE")
        holder.execute("CREATE TABLE held (x)")
        holder.commit()
        yield


@pytest.mark.parametrize("words", ["rollup", "prune", "ingest --spool", "ingest FILE"])
def test_a_held_database_is_reported_as_busy(tmp_path: Path, words: str) -> None:
    home = tmp_path / "home"
    body = str(body_file(tmp_path))
    made = cs.run("ingest", body, "--home", str(home), env=NO_SWITCHES)
    assert made.exit_code == 0, made.stderr
    args = [body if word == "FILE" else word for word in words.split()]

    with held(db_path(home)):
        result = cs.run(*args, "--home", str(home), env=NO_SWITCHES)

    assert (result.exit_code, result.stdout, result.stderr) == (1, "", BUSY_LINE), repr(
        result.exception
    )


def stored_home(root: Path) -> Path:
    home = root / "home"
    made = cs.run("ingest", str(body_file(root)), "--home", str(home), env=NO_SWITCHES)
    assert made.exit_code == 0, made.stderr
    return home


@pytest.mark.parametrize("words", ["measures sessions", "leaders", "prune --dry-run"])
def test_a_command_that_only_reads_says_the_held_database_is_busy(
    tmp_path: Path, words: str
) -> None:
    home = stored_home(tmp_path)

    with held(db_path(home)):
        result = cs.run(*words.split(), "--home", str(home), env=NO_SWITCHES)

    assert (result.exit_code, result.stdout, result.stderr) == (1, "", BUSY_LINE), repr(
        result.exception
    )


def test_dash_build_over_a_held_database_is_a_busy_error_and_writes_nothing(
    tmp_path: Path,
) -> None:
    home = stored_home(tmp_path)
    out = tmp_path / "site"

    with held(db_path(home)):
        result = CliRunner().invoke(dash_app, ["build", "--home", str(home), "--out", str(out)])

    assert isinstance(result.exception, StoreBusy), repr(result.exception)
    assert not out.exists()


def test_doctor_still_reports_a_held_database_as_a_check(tmp_path: Path) -> None:
    home = stored_home(tmp_path)

    with held(db_path(home)):
        result = cs.run("doctor", "--home", str(home), "--json", env=NO_SWITCHES)

    assert "the database cannot be opened for reading" in result.stdout, repr(result.exception)


def test_a_database_that_cannot_be_switched_to_wal_yet_is_busy(tmp_path: Path) -> None:
    database = tmp_path / "yakiire.db"
    store.open_store(database).close()
    with closing(sqlite3.connect(database)) as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
    with closing(sqlite3.connect(database)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM tel_batch").fetchone()  # keeps a read lock

        with pytest.raises(StoreBusy):
            store.open_store(database)


def test_another_database_error_is_not_called_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_path: Path) -> sqlite3.Connection:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "open_db", broken)

    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        store.open_store(tmp_path / "yakiire.db")
