"""S05 pipeline M3, unit U10b: the `doctor` command of the unregistered `pipeline_app`.

The command runs against the T5 home of spec section 6 (and against homes with nothing in them) on
a temporary folder; sockets are forbidden and every `OTEL_LOG_*` variable of the real environment
is removed first, because the command reads the real environment and a developer shell may hold
one. The command clock is fixed so the lag and rollup checks are repeatable. The report is the
command's output, so it stays on stdout even when a check failed and the exit code is 1.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Final

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.core.config import db_path
from yakiire.telemetry.pseudonym import KEY_FILE_NAME
from yakiire.telemetry.store import open_store

EXIT_OK: Final[int] = 0
EXIT_FAILED: Final[int] = 1
NOW: Final[str] = "2026-11-27T12:00:00.000Z"
SENTINEL: Final[str] = "SENTINEL-value-3d9e"
SIDE_FILE_SUFFIXES: Final[tuple[str, ...]] = ("-wal", "-shm")
EXPECTED_IDS: Final[tuple[str, ...]] = (
    "db",
    "db_modes",
    "pseudonym_key",
    "otel_log_env",
    "last_rollup",
    "ingest_lag",
    "hook_coverage",
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)
    dbs.patch_now(monkeypatch, NOW)
    for name in [name for name in os.environ if name.startswith("OTEL_LOG_")]:
        monkeypatch.delenv(name)


def _healthy(root: Path) -> Path:
    """The T5 home plus an ok rollup run an hour ago and a batch two hours ago."""
    root.mkdir(parents=True, exist_ok=True)
    home = cs.t5_home(root)
    with closing(open_store(db_path(home))) as conn:
        conn.execute(
            "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts,"
            " sessions_built, status, error) VALUES ('run-1', ?, ?, ?, ?, 0, 'ok', NULL)",
            ("2026-11-27T11:00:00.000Z",) * 4,
        )
        conn.execute(
            "INSERT INTO tel_batch (id, received_at, channel) VALUES ('batch-1', ?, 'replay')",
            ("2026-11-27T10:00:00.000Z",),
        )
        conn.commit()
    return home


def _doctor(home: Path, *args: str) -> Any:
    return cs.run("doctor", *args, "--home", str(home))


def _lines(result: Any) -> list[str]:
    return str(result.stdout).splitlines()


def _snapshot(root: Path) -> dict[str, bytes | None]:
    """Every path under `root` with its bytes (None for a folder), to compare before and after.

    The `-wal` and `-shm` side files are left out: SQLite makes them (empty, with the mode of the
    main file) when a read-only connection opens a WAL database, as every read command does.
    """
    return {
        str(path.relative_to(root)): None if path.is_dir() else path.read_bytes()
        for path in sorted(root.rglob("*"))
        if not path.name.endswith(SIDE_FILE_SUFFIXES)
    }


def test_an_empty_home_exits_0_with_skips_and_nothing_is_created(tmp_path: Path) -> None:
    home = tmp_path / "no-state-here"
    before = _snapshot(tmp_path)
    result = _doctor(home)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stderr == ""
    lines = _lines(result)
    assert [line.split(":")[0] for line in lines] == [
        "skip  db",
        "skip  db_modes",
        "skip  pseudonym_key",
        "pass  otel_log_env",
        "skip  last_rollup",
        "skip  ingest_lag",
        "skip  hook_coverage",
    ]
    assert _snapshot(tmp_path) == before
    assert not home.exists()


def test_a_home_made_by_init_exits_0_and_no_database_is_made(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    before = _snapshot(tmp_path)
    result = _doctor(home)
    assert result.exit_code == EXIT_OK, result.stderr
    assert _lines(result)[0].startswith("skip  db:")
    assert _snapshot(tmp_path) == before
    assert not db_path(home).exists()


def test_a_healthy_t5_home_exits_0_and_every_check_passes(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    result = _doctor(home)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stderr == ""
    lines = _lines(result)
    assert [line.split(":")[0] for line in lines] == [
        f"pass  {check_id}" for check_id in EXPECTED_IDS
    ]
    assert lines[0] == "pass  db: opens read-only"


def test_a_healthy_home_is_left_exactly_as_it_was(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    before = _snapshot(tmp_path)
    assert _doctor(home).exit_code == EXIT_OK
    assert _snapshot(tmp_path) == before


def test_a_second_run_passes_too_after_the_first_left_its_side_files(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    assert _doctor(home).exit_code == EXIT_OK
    second = _doctor(home)
    assert second.exit_code == EXIT_OK, second.stdout
    assert _lines(second)[1].startswith("pass  db_modes:")


def test_a_failed_check_exits_1_while_the_whole_report_stays_on_stdout(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    (home / "telemetry" / KEY_FILE_NAME).chmod(0o644)
    result = _doctor(home)
    assert result.exit_code == EXIT_FAILED
    assert result.stderr == ""
    lines = _lines(result)
    assert len(lines) == len(EXPECTED_IDS)
    assert any(line.startswith("fail  pseudonym_key:") for line in lines)
    assert lines[0] == "pass  db: opens read-only"  # the checks around it still ran


def test_a_warning_alone_exits_0(tmp_path: Path) -> None:
    home = cs.t5_home(tmp_path)  # no rollup run: last_rollup warns
    result = _doctor(home)
    assert result.exit_code == EXIT_OK
    assert any(line.startswith("warn  last_rollup:") for line in _lines(result))


def test_an_otel_log_variable_of_the_real_environment_is_reported_by_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _healthy(tmp_path)
    monkeypatch.setenv("OTEL_LOG_USER_PROMPTS", SENTINEL)
    text = _doctor(home)
    document = _doctor(home, "--json")
    for result in (text, document):
        assert result.exit_code == EXIT_FAILED
        assert "OTEL_LOG_USER_PROMPTS" in result.stdout
        assert SENTINEL not in result.stdout
        assert SENTINEL not in result.stderr
    assert any(line.startswith("fail  otel_log_env:") for line in _lines(text))
    assert json.loads(document.stdout)["ok"] is False


def test_json_prints_the_payload_object_in_the_fixed_order(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    result = _doctor(home, "--json")
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert set(document) == {"schema", "ok", "checks"}
    assert document["schema"] == 1
    assert document["ok"] is True
    assert [check["id"] for check in document["checks"]] == list(EXPECTED_IDS)
    for check in document["checks"]:
        assert set(check) == {"id", "status", "detail"}
        assert check["status"] == "pass"
    assert result.stdout == json.dumps(document, sort_keys=True, indent=2) + "\n"


def test_json_on_a_failed_check_still_exits_1_with_the_document_on_stdout(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    (home / "telemetry" / KEY_FILE_NAME).chmod(0o644)
    result = _doctor(home, "--json")
    assert result.exit_code == EXIT_FAILED
    assert result.stderr == ""
    document = json.loads(result.stdout)
    assert document["ok"] is False
    statuses = {check["id"]: check["status"] for check in document["checks"]}
    assert statuses["pseudonym_key"] == "fail"


def test_a_database_that_is_not_a_database_is_a_failed_check_and_not_a_crash(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    home.mkdir()
    db = db_path(home)
    db.write_bytes(b"this is not a database " * 200)
    db.chmod(0o600)
    result = _doctor(home)
    assert result.exit_code == EXIT_FAILED
    assert result.stderr == ""
    lines = _lines(result)
    assert lines[0].startswith("fail  db:")
    assert lines[4].startswith("skip  last_rollup:")


def test_a_database_that_cannot_be_read_by_the_checks_is_reported_and_exits_1(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    home.mkdir()
    with closing(sqlite3.connect(db_path(home))) as conn:
        conn.execute("CREATE TABLE unrelated (x INTEGER)")
        conn.commit()
    db_path(home).chmod(0o600)
    result = _doctor(home)
    assert result.exit_code == EXIT_FAILED
    assert "fail  last_rollup: cannot read the stored data" in _lines(result)


def test_an_unreadable_telemetry_folder_is_a_failed_check_and_exits_1(tmp_path: Path) -> None:
    home = _healthy(tmp_path)
    telemetry_dir = home / "telemetry"
    telemetry_dir.chmod(0o000)
    try:
        result = _doctor(home)
    finally:
        telemetry_dir.chmod(0o700)
    assert result.exit_code == EXIT_FAILED
    assert result.stderr == ""
    assert any(line.startswith("fail  pseudonym_key: cannot read") for line in _lines(result))


def test_home_is_honoured_over_the_environment_and_the_default_is_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = _healthy(tmp_path / "good")
    bad = _healthy(tmp_path / "bad")
    (bad / "telemetry" / KEY_FILE_NAME).chmod(0o644)
    monkeypatch.setenv("YAKIIRE_HOME", str(bad))
    assert cs.run("doctor", "--home", str(good)).exit_code == EXIT_OK
    assert cs.run("doctor").exit_code == EXIT_FAILED  # no --home: the environment's folder
