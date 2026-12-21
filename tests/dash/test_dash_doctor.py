"""S05 pipeline M3, unit U10b: the pure health checks of `yakiire.dash.doctor`.

`run_checks` is driven with explicit paths and an explicit environment on the T5 database of spec
section 6 (a state folder built by `t5_support`), plus the few extra rows each case needs. The
expected statuses are typed next to each case. A secret value is never allowed in any output: the
tests plant a sentinel as the value of a variable, as the error text of a failed run and read the
key file's bytes, and look for each of them in every detail, the JSON document and the text.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Final

import pytest

from tests.dash import support
from tests.telemetry.pipeline import t5_support
from yakiire.core.config import db_path
from yakiire.dash import doctor
from yakiire.dash.doctor import Check, as_payload, render_text, run_checks
from yakiire.telemetry.pseudonym import KEY_FILE_NAME
from yakiire.telemetry.store import open_store

NOW: Final[str] = "2026-11-27T12:00:00.000Z"
SENTINEL: Final[str] = "SENTINEL-value-7c1f"
ERROR_SENTINEL: Final[str] = "ERRORTEXT-91ab"
EXPECTED_IDS: Final[tuple[str, ...]] = (
    "db",
    "db_modes",
    "pseudonym_key",
    "otel_log_env",
    "last_rollup",
    "ingest_lag",
    "hook_coverage",
)
SIDE_FILE_SUFFIXES: Final[tuple[str, ...]] = ("-wal", "-shm")
STATUSES: Final[frozenset[str]] = frozenset({"pass", "warn", "fail", "skip"})
PRIVATE_MODE: Final[int] = 0o600
LOOSE_MODES: Final[tuple[int, ...]] = (0o644, 0o640, 0o604, 0o666, 0o660)
# (what the newest batch's age is, the status of ingest_lag); the clock is NOW
LAG_CASES: Final[tuple[tuple[str, str], ...]] = (
    ("2026-11-27T11:59:00.000Z", "pass"),  # one minute
    ("2026-11-26T13:00:00.000Z", "pass"),  # 23 hours
    ("2026-11-26T12:00:00.000Z", "pass"),  # exactly 24 hours is not over 24 hours
    ("2026-11-26T11:59:00.000Z", "warn"),  # 24 hours 1 minute
    ("2026-11-26T11:00:00.000Z", "warn"),  # 25 hours
    ("2026-11-27T13:00:00.000Z", "pass"),  # a stamp ahead of the clock never reads as lag
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _home(root: Path) -> tuple[Path, Path]:
    """The T5 database and the telemetry folder of a fresh state folder under `root`."""
    root.mkdir(parents=True, exist_ok=True)
    home = t5_support.make_t5_home(root)
    return db_path(home), home / "telemetry"


def _find(
    db: Path, telemetry_dir: Path, environ: Mapping[str, str] | None = None, now: str = NOW
) -> list[Check]:
    return run_checks(
        db=db, telemetry_dir=telemetry_dir, environ={} if environ is None else environ, now=now
    )


def _by_id(found: list[Check]) -> dict[str, Check]:
    return {check.id: check for check in found}


def _statuses(found: list[Check]) -> dict[str, str]:
    return {check.id: check.status for check in found}


def _sql(db: Path, sql: str, params: tuple[object, ...] = ()) -> None:
    with closing(open_store(db)) as conn:
        conn.execute(sql, params)
        conn.commit()


def _add_rollup(db: Path, run_id: str, started: str, status: str, error: str | None = None) -> None:
    _sql(
        db,
        "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts, sessions_built,"
        " status, error) VALUES (?, ?, NULL, ?, ?, 0, ?, ?)",
        (run_id, started, started, started, status, error),
    )


def _add_batch(db: Path, batch_id: str, received_at: str) -> None:
    _sql(
        db,
        "INSERT INTO tel_batch (id, received_at, channel) VALUES (?, ?, 'replay')",
        (batch_id, received_at),
    )


def _add_session(db: Path, session_id: str, *, hook: int, otel: int, eval_run: int = 0) -> None:
    _sql(
        db,
        "INSERT INTO tel_session (id, session_id, agent, started_at, last_event_at, is_eval,"
        " has_hook, has_otel) VALUES (?, ?, 'claude-code', ?, ?, ?, ?, ?)",
        (f"id-{session_id}", session_id, NOW, NOW, eval_run, hook, otel),
    )


def _healthy(root: Path) -> tuple[Path, Path]:
    """The T5 home plus an ok rollup an hour ago and a batch two hours ago."""
    db, telemetry_dir = _home(root)
    _add_rollup(db, "run-ok", "2026-11-27T11:00:00.000Z", "ok")
    _add_batch(db, "batch-1", "2026-11-27T10:00:00.000Z")
    return db, telemetry_dir


def _everything_shown(found: list[Check]) -> str:
    """All the text a caller can print: each detail, the JSON document and the text report."""
    return "\n".join(
        [*(check.detail for check in found), json.dumps(as_payload(found)), render_text(found)]
    )


def _snapshot(root: Path) -> dict[str, str]:
    """Every path under `root` with the hash of its bytes (a folder is `dir`): before and after.

    The `-wal` and `-shm` side files are left out: SQLite makes them (empty, with the mode of the
    main file) when a read-only connection opens a WAL database, as every read command does.
    `test_the_side_files_a_read_leaves_are_owner_only` pins what they may be.
    """
    return {
        str(path.relative_to(root)): "dir"
        if path.is_dir()
        else hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if not path.name.endswith(SIDE_FILE_SUFFIXES)
    }


def test_the_ids_come_in_the_fixed_order_with_a_known_status_and_a_detail(tmp_path: Path) -> None:
    found = _find(*_healthy(tmp_path))
    assert tuple(check.id for check in found) == EXPECTED_IDS
    assert doctor.CHECK_IDS == EXPECTED_IDS
    assert {check.status for check in found} <= STATUSES
    assert all(check.detail for check in found)


def test_an_empty_home_skips_everything_that_needs_a_database_and_creates_nothing(
    tmp_path: Path,
) -> None:
    home = tmp_path / "nothing-here"
    before = _snapshot(tmp_path)
    found = _find(home / "yakiire.db", home / "telemetry")
    assert _statuses(found) == {
        "db": "skip",
        "db_modes": "skip",
        "pseudonym_key": "skip",
        "otel_log_env": "pass",
        "last_rollup": "skip",
        "ingest_lag": "skip",
        "hook_coverage": "skip",
    }
    assert _snapshot(tmp_path) == before
    assert not home.exists()  # no folder and no database were made


def test_a_healthy_t5_home_passes_every_check(tmp_path: Path) -> None:
    found = _find(*_healthy(tmp_path))
    assert _statuses(found) == dict.fromkeys(EXPECTED_IDS, "pass")


def test_the_bare_t5_home_warns_about_the_missing_rollup_and_skips_the_lag(tmp_path: Path) -> None:
    found = _find(*_home(tmp_path))
    assert _statuses(found) == {
        "db": "pass",
        "db_modes": "pass",
        "pseudonym_key": "pass",
        "otel_log_env": "pass",
        "last_rollup": "warn",
        "ingest_lag": "skip",
        "hook_coverage": "pass",  # every T5 session has hook events too
    }


def test_the_checks_write_and_create_nothing_on_a_healthy_home(tmp_path: Path) -> None:
    db, telemetry_dir = _healthy(tmp_path)
    before = _snapshot(tmp_path)
    _find(db, telemetry_dir)
    assert _snapshot(tmp_path) == before


def test_the_side_files_a_read_leaves_are_owner_only_so_a_second_run_still_passes(
    tmp_path: Path,
) -> None:
    db, telemetry_dir = _healthy(tmp_path)
    assert _statuses(_find(db, telemetry_dir)) == dict.fromkeys(EXPECTED_IDS, "pass")
    for suffix in SIDE_FILE_SUFFIXES:
        side = db.with_name(db.name + suffix)
        if side.exists():
            assert side.stat().st_mode & 0o077 == 0
    assert _statuses(_find(db, telemetry_dir)) == dict.fromkeys(EXPECTED_IDS, "pass")


def test_a_now_that_is_not_a_utc_time_is_refused_before_anything_is_read(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    with pytest.raises(ValueError, match="UTC"):
        _find(db, telemetry_dir, now="yesterday")


# --- db_modes ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", LOOSE_MODES)
@pytest.mark.parametrize("suffix", ["", "-wal", "-shm"])
def test_a_database_file_with_group_or_other_bits_fails_db_modes(
    tmp_path: Path, suffix: str, mode: int
) -> None:
    db, telemetry_dir = _home(tmp_path)
    target = db.with_name(db.name + suffix)
    if suffix:
        target.write_bytes(b"")
    target.chmod(mode)
    check = _by_id(_find(db, telemetry_dir))["db_modes"]
    assert check.status == "fail"
    assert target.name in check.detail
    assert f"{mode:#o}" in check.detail


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o700])
def test_owner_only_database_and_side_files_pass_db_modes(tmp_path: Path, mode: int) -> None:
    db, telemetry_dir = _home(tmp_path)
    for suffix in ("-wal", "-shm"):
        db.with_name(db.name + suffix).write_bytes(b"")
    for suffix in ("", "-wal", "-shm"):
        db.with_name(db.name + suffix).chmod(mode)
    assert _by_id(_find(db, telemetry_dir))["db_modes"].status == "pass"


def test_a_loose_side_file_is_reported_even_when_the_main_file_is_missing(tmp_path: Path) -> None:
    db = tmp_path / "yakiire.db"
    side = tmp_path / "yakiire.db-wal"
    side.write_bytes(b"")
    side.chmod(0o644)
    found = _by_id(_find(db, tmp_path / "telemetry"))
    assert (found["db"].status, found["db_modes"].status) == ("skip", "fail")
    assert "yakiire.db-wal" in found["db_modes"].detail


def test_only_the_loose_files_are_named_in_db_modes(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    wal = db.with_name(db.name + "-wal")
    wal.write_bytes(b"")
    wal.chmod(0o644)
    detail = _by_id(_find(db, telemetry_dir))["db_modes"].detail
    assert "yakiire.db-wal" in detail
    assert "yakiire.db " not in detail  # the private main file is not listed


# --- pseudonym_key ----------------------------------------------------------------------------


@pytest.mark.parametrize("mode", LOOSE_MODES)
def test_a_key_file_with_group_or_other_bits_fails(tmp_path: Path, mode: int) -> None:
    db, telemetry_dir = _home(tmp_path)
    (telemetry_dir / KEY_FILE_NAME).chmod(mode)
    check = _by_id(_find(db, telemetry_dir))["pseudonym_key"]
    assert check.status == "fail"
    assert f"{mode:#o}" in check.detail


def test_a_read_only_key_file_passes(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    (telemetry_dir / KEY_FILE_NAME).chmod(0o400)
    assert _by_id(_find(db, telemetry_dir))["pseudonym_key"].status == "pass"


def test_a_missing_key_fails_while_a_database_exists(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    (telemetry_dir / KEY_FILE_NAME).unlink()
    check = _by_id(_find(db, telemetry_dir))["pseudonym_key"]
    assert check.status == "fail"
    assert "missing" in check.detail


def test_a_missing_key_is_a_skip_without_a_database(tmp_path: Path) -> None:
    assert _by_id(_find(tmp_path / "yakiire.db", tmp_path / "telemetry"))[
        "pseudonym_key"
    ].status == ("skip")


def test_a_key_that_is_a_folder_or_a_link_fails(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    key = telemetry_dir / KEY_FILE_NAME
    real = tmp_path / "elsewhere.key"
    key.rename(real)
    key.symlink_to(real)  # the key reader refuses a link, so the pipeline would stop here
    link = _by_id(_find(db, telemetry_dir))["pseudonym_key"]
    key.unlink()
    key.mkdir()
    folder = _by_id(_find(db, telemetry_dir))["pseudonym_key"]
    assert (link.status, folder.status) == ("fail", "fail")
    assert "not a regular file" in link.detail
    assert "not a regular file" in folder.detail


def test_an_unreadable_telemetry_folder_is_a_failed_check_and_not_a_crash(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    telemetry_dir.chmod(0o000)
    try:
        found = _by_id(_find(db, telemetry_dir))
    finally:
        telemetry_dir.chmod(0o700)
    assert found["pseudonym_key"].status == "fail"
    assert found["pseudonym_key"].detail.startswith("cannot read a file")
    assert found["otel_log_env"].status == "pass"  # the other checks still ran


# --- otel_log_env -----------------------------------------------------------------------------


def test_an_otel_log_variable_fails_and_only_its_name_is_listed(tmp_path: Path) -> None:
    found = _find(*_healthy(tmp_path), environ={"OTEL_LOG_USER_PROMPTS": SENTINEL})
    check = _by_id(found)["otel_log_env"]
    assert check.status == "fail"
    assert "OTEL_LOG_USER_PROMPTS" in check.detail
    assert SENTINEL not in _everything_shown(found)


def test_every_otel_log_name_is_listed_in_order_and_an_empty_value_still_counts(
    tmp_path: Path,
) -> None:
    environ = {"OTEL_LOG_TOOL_DETAILS": "", "OTEL_LOG_USER_PROMPTS": "1", "HOME": "/x"}
    detail = _by_id(_find(*_healthy(tmp_path), environ=environ))["otel_log_env"].detail
    assert detail.index("OTEL_LOG_TOOL_DETAILS") < detail.index("OTEL_LOG_USER_PROMPTS")
    assert "HOME" not in detail


@pytest.mark.parametrize(
    "name", ["OTEL_LOGS_EXPORTER", "OTEL_EXPORTER_OTLP_ENDPOINT", "otel_log_user_prompts", "LOG"]
)
def test_other_variables_do_not_trip_otel_log_env(tmp_path: Path, name: str) -> None:
    found = _find(*_healthy(tmp_path), environ={name: SENTINEL})
    assert _by_id(found)["otel_log_env"].status == "pass"


def test_the_function_never_reads_the_real_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OTEL_LOG_USER_PROMPTS", SENTINEL)
    found = _find(*_healthy(tmp_path), environ={})
    assert _by_id(found)["otel_log_env"].status == "pass"
    assert SENTINEL not in _everything_shown(found)


# --- last_rollup ------------------------------------------------------------------------------


def test_no_rollup_run_is_a_warning(tmp_path: Path) -> None:
    check = _by_id(_find(*_home(tmp_path)))["last_rollup"]
    assert check.status == "warn"
    assert "rollup" in check.detail


@pytest.mark.parametrize(
    ("status", "started", "expected"),
    [
        ("ok", "2026-11-27T11:00:00.000Z", "pass"),
        ("failed", "2026-11-27T11:00:00.000Z", "fail"),
        ("running", "2026-11-27T11:30:00.000Z", "pass"),  # half an hour: still working
        ("running", "2026-11-27T11:00:00.000Z", "pass"),  # exactly an hour is not past an hour
        ("running", "2026-11-27T10:59:00.000Z", "fail"),
        ("running", "2026-11-25T10:00:00.000Z", "fail"),  # a stale row: the run died
        ("running", "not a time", "fail"),  # a start that cannot be read cannot be young
    ],
)
def test_the_newest_run_decides_last_rollup(
    tmp_path: Path, status: str, started: str, expected: str
) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_rollup(db, "run-1", started, status)
    assert _by_id(_find(db, telemetry_dir))["last_rollup"].status == expected


def test_the_newest_run_by_started_at_wins_over_an_older_one(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_rollup(db, "run-1", "2026-11-27T08:00:00.000Z", "failed")
    _add_rollup(db, "run-2", "2026-11-27T09:00:00.000Z", "ok")
    assert _by_id(_find(db, telemetry_dir))["last_rollup"].status == "pass"
    _add_rollup(db, "run-3", "2026-11-27T10:00:00.000Z", "failed")
    assert _by_id(_find(db, telemetry_dir))["last_rollup"].status == "fail"


def test_the_error_text_of_a_failed_run_is_never_shown(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_rollup(db, "run-1", "2026-11-27T11:00:00.000Z", "failed", f"{ERROR_SENTINEL}: /home/x/y")
    found = _find(db, telemetry_dir)
    assert _by_id(found)["last_rollup"].status == "fail"
    assert ERROR_SENTINEL not in _everything_shown(found)


# --- ingest_lag -------------------------------------------------------------------------------


def test_no_batch_is_a_skip(tmp_path: Path) -> None:
    assert _by_id(_find(*_home(tmp_path)))["ingest_lag"].status == "skip"


@pytest.mark.parametrize(("received", "expected"), LAG_CASES)
def test_the_age_of_the_newest_batch_decides_ingest_lag(
    tmp_path: Path, received: str, expected: str
) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_batch(db, "batch-1", "2026-11-20T00:00:00.000Z")  # an old batch never hides a new one
    _add_batch(db, "batch-2", received)
    check = _by_id(_find(db, telemetry_dir))["ingest_lag"]
    assert check.status == expected


def test_the_lag_detail_gives_the_age_in_hours(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_batch(db, "batch-1", "2026-11-26T11:00:00.000Z")
    assert "25.0 hours" in _by_id(_find(db, telemetry_dir))["ingest_lag"].detail


def test_a_batch_time_that_cannot_be_read_is_a_warning(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_batch(db, "batch-1", "garbage")
    assert _by_id(_find(db, telemetry_dir))["ingest_lag"].status == "warn"


# --- hook_coverage ----------------------------------------------------------------------------


def test_otel_sessions_without_hook_events_warn_and_the_detail_advises_managed_settings(
    tmp_path: Path,
) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_session(db, "s-a", hook=0, otel=1)
    _add_session(db, "s-b", hook=0, otel=1)
    check = _by_id(_find(db, telemetry_dir))["hook_coverage"]
    assert check.status == "warn"
    assert "2 real sessions" in check.detail
    for word in ("allowManagedHooksOnly", "disableAllHooks", "managed settings"):
        assert word in check.detail


def test_one_session_is_named_in_the_singular(tmp_path: Path) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_session(db, "s-a", hook=0, otel=1)
    assert "1 real session " in _by_id(_find(db, telemetry_dir))["hook_coverage"].detail


@pytest.mark.parametrize(
    ("hook", "otel", "eval_run"),
    [(0, 1, 1), (1, 1, 0), (1, 0, 0), (0, 0, 0)],
)
def test_eval_hooked_and_non_otel_sessions_do_not_warn(
    tmp_path: Path, hook: int, otel: int, eval_run: int
) -> None:
    db, telemetry_dir = _home(tmp_path)
    _add_session(db, "s-a", hook=hook, otel=otel, eval_run=eval_run)
    assert _by_id(_find(db, telemetry_dir))["hook_coverage"].status == "pass"


# --- a database that cannot be used -----------------------------------------------------------


def test_a_file_that_is_not_a_database_fails_db_and_skips_what_needs_it(tmp_path: Path) -> None:
    db = tmp_path / "yakiire.db"
    db.write_bytes(b"this is not a database " * 200)
    db.chmod(PRIVATE_MODE)
    found = _by_id(_find(db, tmp_path / "telemetry"))
    assert found["db"].status == "fail"
    assert found["db_modes"].status == "pass"
    for check_id in ("last_rollup", "ingest_lag", "hook_coverage"):
        assert found[check_id].status == "skip"
        assert "cannot be read" in found[check_id].detail


def test_a_database_without_the_pipeline_tables_fails_each_table_check(tmp_path: Path) -> None:
    db = tmp_path / "yakiire.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE unrelated (x INTEGER)")
        conn.commit()
    db.chmod(PRIVATE_MODE)
    found = _by_id(_find(db, tmp_path / "telemetry"))
    assert found["db"].status == "pass"
    for check_id in ("last_rollup", "ingest_lag", "hook_coverage"):
        assert found[check_id].status == "fail"
        assert found[check_id].detail == "cannot read the stored data"


def test_a_database_path_that_is_a_folder_fails_db(tmp_path: Path) -> None:
    db = tmp_path / "yakiire.db"
    db.mkdir()
    found = _by_id(_find(db, tmp_path / "telemetry"))
    assert found["db"].status == "fail"
    assert found["last_rollup"].status == "skip"


# --- printable details and the two renderings -------------------------------------------------


def test_every_detail_is_printable_even_for_hostile_names_and_stored_text(tmp_path: Path) -> None:
    escape = "\x1b[2J"
    db, telemetry_dir = _home(tmp_path)
    _add_rollup(db, "run-1", f"2026-11-27T11:00:00.000Z{escape}", "ok")
    found = _find(db, telemetry_dir, environ={f"OTEL_LOG_A{escape}": "v"})
    assert all(check.detail.isprintable() for check in found)
    assert "\\x1b" in _by_id(found)["otel_log_env"].detail


def test_a_database_file_name_with_a_control_character_is_escaped(tmp_path: Path) -> None:
    db = tmp_path / "evil\x1b[31m.db"
    db.write_bytes(b"")
    db.chmod(0o644)
    detail = _by_id(_find(db, tmp_path / "telemetry"))["db_modes"].detail
    assert detail.isprintable()
    assert "\\x1b" in detail


def test_the_key_bytes_are_never_part_of_any_output(tmp_path: Path) -> None:
    db, telemetry_dir = _healthy(tmp_path)
    key = (telemetry_dir / KEY_FILE_NAME).read_bytes()
    (telemetry_dir / KEY_FILE_NAME).chmod(0o644)  # make the key check print its failure
    found = _find(db, telemetry_dir)
    shown = _everything_shown(found)
    assert _by_id(found)["pseudonym_key"].status == "fail"
    assert key.hex() not in shown
    assert key.decode("latin-1") not in shown


def test_the_payload_has_the_schema_the_ok_flag_and_every_check(tmp_path: Path) -> None:
    found = _find(*_healthy(tmp_path))
    payload = as_payload(found)
    assert payload == {
        "schema": 1,
        "ok": True,
        "checks": [
            {"id": check.id, "status": check.status, "detail": check.detail} for check in found
        ],
    }
    json.dumps(payload)  # JSON-safe


def test_ok_is_false_exactly_when_a_check_failed(tmp_path: Path) -> None:
    bare = _find(*_home(tmp_path / "bare"))  # a warn and a skip are not failures
    failing = _find(*_healthy(tmp_path / "failing"), environ={"OTEL_LOG_X": "1"})
    assert (as_payload(bare)["ok"], as_payload(failing)["ok"]) == (True, False)
    assert (doctor.has_failure(bare), doctor.has_failure(failing)) == (False, True)


def test_the_text_has_one_status_id_detail_line_per_check(tmp_path: Path) -> None:
    found = _find(*_healthy(tmp_path))
    lines = render_text(found).split("\n")
    assert lines == [f"{check.status}  {check.id}: {check.detail}" for check in found]
    assert not render_text(found).endswith("\n")
