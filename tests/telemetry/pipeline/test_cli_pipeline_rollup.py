"""S05 pipeline M3, unit U9b: `rollup`, the rebuild of the invocations and the stored measures.

The command runs through the unregistered `pipeline_app` against the real store and the real
rollup, on a temporary state folder; sockets are forbidden. The command clock is moved with
`patch_now`. Expected values come from the T3 oracle of the spec (typed in `inv_support`) or from
the database rows, never from the code under test. The one injected failure replaces a single
rollup step (`refresh_measures`) so the failed-run path can be reached; the command is not mocked.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Final

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    T3_EXPECTED,
    T4_SESSION,
    T4_VARIANTS,
    t3_records,
    t4_records,
)
from yakiire.core.config import db_path
from yakiire.core.ids import is_ulid
from yakiire.telemetry import cli_pipeline
from yakiire.telemetry import rollup as rollup_steps
from yakiire.telemetry.pipeline_types import StoreBusy
from yakiire.telemetry.pseudonym import load_or_create_key, pseudonymize
from yakiire.telemetry.store import open_store

EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
FIRST_NOW: Final[str] = "2026-11-26T10:10:00.000Z"
LATE_STORE_NOW: Final[str] = "2026-11-26T11:00:00.000Z"
LATE_NOW: Final[str] = "2026-11-26T11:10:00.000Z"
INSTALL_NOW: Final[str] = "2026-12-21T09:00:00.000Z"
INSTALL_TIMES: Final[tuple[str, ...]] = ("2026-12-01T10:00:00.000Z", "2026-12-02T10:00:00.000Z")
RAW_USER: Final[str] = "ur-rollup-canary-7c41d9e0"
SECRET_TEXT: Final[str] = "stored-value-canary-5b2e90f3"
JSON_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema",
        "run_id",
        "from_ts",
        "to_ts",
        "sessions_built",
        "status",
        "installs_created",
        "aliases_merged",
        "skill_versions_added",
        "windows",
        "daily",
    }
)
ORACLE_COLUMNS: Final[tuple[str, ...]] = (
    "cost_decision_micros",
    "cost_window_micros",
    "cost_inv_micros",
    "ctx_abs_tokens",
    "ctx_added_tokens",
    "latency_ms",
    "load_ms",
    "error_count",
)
TEXT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"rollup ok: sessions (\d+), installs (\d+), aliases (\d+), skill versions (\d+), "
    r"windows (\d+), daily (\d+) \(run ([0-9A-Z]{26})\)\n"
)
WINDOWS_SQL: Final[str] = (
    "SELECT * FROM tel_measure_window ORDER BY skill_key, window_days, window_end, agent, team"
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


# --- helpers -----------------------------------------------------------------------------------


def _rollup(home: Path, *args: str) -> Any:
    return cs.run("rollup", "--home", str(home), *args)


def _document(result: Any) -> dict[str, Any]:
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert isinstance(document, dict)
    return document


def _t3_home(root: Path) -> Path:
    return dbs.home_with_batches(root, (FIXED_NOW, t3_records()))


def _folder(root: Path, name: str) -> Path:
    folder = root / name
    folder.mkdir()
    return folder


# --- what a rollup builds ----------------------------------------------------------------------


def test_rollup_builds_the_invocations_and_the_stored_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    document = _document(_rollup(home, "--json"))
    stored = {str(row["skill_key"]): row for row in dbs.invocations(home)}
    assert set(T3_EXPECTED) <= set(stored)
    for skill, expected in T3_EXPECTED.items():
        for column in ORACLE_COLUMNS:
            assert stored[skill][column] == expected[column], (skill, column)
    assert document["sessions_built"] == dbs.count(home, "tel_session") > 0
    assert document["windows"] == dbs.count(home, "tel_measure_window") > 0
    assert document["daily"] == dbs.count(home, "tel_measure_daily") > 0
    assert dbs.rows(home, "SELECT id, status FROM tel_rollup_run") == [(document["run_id"], "ok")]


def test_text_line_reports_the_counts_of_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    result = _rollup(home)
    assert result.exit_code == EXIT_OK, result.stderr
    found = TEXT_PATTERN.fullmatch(result.stdout)
    assert found is not None, result.stdout
    sessions, _installs, _aliases, _versions, windows, daily, run_id = found.groups()
    assert int(sessions) == dbs.count(home, "tel_session")
    assert int(windows) == dbs.count(home, "tel_measure_window")
    assert int(daily) == dbs.count(home, "tel_measure_daily")
    assert dbs.rows(home, "SELECT id FROM tel_rollup_run") == [(run_id,)]
    assert result.stderr == ""


def test_json_document_has_exactly_the_summary_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    document = _document(_rollup(home, "--json"))
    assert set(document) == JSON_KEYS
    assert document["schema"] == 1
    assert document["status"] == "ok"
    assert is_ulid(document["run_id"])
    assert document["to_ts"] == FIRST_NOW
    numeric = JSON_KEYS - {"schema", "run_id", "from_ts", "to_ts", "status"}
    counts = [document[key] for key in numeric]
    assert all(isinstance(value, int) and not isinstance(value, bool) for value in counts)


def test_a_second_run_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    first = _document(_rollup(home, "--json"))
    invocations = dbs.invocations(home)
    windows = dbs.rows(home, WINDOWS_SQL)
    second = _document(_rollup(home, "--json"))
    assert dbs.invocations(home) == invocations
    assert dbs.rows(home, WINDOWS_SQL) == windows
    assert invocations and windows
    assert second["run_id"] != first["run_id"]
    assert dbs.count(home, "tel_rollup_run") == 2


def test_incremental_rollup_after_late_data_equals_a_full_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    late = (LATE_STORE_NOW, t4_records(T4_VARIANTS[0]))
    incremental = dbs.home_with_batches(_folder(tmp_path, "inc"), (FIXED_NOW, t3_records()))
    dbs.patch_now(monkeypatch, FIRST_NOW)
    assert _rollup(incremental).exit_code == EXIT_OK
    dbs.add_batches(incremental, late)
    dbs.patch_now(monkeypatch, LATE_NOW)
    assert _rollup(incremental).exit_code == EXIT_OK
    rebuilt = dbs.home_with_batches(_folder(tmp_path, "full"), (FIXED_NOW, t3_records()), late)
    assert _rollup(rebuilt, "--full").exit_code == EXIT_OK
    stored = dbs.invocations(incremental)
    assert stored == dbs.invocations(rebuilt)
    assert T4_SESSION in {row["session_id"] for row in stored}
    assert len({row["session_id"] for row in stored}) == 2


def test_full_rebuilds_every_session_where_a_plain_run_builds_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, "2026-12-30T10:10:00.000Z")
    after_every_session = "2026-12-29T00:00:00Z"
    plain = _document(_rollup(home, "--since", after_every_session, "--json"))
    full = _document(_rollup(home, "--since", after_every_session, "--full", "--json"))
    assert plain["sessions_built"] == 0
    assert full["sessions_built"] == dbs.count(home, "tel_session") > 0


# --- --since -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["yesterday", "", "2026-12-01", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "\x1b[31mZ"],
)
def test_a_since_that_is_not_a_utc_time_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    result = _rollup(home, "--since", bad)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert "--since" in result.stderr
    assert "\x1b" not in result.stderr
    assert dbs.count(home, "tel_rollup_run") == 0


def test_a_good_since_starts_the_run_there_in_the_millisecond_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)
    document = _document(_rollup(home, "--since", "2026-11-26T10:00:00Z", "--json"))
    assert document["from_ts"] == "2026-11-26T10:00:00.000Z"


# --- no database and failures ------------------------------------------------------------------


def test_no_database_exits_2_and_makes_nothing(tmp_path: Path) -> None:
    missing = tmp_path / "nowhere"
    result = _rollup(missing)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert "no telemetry database at" in result.stderr
    assert "(nothing to roll up)" in result.stderr
    assert not missing.exists()


def test_a_state_folder_without_a_database_is_left_as_it_was(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    before = cs.tree(home)
    result = _rollup(home)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert not db_path(home).exists()
    assert cs.tree(home) == before


def test_a_failed_step_keeps_a_failed_run_and_exits_1_with_the_class_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)
    dbs.patch_now(monkeypatch, FIRST_NOW)

    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(SECRET_TEXT)

    with monkeypatch.context() as patched:
        patched.setattr(rollup_steps, "refresh_measures", broken)
        result = _rollup(home)
    assert result.exit_code == EXIT_RUNTIME
    assert result.stdout == ""
    assert result.stderr == "rollup failed: RuntimeError\n"
    assert SECRET_TEXT not in result.stderr
    assert dbs.rows(home, "SELECT status, error FROM tel_rollup_run") == [
        ("failed", "RuntimeError")
    ]
    assert _rollup(home).exit_code == EXIT_OK  # the next run is not blocked by the failed one
    statuses = dbs.rows(home, "SELECT status FROM tel_rollup_run ORDER BY started_at")
    assert sorted(status for (status,) in statuses) == ["failed", "ok"]


def test_a_busy_database_exits_1_with_the_retry_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _t3_home(tmp_path)

    def busy(*_args: Any, **_kwargs: Any) -> Any:
        raise StoreBusy("held by another writer")

    monkeypatch.setattr(cli_pipeline, "open_store", busy)
    result = _rollup(home)
    assert result.exit_code == EXIT_RUNTIME
    assert result.stdout == ""
    assert result.stderr == "the database is busy: retry in a moment\n"


# --- installs ----------------------------------------------------------------------------------


def _add_installs(home: Path) -> None:
    conn = open_store(db_path(home))
    try:
        for index, ts in enumerate(INSTALL_TIMES):
            conn.execute(
                "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, version,"
                " source_sha256, actor, delivered_at)"
                " VALUES (?, ?, 'item_installed', 'claude-code', 'plug', ?, NULL, NULL, 'user',"
                " NULL)",
                (f"ev-{index}", ts, f"plug:skill-{index}"),
            )
        conn.commit()
    finally:
        conn.close()


def test_the_install_drain_runs_with_the_identity_of_the_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = cs.home_with_identity(tmp_path, RAW_USER, team="platform")
    _add_installs(home)
    dbs.patch_now(monkeypatch, INSTALL_NOW)
    document = _document(_rollup(home, "--json"))
    stored = dbs.count(home, "tel_install_event")
    assert document["installs_created"] == stored > 0
    key = load_or_create_key(home / "telemetry")
    users = dbs.rows(home, "SELECT DISTINCT user_key FROM tel_install_event")
    assert users == [(pseudonymize(RAW_USER, key),)]
    assert RAW_USER.encode() not in db_path(home).read_bytes()


def test_without_an_identity_no_install_event_is_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = support.make_home(tmp_path)
    _add_installs(home)
    dbs.patch_now(monkeypatch, INSTALL_NOW)
    document = _document(_rollup(home, "--json"))
    assert document["installs_created"] == dbs.count(home, "tel_install_event") == 0
