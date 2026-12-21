"""S05 pipeline M3, unit U9b: `prune`, the deletion of the database rows past retention.

The command runs through the unregistered `pipeline_app` against the real store, the real rollup
and the real prune, on a temporary state folder; sockets are forbidden. The T3 batch is stored at
2026-11-26 and rolled up once; a test then moves the command clock to a day that makes some rules
apply (tool rows 14 days, other rows and batches 90, invocations 400). The numbers a test expects
are the row-count differences read from the database, never the numbers of the command itself.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Final

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.inv_support import FIXED_NOW, t3_records
from yakiire.core.config import db_path
from yakiire.telemetry import cli_pipeline
from yakiire.telemetry.pipeline_types import StoreBusy

EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
FIRST_NOW: Final[str] = "2026-11-26T10:10:00.000Z"
TOO_EARLY: Final[str] = "2026-11-27T00:00:00.000Z"  # nothing is past any retention yet
PART1_NOW: Final[str] = "2026-12-20T00:00:00.000Z"  # the tool rows are 24 days old: past 14
PART3_NOW: Final[str] = "2027-03-10T00:00:00.000Z"  # the T3 rows are 104 days old: past 90
INVOCATION_NOW: Final[str] = "2028-01-05T00:00:00.000Z"  # day 2026-11-26 is past 400 days
COUNT_KEYS: Final[tuple[str, ...]] = (
    "events_tool",
    "api_requests",
    "events_other",
    "batches",
    "invocations",
)
JSON_KEYS: Final[frozenset[str]] = frozenset({"schema", "checkpointed", "dry_run", *COUNT_KEYS})
TABLES: Final[tuple[str, ...]] = ("tel_event", "tel_api_request", "tel_batch", "tel_invocation")
SPOOL_DAY_FILES: Final[tuple[str, ...]] = ("2026-08-01.jsonl", "2026-09-15.jsonl")
OLD_MTIME: Final[int] = 1_600_000_000  # 2020: older than any retention


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


# --- helpers -----------------------------------------------------------------------------------


def _prune(home: Path, *args: str) -> Any:
    return cs.run("prune", "--home", str(home), *args)


def _document(result: Any) -> dict[str, Any]:
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert isinstance(document, dict)
    return document


def _rolled_home(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A state folder that holds T3 and one ok rollup run made on the day the batch arrived."""
    home = dbs.home_with_batches(root, (FIXED_NOW, t3_records()))
    dbs.patch_now(monkeypatch, FIRST_NOW)
    result = cs.run("rollup", "--home", str(home))
    assert result.exit_code == EXIT_OK, result.stderr
    return home


def _counts(home: Path) -> dict[str, int]:
    return {table: dbs.count(home, table) for table in TABLES}


# --- what a prune counts and deletes -----------------------------------------------------------


def test_a_dry_run_counts_what_the_real_run_then_deletes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    dbs.patch_now(monkeypatch, PART3_NOW)
    dry = _document(_prune(home, "--dry-run", "--json"))
    real = _document(_prune(home, "--json"))
    assert {key: dry[key] for key in COUNT_KEYS} == {key: real[key] for key in COUNT_KEYS}
    assert dry["events_tool"] > 0 and dry["events_other"] > 0 and dry["batches"] > 0
    assert dry["dry_run"] is True and dry["checkpointed"] is False
    assert real["dry_run"] is False and isinstance(real["checkpointed"], bool)


def test_the_real_run_deletes_exactly_the_rows_it_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    before = _counts(home)
    dbs.patch_now(monkeypatch, PART3_NOW)
    real = _document(_prune(home, "--json"))
    after = _counts(home)
    assert before["tel_event"] - after["tel_event"] == real["events_tool"] + real["events_other"]
    assert before["tel_api_request"] - after["tel_api_request"] == real["api_requests"]
    assert before["tel_batch"] - after["tel_batch"] == real["batches"]
    assert before["tel_invocation"] - after["tel_invocation"] == real["invocations"]
    assert real["events_tool"] > 0 and real["batches"] > 0
    assert after["tel_event"] == 0  # every event of T3 is past its rule on this day


def test_an_invocation_goes_only_after_400_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    stored = dbs.count(home, "tel_invocation")
    assert stored > 0
    dbs.patch_now(monkeypatch, PART3_NOW)  # 104 days: kept
    assert _document(_prune(home, "--json"))["invocations"] == 0
    assert dbs.count(home, "tel_invocation") == stored
    dbs.patch_now(monkeypatch, INVOCATION_NOW)  # 405 days: gone
    assert _document(_prune(home, "--json"))["invocations"] == stored
    assert dbs.count(home, "tel_invocation") == 0


def test_rows_inside_their_retention_are_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    before = _counts(home)
    dbs.patch_now(monkeypatch, TOO_EARLY)
    for args in (("--dry-run",), ()):
        document = _document(_prune(home, *args, "--json"))
        assert [document[key] for key in COUNT_KEYS] == [0] * len(COUNT_KEYS)
    assert _counts(home) == before


# --- the dry run writes nothing ----------------------------------------------------------------


def test_a_dry_run_leaves_the_database_file_and_its_mode_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    database = db_path(home)
    database.chmod(0o644)  # a read-write open would tighten this to 0600
    before_bytes, before_counts = dbs.digest(database), _counts(home)
    dbs.patch_now(monkeypatch, PART3_NOW)
    for _ in range(2):
        assert _prune(home, "--dry-run").exit_code == EXIT_OK
    assert dbs.digest(database) == before_bytes
    assert database.stat().st_mode & 0o777 == 0o644
    assert _counts(home) == before_counts


def test_the_spool_day_files_are_never_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    spool = home / "telemetry" / "spool"
    spool.mkdir(parents=True, exist_ok=True)
    for index, name in enumerate(SPOOL_DAY_FILES):
        (spool / name).write_bytes(f'{{"day":{index}}}\n'.encode())
        os.utime(spool / name, (OLD_MTIME, OLD_MTIME))
    listing = cs.tree(spool)
    contents = {name: (spool / name).read_bytes() for name in SPOOL_DAY_FILES}
    dbs.patch_now(monkeypatch, PART3_NOW)
    assert _prune(home, "--dry-run").exit_code == EXIT_OK
    assert _prune(home).exit_code == EXIT_OK
    assert cs.tree(spool) == listing
    assert {name: (spool / name).read_bytes() for name in SPOOL_DAY_FILES} == contents
    assert all(int((spool / name).stat().st_mtime) == OLD_MTIME for name in SPOOL_DAY_FILES)


# --- output ------------------------------------------------------------------------------------


def test_json_document_has_exactly_the_summary_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    dbs.patch_now(monkeypatch, PART3_NOW)
    for args in (("--dry-run",), ()):
        document = _document(_prune(home, *args, "--json"))
        assert set(document) == JSON_KEYS
        assert document["schema"] == 1
        assert all(
            isinstance(document[key], int) and not isinstance(document[key], bool)
            for key in COUNT_KEYS
        )


def test_text_lines_say_would_delete_for_a_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    dbs.patch_now(monkeypatch, PART3_NOW)
    counts = _document(_prune(home, "--dry-run", "--json"))
    result = _prune(home, "--dry-run")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout.splitlines() == [
        f"tool events: would delete {counts['events_tool']}",
        f"api requests: would delete {counts['api_requests']}",
        f"other events: would delete {counts['events_other']}",
        f"batches: would delete {counts['batches']}",
        f"invocations: would delete {counts['invocations']}",
        "wal truncated: no",
    ]


def test_text_lines_say_deleted_for_a_real_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    before = _counts(home)
    dbs.patch_now(monkeypatch, PART3_NOW)
    counts = _document(_prune(home, "--dry-run", "--json"))
    result = _prune(home)
    assert result.exit_code == EXIT_OK, result.stderr
    lines = result.stdout.splitlines()
    assert lines[-1] in {"wal truncated: yes", "wal truncated: no"}
    assert lines[:-1] == [
        f"tool events: deleted {counts['events_tool']}",
        f"api requests: deleted {counts['api_requests']}",
        f"other events: deleted {counts['events_other']}",
        f"batches: deleted {counts['batches']}",
        f"invocations: deleted {counts['invocations']}",
    ]
    after = _counts(home)
    assert before["tel_event"] - after["tel_event"] == (
        counts["events_tool"] + counts["events_other"]
    )


# --- no database and failures ------------------------------------------------------------------


@pytest.mark.parametrize("args", [("--dry-run",), ()])
def test_no_database_exits_2_and_makes_nothing(tmp_path: Path, args: tuple[str, ...]) -> None:
    missing = tmp_path / "nowhere"
    result = _prune(missing, *args)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert "no telemetry database at" in result.stderr
    assert not missing.exists()


def test_a_state_folder_without_a_database_is_left_as_it_was(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    before = cs.tree(home)
    for args in (("--dry-run",), ()):
        assert _prune(home, *args).exit_code == EXIT_USAGE
    assert cs.tree(home) == before


def test_a_busy_database_exits_1_with_the_retry_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)

    def busy(*_args: Any, **_kwargs: Any) -> Any:
        raise StoreBusy("held by another writer")

    monkeypatch.setattr(cli_pipeline, "open_store", busy)
    result = _prune(home)
    assert result.exit_code == EXIT_RUNTIME
    assert result.stdout == ""
    assert result.stderr == "the database is busy: retry in a moment\n"


# --- T9: the sealed rows survive a prune and a full rollup -------------------------------------


def test_sealed_invocations_survive_a_prune_and_a_full_rollup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _rolled_home(tmp_path, monkeypatch)
    snapshot = dbs.invocations(home)
    assert len(snapshot) >= 2
    dbs.patch_now(monkeypatch, PART1_NOW)  # 24 days later: every T3 row is before the horizon
    assert _document(_prune(home, "--json"))["events_tool"] > 0
    full = cs.run("rollup", "--home", str(home), "--full")
    assert full.exit_code == EXIT_OK, full.stderr
    assert dbs.invocations(home) == snapshot
