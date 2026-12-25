"""S05 pipeline M3, unit U9a: `ingest`, the replay of one OTLP/JSON file and the drain of the spool.

The command runs through the unregistered `pipeline_app` against the real decoder, the real store
and the real drain, on a temporary state folder; sockets are forbidden. The counts a test expects
are read from the command's own `--json` document of an earlier run or from the database rows, so
no number is special-cased on the input.
"""

from __future__ import annotations

import gzip
import json
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import SENTINEL, t2_body
from yakiire.core.config import db_path
from yakiire.telemetry.pseudonym import KEY_BYTES, KEY_FILE_NAME, pseudonymize

EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
LONG_RESOURCE_ID: Final[str] = "ur-ingest-canary-3b7f20c1"
LONG_RECORD_ID: Final[str] = "u-ingest-canary-84d1e6a9"
MS_PER_SECOND: Final[int] = 1000
# The clock of the scenario is noon UTC of a fixed day, not the wall clock: the scenario reaches up
# to 100 minutes back and the spool files are named by UTC date, so near midnight a wall clock would
# split the spool over two files.
NOON_UTC_MS: Final[int] = int(datetime(2026, 12, 22, 12, 0, tzinfo=UTC).timestamp()) * MS_PER_SECOND
REPLAY_KEYS: Final[frozenset[str]] = frozenset(
    {"schema", "mode", "records_total", "accepted", "duplicate", "rejected"}
)
SPOOL_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema",
        "mode",
        "files",
        "skipped_files",
        "lines_read",
        "accepted",
        "duplicate",
        "rejected",
        "batches",
        "pending_partial_bytes",
    }
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


# --- helpers -----------------------------------------------------------------------------------


def _t2_bytes(**ids: str) -> bytes:
    return json.dumps(t2_body(**ids)).encode()


def _write(root: Path, name: str, data: bytes) -> Path:
    path = root / name
    path.write_bytes(data)
    return path


def _ingest(home: Path, *args: str) -> Any:
    return cs.run("ingest", "--home", str(home), *args)


def _json(home: Path, *args: str) -> dict[str, Any]:
    result = _ingest(home, *args, "--json")
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert isinstance(document, dict)
    return document


def _row_counts(home: Path) -> dict[str, int]:
    """The row count of every `tel_*` table; empty when there is no database."""
    db = db_path(home)
    if not db.exists():
        return {}
    conn = sqlite3.connect(db)
    try:
        names = [
            name
            for (name,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'tel!_%' "
                "ESCAPE '!' ORDER BY name"
            )
        ]
        return {
            name: int(conn.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0])
            for name in names
        }
    finally:
        conn.close()


def _key_file(home: Path) -> Path:
    return home / "telemetry" / KEY_FILE_NAME


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _spooled_home(root: Path) -> tuple[Path, int]:
    home = support.make_home(root)
    emitted = support.write_scenario(home, support.FixedClock(NOON_UTC_MS))
    return home, emitted


# --- replay ------------------------------------------------------------------------------------


def test_replay_counts_the_first_time_and_dedupes_the_second(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    body = _write(tmp_path, "t2.json", _t2_bytes())
    first = _json(home, str(body))
    rows = _row_counts(home)
    assert first["mode"] == "replay"
    assert first["accepted"] > 0
    assert first["duplicate"] == 0
    assert first["records_total"] >= first["accepted"] + first["duplicate"] + first["rejected"]
    assert rows["tel_batch"] == 1

    again = _ingest(home, str(body))
    assert again.exit_code == EXIT_OK, again.stderr
    assert again.stderr == ""
    assert again.stdout == (
        f"ingested replay: records {first['records_total']}, accepted 0, "
        f"duplicate {first['accepted']}, rejected {first['rejected']}\n"
    )
    after = _row_counts(home)
    assert {name: after[name] for name in after if name != "tel_batch"} == {
        name: rows[name] for name in rows if name != "tel_batch"
    }


def test_the_text_line_matches_the_json_document_of_the_same_run(tmp_path: Path) -> None:
    body = _write(tmp_path, "t2.json", _t2_bytes())
    document = _json(tmp_path / "one", str(body))
    text = _ingest(tmp_path / "two", str(body))
    assert text.exit_code == EXIT_OK, text.stderr
    assert text.stdout == (
        f"ingested replay: records {document['records_total']}, accepted {document['accepted']}, "
        f"duplicate {document['duplicate']}, rejected {document['rejected']}\n"
    )


def test_a_gzip_body_is_detected_by_its_magic_bytes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    plain = _json(tmp_path / "plain-home", str(_write(tmp_path, "a.json", _t2_bytes())))
    packed = _write(tmp_path, "b.json", gzip.compress(_t2_bytes()))
    document = _json(home, str(packed))
    assert {key: document[key] for key in ("accepted", "duplicate", "rejected")} == {
        key: plain[key] for key in ("accepted", "duplicate", "rejected")
    }
    assert document["accepted"] > 0


def test_a_missing_file_is_a_usage_error_and_creates_nothing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    result = _ingest(home, str(tmp_path / "absent.json"))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr.startswith("no such file: ")
    assert "absent.json" in result.stderr
    assert not home.exists()


@pytest.mark.parametrize(
    "payload",
    [b"not json at all", b"{", b"[]", b"", b"\x1f\x8bnot really gzip"],
    ids=["garbage", "open-brace", "array", "empty", "bad-gzip"],
)
def test_an_undecodable_body_is_exit_1_with_nothing_stored(tmp_path: Path, payload: bytes) -> None:
    good = _write(tmp_path, "good.json", _t2_bytes())
    bad = _write(tmp_path, "bad.json", payload)

    fresh = tmp_path / "fresh"
    refused = _ingest(fresh, str(bad))
    assert refused.exit_code == EXIT_RUNTIME
    assert refused.stdout == ""
    assert refused.stderr.startswith(f"cannot ingest {bad}: ")
    assert not db_path(fresh).exists()
    assert not _key_file(fresh).exists()

    home = tmp_path / "populated"
    _json(home, str(good))
    before = _row_counts(home)
    again = _ingest(home, str(bad))
    assert again.exit_code == EXIT_RUNTIME
    assert again.stdout == ""
    assert _row_counts(home) == before


def test_a_symbolic_link_is_refused_with_exit_2(tmp_path: Path) -> None:
    target = _write(tmp_path, "real.json", _t2_bytes())
    link = tmp_path / "link.json"
    link.symlink_to(target)
    home = tmp_path / "home"
    result = _ingest(home, str(link))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr != ""
    assert _row_counts(home) == {}


# --- usage errors ------------------------------------------------------------------------------


def test_neither_file_nor_spool_and_both_are_exit_2(tmp_path: Path) -> None:
    home = tmp_path / "home"
    body = _write(tmp_path, "t2.json", _t2_bytes())
    for args in ((), (str(body), "--spool")):
        result = _ingest(home, *args)
        assert result.exit_code == EXIT_USAGE
        assert result.stdout == ""
        assert "give an OTLP/JSON FILE or --spool" in result.stderr
    assert not home.exists()


@pytest.mark.parametrize("bad_value", ["0", "-1"])
def test_max_batch_below_one_is_a_usage_error_not_a_traceback(
    tmp_path: Path, bad_value: str
) -> None:
    result = _ingest(tmp_path / "home", "--spool", "--max-batch", bad_value)
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert isinstance(result.exception, SystemExit)
    assert "Traceback" not in result.stderr


# --- spool -------------------------------------------------------------------------------------


def test_the_spool_drains_every_line_once_and_keeps_its_files(tmp_path: Path) -> None:
    home, emitted = _spooled_home(tmp_path)
    lines = support.spool_lines(home)
    files_before = support.spool_bytes(home)
    assert len(lines) == emitted

    first = _json(home, "--spool")
    assert first["mode"] == "spool"
    assert first["lines_read"] == emitted
    assert first["accepted"] > 0
    assert first["accepted"] + first["duplicate"] + first["rejected"] <= first["lines_read"]
    assert first["batches"] == 1
    assert support.spool_bytes(home) == files_before

    rows = _row_counts(home)
    second = _json(home, "--spool")
    assert second["lines_read"] == 0
    assert second["accepted"] == 0
    assert second["batches"] == 0
    assert support.spool_bytes(home) == files_before
    assert _row_counts(home) == rows


def test_max_batch_splits_the_drain_into_batches(tmp_path: Path) -> None:
    home, emitted = _spooled_home(tmp_path)
    document = _json(home, "--spool", "--max-batch", "1")
    assert document["lines_read"] == emitted
    assert document["batches"] == emitted


def test_the_spool_text_line_names_every_counter(tmp_path: Path) -> None:
    home, _emitted = _spooled_home(tmp_path)
    document = _json(
        tmp_path / "other-home", "--spool", "--spool-dir", str(home / "telemetry/spool")
    )
    result = _ingest(home, "--spool")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == (
        f"drained spool: files {document['files']}, lines {document['lines_read']}, "
        f"accepted {document['accepted']}, duplicate {document['duplicate']}, "
        f"rejected {document['rejected']}, "
        f"pending partial bytes {document['pending_partial_bytes']}\n"
    )


def test_a_missing_spool_folder_drains_nothing_with_exit_0(tmp_path: Path) -> None:
    home = tmp_path / "home"
    result = _ingest(home, "--spool")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == (
        "drained spool: files 0, lines 0, accepted 0, duplicate 0, rejected 0, "
        "pending partial bytes 0\n"
    )
    document = _json(home, "--spool", "--spool-dir", str(tmp_path / "nowhere"))
    assert document["files"] == 0
    assert document["lines_read"] == 0


# --- the pseudonym key -------------------------------------------------------------------------


def test_the_key_is_made_by_the_first_ingest_and_not_by_init(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    assert not _key_file(home).exists()
    body = _write(tmp_path, "t2.json", _t2_bytes())
    assert _ingest(home, str(body)).exit_code == EXIT_OK
    key = _key_file(home)
    assert _mode(key) == 0o600
    assert _mode(home / "telemetry") == 0o700
    assert len(key.read_bytes()) == KEY_BYTES
    first = key.read_bytes()
    assert _ingest(home, str(body)).exit_code == EXIT_OK
    assert key.read_bytes() == first


def test_a_spool_drain_also_makes_the_key(tmp_path: Path) -> None:
    home = support.make_home(tmp_path)
    assert not _key_file(home).exists()
    assert _ingest(home, "--spool").exit_code == EXIT_OK
    assert _mode(_key_file(home)) == 0o600


# --- --json ------------------------------------------------------------------------------------


def test_the_json_documents_have_a_fixed_shape(tmp_path: Path) -> None:
    body = _write(tmp_path, "t2.json", _t2_bytes())
    replay = _json(tmp_path / "a", str(body))
    assert set(replay) == REPLAY_KEYS
    assert replay["schema"] == 1
    assert all(isinstance(value, int) for key, value in replay.items() if key != "mode")
    home, _emitted = _spooled_home(tmp_path)
    spool = _json(home, "--spool")
    assert set(spool) == SPOOL_KEYS
    assert spool["schema"] == 1
    assert all(isinstance(value, int) for key, value in spool.items() if key != "mode")


def test_json_is_a_flag_that_takes_no_value(tmp_path: Path) -> None:
    body = _write(tmp_path, "t2.json", _t2_bytes())
    result = cs.run("ingest", "--home", str(tmp_path / "home"), "--json", str(body))
    assert result.exit_code == EXIT_OK, result.stderr
    assert json.loads(result.stdout)["mode"] == "replay"


# --- the privacy canary ------------------------------------------------------------------------


def test_no_prompt_text_and_no_raw_user_id_reaches_the_database_or_the_output(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    ids = {"resource_user_id": LONG_RESOURCE_ID, "record_user_id": LONG_RECORD_ID}
    body = _write(tmp_path, "t2.json", _t2_bytes(**ids))
    needles = [SENTINEL.encode(), LONG_RESOURCE_ID.encode(), LONG_RECORD_ID.encode()]

    for args in ((), ("--json",)):
        result = _ingest(home, str(body), *args)
        assert result.exit_code == EXIT_OK, result.stderr
        for needle in needles:
            assert needle.decode() not in result.stdout + result.stderr

    assert db_path(home).exists()
    assert scan_tree(home, needles) == []

    key = _key_file(home).read_bytes()
    pseudonyms = [pseudonymize(raw, key).encode() for raw in (LONG_RESOURCE_ID, LONG_RECORD_ID)]
    holders = scan_tree(home, pseudonyms)
    assert db_path(home) in holders, "the pseudonym must be in the database (anti-vacuity)"


def test_a_spool_drain_keeps_the_raw_user_reference_out_of_the_database(tmp_path: Path) -> None:
    home, _emitted = _spooled_home(tmp_path)
    assert _ingest(home, "--spool").exit_code == EXIT_OK
    db = db_path(home)
    files = [db, Path(f"{db}-wal"), Path(f"{db}-shm")]
    data = b"".join(path.read_bytes() for path in files if path.exists())
    assert data
    for raw in (support.USER_ONE, support.USER_TWO):
        assert raw.encode() not in data
