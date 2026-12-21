"""S05 pipeline M1, unit U13: the privacy canary over the database files and their modes.

The T2 body (the sentinel in `prompt` and `prompt_text`, the raw ids `ur-1` and `u-9`) and a hook
scope envelope of user `ur-1` are ingested through the real decoder and the real store into a file
database. Then every file of the telemetry directory is scanned byte by byte: neither the sentinel
nor a raw id may occur, in the database file, in its `-wal` and in its `-shm`, with the WAL still
unchecked (autocheckpoint off, so the WAL holds the writes) and again after
`wal_checkpoint(TRUNCATE)`. A second run uses unique long raw ids so a coincidence in the database
text cannot hide behind a short needle. The pseudonyms must be found (anti-vacuity). The key file
itself is left out of the absence scan: it is 32 random bytes, a three byte needle can occur in it
by chance, and it never holds an id by construction; its mode is checked with the database files.

No conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import json
import sqlite3
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import SENTINEL, USER_REF, t2_body
from yakiire.core.clock import FixedClock
from yakiire.telemetry import otlp
from yakiire.telemetry.otlp_wrap import wrap_envelopes
from yakiire.telemetry.pipeline_types import DecodeResult
from yakiire.telemetry.pseudonym import KEY_FILE_NAME, load_or_create_key, pseudonymize
from yakiire.telemetry.store import TelemetryStore, open_store

JSON_TYPE = "application/json"
NOW_MS = 1795687203000
RECEIVE_MS = 1795687203456
SHORT_RECORD_ID = "u-9"
LONG_RESOURCE_ID = "ur-canary-5c1e0a"
LONG_RECORD_ID = "u-canary-9a07d3"
HOOK_SESSION = "S3"
DB_NAME = "yakiire.db"
FILE_MODE = 0o600


@dataclass(frozen=True)
class Run:
    """One ingested telemetry directory, the connection still open."""

    root: Path
    db: Path
    conn: sqlite3.Connection
    key: bytes
    raw_ids: tuple[str, ...]

    @property
    def wal(self) -> Path:
        return Path(f"{self.db}-wal")

    @property
    def shm(self) -> Path:
        return Path(f"{self.db}-shm")

    @property
    def needles(self) -> list[bytes]:
        return [SENTINEL.encode(), *(raw.encode() for raw in self.raw_ids)]

    def pseudonym(self, raw: str) -> bytes:
        return pseudonymize(raw, self.key).encode()


def decode(body: Mapping[str, object]) -> DecodeResult:
    raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
    return otlp.decode_logs(raw, JSON_TYPE, None, receive_ms=RECEIVE_MS)


def hook_envelope(user_ref: str) -> dict[str, object]:
    """A hook envelope of user `user_ref` that also carries the sentinel in two content fields."""
    return {
        "schema": 1,
        "envelope_id": "01HZX3K8Q1V5N7M2R4T6W8Y0AC1",
        "emitted_at": "2026-11-26T10:00:03.000Z",
        "agent": "claude-code",
        "event": "session.started",
        "session_id": HOOK_SESSION,
        "user_ref": user_ref,
        "team": "team-a",
        "is_eval": False,
        "prompt": SENTINEL,
        "prompt_text": SENTINEL,
    }


def start(root: Path, resource_user: str, record_user: str) -> Iterator[Run]:
    """Ingest the T2 body and a hook envelope with the WAL left unchecked; close at the end."""
    key = load_or_create_key(root)
    db = root / DB_NAME
    conn = open_store(db)
    try:
        conn.execute("PRAGMA wal_autocheckpoint=0")
        store = TelemetryStore(conn, pseudonym_key=key, clock=FixedClock(NOW_MS))
        body = t2_body(resource_user_id=resource_user, record_user_id=record_user)
        store.ingest(decode(body), channel="otlp-logs")
        hook = otlp.decode_logs(
            wrap_envelopes([hook_envelope(resource_user)]), JSON_TYPE, None, receive_ms=RECEIVE_MS
        )
        store.ingest(hook, channel="spool")
        yield Run(root, db, conn, key, (resource_user, record_user))
    finally:
        conn.close()


@pytest.fixture
def short_run(tmp_path: Path) -> Iterator[Run]:
    yield from start(tmp_path / "telemetry", USER_REF, SHORT_RECORD_ID)


@pytest.fixture
def long_run(tmp_path: Path) -> Iterator[Run]:
    yield from start(tmp_path / "telemetry", LONG_RESOURCE_ID, LONG_RECORD_ID)


def leaks(run: Run) -> list[Path]:
    """The files with a sentinel or a raw id in them (the random key file is not scanned)."""
    return [path for path in scan_tree(run.root, run.needles) if path.name != KEY_FILE_NAME]


def truncate_wal(run: Run) -> None:
    busy = run.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
    assert busy == 0


def test_sentinel_and_raw_ids_are_absent_from_db_wal_and_shm_with_an_unchecked_wal(
    short_run: Run,
) -> None:
    for path in (short_run.db, short_run.wal, short_run.shm):
        assert path.is_file()
    assert (
        short_run.wal.stat().st_size > 0
    )  # the WAL really holds the writes: the scan is not empty
    assert leaks(short_run) == []


def test_same_after_wal_checkpoint_truncate(short_run: Run) -> None:
    truncate_wal(short_run)
    assert short_run.wal.stat().st_size == 0
    assert short_run.db.stat().st_size > 0
    assert leaks(short_run) == []


def test_the_hook_scope_envelope_user_ref_is_absent_too(short_run: Run) -> None:
    conn = short_run.conn
    hook_rows = conn.execute("SELECT attrs_json FROM tel_event WHERE source = 'hook'").fetchall()
    assert len(hook_rows) == 1  # the envelope was stored, so its absence below means something
    for row in hook_rows:
        assert USER_REF not in row["attrs_json"]
        assert SENTINEL not in row["attrs_json"]
    session = conn.execute(
        "SELECT user_key FROM tel_session WHERE session_id = ?", (HOOK_SESSION,)
    ).fetchone()
    assert session["user_key"] == pseudonymize(USER_REF, short_run.key)
    assert leaks(short_run) == []
    truncate_wal(short_run)
    assert leaks(short_run) == []


@pytest.mark.parametrize("checkpointed", [False, True], ids=["unchecked-wal", "after-truncate"])
def test_unique_long_ids_are_absent_as_well(long_run: Run, checkpointed: bool) -> None:
    if checkpointed:
        truncate_wal(long_run)
    assert long_run.needles[1:] == [LONG_RESOURCE_ID.encode(), LONG_RECORD_ID.encode()]
    assert leaks(long_run) == []


@pytest.mark.parametrize("checkpointed", [False, True], ids=["unchecked-wal", "after-truncate"])
@pytest.mark.parametrize("run_name", ["short_run", "long_run"])
def test_pseudonyms_are_present_so_the_scan_is_not_empty(
    request: pytest.FixtureRequest, run_name: str, checkpointed: bool
) -> None:
    run: Run = request.getfixturevalue(run_name)
    if checkpointed:
        truncate_wal(run)
    holder = run.db if checkpointed else run.wal  # where the written pages are in this WAL state
    for raw in run.raw_ids:
        assert holder in scan_tree(run.root, [run.pseudonym(raw)])


def test_db_wal_shm_and_key_are_0600(short_run: Run) -> None:
    for path in (short_run.db, short_run.wal, short_run.shm, short_run.root / KEY_FILE_NAME):
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == FILE_MODE, path.name
    truncate_wal(short_run)
    for path in (short_run.db, short_run.wal, short_run.shm):
        assert stat.S_IMODE(path.stat().st_mode) == FILE_MODE, path.name


def test_a_freshly_opened_store_is_0600_before_the_first_write(tmp_path: Path) -> None:
    root = tmp_path / "telemetry"
    load_or_create_key(root)
    conn = open_store(root / DB_NAME)
    try:
        for name in (DB_NAME, f"{DB_NAME}-wal", f"{DB_NAME}-shm", KEY_FILE_NAME):
            mode = stat.S_IMODE((root / name).stat().st_mode)
            assert mode == FILE_MODE, name
    finally:
        conn.close()


# --- the scanner itself: it must really see all three files and cross a chunk boundary ----------

NEEDLE = b"ur-canary-5c1e0a"
FILE_NAMES = (DB_NAME, f"{DB_NAME}-wal", f"{DB_NAME}-shm")


@pytest.mark.parametrize("planted_name", FILE_NAMES)
def test_scan_tree_finds_a_planted_needle_in_each_of_the_three_files(
    tmp_path: Path, planted_name: str
) -> None:
    for name in FILE_NAMES:
        (tmp_path / name).write_bytes(b"clean-bytes-" * 64)
    planted = tmp_path / planted_name
    planted.write_bytes(b"x" * 40 + NEEDLE + b"y" * 40)
    assert scan_tree(tmp_path, [NEEDLE]) == [planted]


@pytest.mark.parametrize("pad", [0, 1, 5, 7])
@pytest.mark.parametrize("chunk_size", [1, 3, 8, 16, 17])
def test_scan_tree_finds_a_planted_needle_across_a_chunk_boundary(
    tmp_path: Path, chunk_size: int, pad: int
) -> None:
    target = tmp_path / "blob"
    target.write_bytes(b"." * pad + NEEDLE + b"." * 11)
    assert scan_tree(tmp_path, [NEEDLE], chunk_size=chunk_size) == [target]


def test_scan_tree_does_not_invent_a_needle_from_bytes_that_only_look_alike(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(NEEDLE[:-1] + b"X" + NEEDLE[1:])
    (tmp_path / "b").write_bytes(NEEDLE[:8] + b"|" + NEEDLE[8:])
    assert scan_tree(tmp_path, [NEEDLE], chunk_size=4) == []


def test_scan_tree_reads_subdirectories_and_reports_a_file_once_sorted(tmp_path: Path) -> None:
    (tmp_path / "state").mkdir()
    (tmp_path / "logs").mkdir()
    in_state = tmp_path / "state" / "spool.jsonl"
    in_logs = tmp_path / "logs" / "run.log"
    in_state.write_bytes(b"one " + NEEDLE + b" two " + b"u-9")
    in_logs.write_bytes(b"u-9")
    (tmp_path / "clean").write_bytes(b"nothing here")
    assert scan_tree(tmp_path, [NEEDLE, b"u-9"]) == sorted([in_logs, in_state])


def test_scan_tree_does_not_follow_a_symbolic_link(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_bytes(NEEDLE)
    inside = tmp_path / "inside"
    inside.mkdir()
    (inside / "link").symlink_to(outside / "secret")
    (inside / "linked-dir").symlink_to(outside, target_is_directory=True)
    assert scan_tree(inside, [NEEDLE]) == []


@pytest.mark.parametrize("needles", [[], [b""], [NEEDLE, b""]])
def test_scan_tree_refuses_missing_or_empty_needles(tmp_path: Path, needles: list[bytes]) -> None:
    with pytest.raises(ValueError):
        scan_tree(tmp_path, needles)


def test_scan_tree_refuses_a_chunk_size_under_one(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        scan_tree(tmp_path, [NEEDLE], chunk_size=0)


def test_scan_tree_of_a_missing_directory_raises_instead_of_passing_vacuously(
    tmp_path: Path,
) -> None:
    with pytest.raises(FileNotFoundError):
        scan_tree(tmp_path / "nope", [NEEDLE])
