"""S05 pipeline M1, unit U14: `drain_spool` over real spool files, a real store and real faults.

Every fault is real: a second connection holds `BEGIN IMMEDIATE` on a file database, the state
folder is made read-only, a spool entry is a real symlink, named pipe, folder, hard link or sparse
oversize file. The drain, the wrapper, the decoder and the store are never mocked; two small
subclasses of `TelemetryStore` only observe the ingest calls or make the second one fail. No
conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.telemetry.pipeline.otlp_fixtures import PSEUDONYM_KEY
from yakiire.core.clock import FixedClock
from yakiire.telemetry import spool
from yakiire.telemetry.drain import STATE_FILE_NAME, DrainSummary, drain_spool
from yakiire.telemetry.pipeline_types import DecodeResult, IngestSummary, StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store import TelemetryStore, open_store

NOW_MS = 1795687203000
STAMP = "2026-11-26T10:00:00.000Z"
DAY_ONE = "20260101.jsonl"
DAY_TWO = "20260102.jsonl"
DAY_THREE = "20260103.jsonl"
FAST_BUSY_MS = 50
EMITTER_CAP = 4096


def _zero(**fields: int) -> dict[str, int]:
    base = {
        "files": 0,
        "skipped_files": 0,
        "lines_read": 0,
        "accepted": 0,
        "duplicate": 0,
        "rejected": 0,
        "batches": 0,
        "pending_partial_bytes": 0,
    }
    return {**base, **fields}


EMPTY = DrainSummary(**_zero())


def envelope(n: int, session: str = "S3", **extra: object) -> dict[str, object]:
    """A hook envelope of the shipped emitter's shape with a ULID shaped, unique envelope id."""
    return {
        "schema": 1,
        "envelope_id": f"01HZX3K8Q1V5N7M2R4T6W{n:05d}",
        "emitted_at": STAMP,
        "agent": "claude-code",
        "event": "session.started",
        "session_id": session,
        "user_ref": "ur-3",
        "team": "team-a",
        "is_eval": False,
        **extra,
    }


def line_of(env: Mapping[str, object]) -> bytes:
    return json.dumps(env, separators=(",", ":")).encode("utf-8") + b"\n"


def good_lines(first: int, last: int, session: str = "S3") -> list[bytes]:
    return [line_of(envelope(n, session)) for n in range(first, last + 1)]


def sized_line(total: int) -> bytes:
    """A valid envelope line that is exactly `total` bytes long INCLUDING its newline."""
    base = len(line_of(envelope(1, pad="")))
    line = line_of(envelope(1, pad="p" * (total - base)))
    assert len(line) == total
    return line


def spool_write(spool_dir: Path, name: str, *chunks: bytes) -> Path:
    path = spool_dir / name
    path.write_bytes(b"".join(chunks))
    return path


def append(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


@pytest.fixture
def spool_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "spool"
    folder.mkdir(mode=0o700)
    return folder


@pytest.fixture
def state_path(tmp_path: Path) -> Path:
    return tmp_path / "state" / STATE_FILE_NAME


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "home" / "yakiire.db"


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    opened = open_store(db_path)
    opened.execute(f"PRAGMA busy_timeout={FAST_BUSY_MS}")
    try:
        yield opened
    finally:
        opened.close()


def new_store(conn: sqlite3.Connection) -> TelemetryStore:
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(NOW_MS))


class _Recording(TelemetryStore):
    """The real store that also remembers the sessions of each ingest call; can fail the Nth."""

    def __init__(self, conn: sqlite3.Connection, fail_on_call: int | None = None) -> None:
        super().__init__(conn, pseudonym_key=PSEUDONYM_KEY, clock=FixedClock(NOW_MS))
        self.sessions_per_call: list[list[str]] = []
        self._fail_on_call = fail_on_call

    def ingest(self, result: DecodeResult, *, channel: str) -> IngestSummary:
        self.sessions_per_call.append([rec.session_id for rec in result.records])
        if self._fail_on_call == len(self.sessions_per_call):
            raise StoreBusy("the telemetry database is busy")
        return super().ingest(result, channel=channel)


def drain(
    store: TelemetryStore, spool_dir: Path, state_path: Path, max_batch: int = 500
) -> DrainSummary:
    return drain_spool(
        spool_dir, state_path, store, clock=FixedClock(NOW_MS + 456), max_batch=max_batch
    )


def count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"])


def state_offsets(state_path: Path) -> dict[str, int]:
    document = json.loads(state_path.read_bytes())
    return {name: entry["offset"] for name, entry in document["files"].items()}


def reject_reasons(conn: sqlite3.Connection) -> dict[str, int]:
    totals: dict[str, int] = {}
    for row in conn.execute("SELECT reject_reasons_json FROM tel_batch"):
        for reason, number in json.loads(row["reject_reasons_json"] or "{}").items():
            totals[reason] = totals.get(reason, 0) + number
    return totals


@contextmanager
def held_lock(db_path: Path) -> Iterator[None]:
    holder = sqlite3.connect(db_path, timeout=0, isolation_level=None)
    try:
        holder.execute("BEGIN IMMEDIATE")
        yield
    finally:
        holder.close()  # closing a connection with an open transaction rolls it back


def test_second_drain_ingests_zero_new_lines(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 5))
    store = new_store(conn)
    first = drain(store, spool_dir, state_path)
    assert first == DrainSummary(
        files=1,
        skipped_files=0,
        lines_read=5,
        accepted=5,
        duplicate=0,
        rejected=0,
        batches=1,
        pending_partial_bytes=0,
    )
    second = drain(store, spool_dir, state_path)
    assert second == DrainSummary(**_zero(files=1))
    assert count(conn, "tel_event") == 5
    assert count(conn, "tel_batch") == 1
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}
    batch = conn.execute(
        "SELECT channel, records_total, records_accepted FROM tel_batch"
    ).fetchone()
    assert (batch["channel"], batch["records_total"], batch["records_accepted"]) == ("spool", 5, 5)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_a_crash_between_ingest_and_the_state_write_replays_harmlessly(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    store = new_store(conn)
    drain(store, spool_dir, state_path)
    before = state_path.read_bytes()
    append(path, b"".join(good_lines(3, 4)))
    state_path.parent.chmod(0o500)  # the batch commits, then the state write fails for real
    try:
        with pytest.raises(OSError):
            drain(store, spool_dir, state_path)
    finally:
        state_path.parent.chmod(0o700)
    assert count(conn, "tel_event") == 4  # the second batch committed
    assert state_path.read_bytes() == before  # but its offset did not move
    replay = drain(store, spool_dir, state_path)
    assert (replay.accepted, replay.duplicate, replay.lines_read) == (0, 2, 2)
    assert count(conn, "tel_event") == 4  # the replay added no row
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_a_store_busy_error_leaves_the_offset_untouched(
    conn: sqlite3.Connection, db_path: Path, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    store = new_store(conn)
    with held_lock(db_path), pytest.raises(StoreBusy):
        drain(store, spool_dir, state_path)
    assert not state_path.exists()  # nothing was ever committed, so no offset was written
    assert count(conn, "tel_event") == 0
    assert count(conn, "tel_batch") == 0
    assert drain(store, spool_dir, state_path).accepted == 2
    before = state_path.read_bytes()
    append(path, b"".join(good_lines(3, 4)))
    with held_lock(db_path), pytest.raises(StoreBusy):
        drain(store, spool_dir, state_path)
    assert state_path.read_bytes() == before
    again = drain(store, spool_dir, state_path)
    assert (again.accepted, again.duplicate) == (2, 0)
    assert count(conn, "tel_event") == 4


def test_partial_last_line_is_left_for_the_next_pass_and_consumed_once_completed(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    first_line, second_line = good_lines(1, 2)
    path = spool_write(spool_dir, DAY_ONE, first_line, second_line[:-10])
    store = new_store(conn)
    partial = drain(store, spool_dir, state_path)
    assert (partial.lines_read, partial.accepted, partial.rejected) == (1, 1, 0)
    assert partial.pending_partial_bytes == len(second_line) - 10
    assert state_offsets(state_path) == {DAY_ONE: len(first_line)}
    append(path, second_line[-10:])
    completed = drain(store, spool_dir, state_path)
    assert (completed.lines_read, completed.accepted, completed.pending_partial_bytes) == (1, 1, 0)
    assert drain(store, spool_dir, state_path) == DrainSummary(**_zero(files=1))
    assert count(conn, "tel_event") == 2
    assert reject_reasons(conn) == {}


def test_partial_over_long_last_line_stays_pending_and_is_rejected_once_when_its_newline_arrives(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    (good,) = good_lines(1, 1)
    path = spool_write(spool_dir, DAY_ONE, good, b"x" * 5000)
    store = new_store(conn)
    pending = drain(store, spool_dir, state_path)
    assert (pending.lines_read, pending.accepted, pending.rejected) == (1, 1, 0)
    assert pending.pending_partial_bytes == 5000
    assert state_offsets(state_path) == {DAY_ONE: len(good)}
    append(path, b"\n")
    done = drain(store, spool_dir, state_path)
    assert (done.lines_read, done.accepted, done.rejected) == (1, 0, 1)
    assert done.pending_partial_bytes == 0
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}
    assert drain(store, spool_dir, state_path) == DrainSummary(**_zero(files=1))
    assert reject_reasons(conn) == {"line_too_long": 1}


def test_a_last_line_of_exactly_the_cap_without_its_newline_stays_pending(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    spool_write(spool_dir, DAY_ONE, b"y" * EMITTER_CAP)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.lines_read, summary.rejected, summary.batches) == (0, 0, 0)
    assert summary.pending_partial_bytes == EMITTER_CAP
    assert not state_path.exists()


def test_a_file_smaller_than_its_offset_restarts_and_counts_stay_exact(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 4))
    store = new_store(conn)
    assert drain(store, spool_dir, state_path).accepted == 4
    replacement = spool_write(spool_dir, DAY_ONE, *good_lines(5, 5))
    assert replacement.stat().st_size < state_offsets(state_path)[DAY_ONE]
    restarted = drain(store, spool_dir, state_path)
    assert (restarted.lines_read, restarted.accepted, restarted.duplicate) == (1, 1, 0)
    assert count(conn, "tel_event") == 5
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_the_reset_of_a_shrunk_file_is_written_even_when_it_holds_no_complete_line(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    spool_write(spool_dir, DAY_ONE, *good_lines(1, 3))
    store = new_store(conn)
    drain(store, spool_dir, state_path)
    assert state_offsets(state_path)[DAY_ONE] > 0
    spool_write(spool_dir, DAY_ONE, b"{partial")
    summary = drain(store, spool_dir, state_path)
    assert (summary.lines_read, summary.pending_partial_bytes) == (0, len(b"{partial"))
    assert state_offsets(state_path) == {DAY_ONE: 0}


def test_invalid_json_wrong_types_and_5000_byte_lines_count_as_rejected_and_the_batch_moves_on(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    first, last = good_lines(1, 2)
    spool_write(
        spool_dir,
        DAY_ONE,
        first,
        b"{not json\n",
        b"[1,2,3]\n",
        b"x" * 5000 + b"\n",
        b"\xff\xfe\n",
        b"\n",
        last,
    )
    summary = drain(new_store(conn), spool_dir, state_path)
    assert summary == DrainSummary(
        files=1,
        skipped_files=0,
        lines_read=7,
        accepted=2,
        duplicate=0,
        rejected=5,
        batches=1,
        pending_partial_bytes=0,
    )
    assert reject_reasons(conn) == {"bad_line": 4, "line_too_long": 1}
    assert count(conn, "tel_event") == 2


def _without(env: dict[str, object], key: str) -> dict[str, object]:
    return {name: value for name, value in env.items() if name != key}


BAD_ENVELOPES: dict[str, dict[str, object]] = {
    "schema-2": envelope(9, schema=2),
    "schema-true": envelope(9, schema=True),
    "schema-float": envelope(9, schema=1.0),
    "schema-text": envelope(9, schema="1"),
    "no-envelope-id": _without(envelope(9), "envelope_id"),
    "empty-envelope-id": envelope(9, envelope_id=""),
    "long-envelope-id": envelope(9, envelope_id="e" * 129),
    "envelope-id-number": envelope(9, envelope_id=7),
    "no-event": _without(envelope(9), "event"),
    "empty-event": envelope(9, event=""),
    "no-session": _without(envelope(9), "session_id"),
    "session-number": envelope(9, session_id=5),
    "no-emitted-at": _without(envelope(9), "emitted_at"),
    "emitted-at-text": envelope(9, emitted_at="yesterday"),
    "emitted-at-before-1970": envelope(9, emitted_at="1969-12-31T23:59:59.000Z"),
}


@pytest.mark.parametrize("name", sorted(BAD_ENVELOPES))
def test_an_invalid_envelope_is_a_bad_envelope_and_its_neighbours_are_ingested(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path, name: str
) -> None:
    first, last = good_lines(1, 2)
    spool_write(spool_dir, DAY_ONE, first, line_of(BAD_ENVELOPES[name]), last)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.lines_read, summary.accepted, summary.rejected) == (3, 2, 1)
    assert reject_reasons(conn) == {"bad_envelope": 1}


def test_a_number_that_is_not_finite_is_a_bad_envelope_not_a_failed_batch(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    first, last = good_lines(1, 2)
    infinite = line_of(envelope(9, weight=0.5)).replace(b"0.5", b"1e999")
    not_a_number = line_of(envelope(8, weight=0.5)).replace(b"0.5", b"NaN")
    spool_write(spool_dir, DAY_ONE, first, infinite, not_a_number, last)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.lines_read, summary.accepted, summary.rejected) == (4, 2, 2)
    assert reject_reasons(conn) == {"bad_envelope": 2}


@pytest.mark.parametrize(
    ("total", "accepted", "rejected"),
    [(EMITTER_CAP - 1, 1, 0), (EMITTER_CAP, 1, 0), (EMITTER_CAP + 1, 0, 1)],
)
def test_line_length_boundary_4095_4096_4097_bytes_including_the_newline(
    conn: sqlite3.Connection,
    spool_dir: Path,
    state_path: Path,
    total: int,
    accepted: int,
    rejected: int,
) -> None:
    (tail,) = good_lines(2, 2)
    spool_write(spool_dir, DAY_ONE, sized_line(total), tail)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.lines_read, summary.accepted, summary.rejected) == (
        2,
        accepted + 1,
        rejected,
    )
    assert reject_reasons(conn) == ({"line_too_long": 1} if rejected else {})


def test_bad_lines_only_batch_still_writes_a_batch_row(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, b"{nope\n", b"[1]\n")
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.lines_read, summary.accepted, summary.rejected, summary.batches) == (2, 0, 2, 1)
    assert count(conn, "tel_event") == 0
    row = conn.execute(
        "SELECT channel, records_total, records_accepted, records_rejected, reject_reasons_json"
        " FROM tel_batch"
    ).fetchone()
    assert (row["channel"], row["records_total"], row["records_accepted"]) == ("spool", 2, 0)
    assert row["records_rejected"] == 2
    assert json.loads(row["reject_reasons_json"]) == {"bad_line": 2}
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_batches_split_at_max_batch_and_the_state_follows_each_batch(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    lines = good_lines(1, 5)
    path = spool_write(spool_dir, DAY_ONE, *lines)
    whole = drain(new_store(conn), spool_dir, state_path, max_batch=2)
    assert (whole.batches, whole.lines_read, whole.accepted) == (3, 5, 5)
    sizes = [row["records_total"] for row in conn.execute("SELECT records_total FROM tel_batch")]
    assert sorted(sizes) == [1, 2, 2]
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_the_offset_after_a_failed_second_batch_is_the_end_of_the_first_batch(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    lines = good_lines(1, 5)
    path = spool_write(spool_dir, DAY_ONE, *lines)
    failing = _Recording(conn, fail_on_call=2)
    with pytest.raises(StoreBusy):
        drain(failing, spool_dir, state_path, max_batch=2)
    assert state_offsets(state_path) == {DAY_ONE: len(lines[0]) + len(lines[1])}
    assert count(conn, "tel_event") == 2
    rest = drain(new_store(conn), spool_dir, state_path, max_batch=2)
    assert (rest.lines_read, rest.accepted, rest.duplicate) == (3, 3, 0)
    assert count(conn, "tel_event") == 5
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_symlink_pipe_directory_hardlinked_and_oversize_files_are_skipped_and_counted(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path, tmp_path: Path
) -> None:
    good_path = spool_write(spool_dir, "20260106.jsonl", *good_lines(1, 2))
    outside = tmp_path / "outside.jsonl"
    outside.write_bytes(b"".join(good_lines(10, 11)))
    (spool_dir / DAY_ONE).symlink_to(outside)
    os.mkfifo(spool_dir / DAY_TWO)
    (spool_dir / DAY_THREE).mkdir()
    os.link(outside, spool_dir / "20260104.jsonl")
    with (spool_dir / "20260105.jsonl").open("wb") as sparse:
        sparse.truncate(spool.SPOOL_ACTIVE_CAP + 1)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert (summary.files, summary.skipped_files) == (1, 5)
    assert (summary.lines_read, summary.accepted) == (2, 2)
    assert count(conn, "tel_event") == 2  # nothing came from the outside file
    assert state_offsets(state_path) == {"20260106.jsonl": good_path.stat().st_size}
    assert (spool_dir / DAY_ONE).is_symlink()
    assert (spool_dir / DAY_THREE).is_dir()


def test_rejected_folder_and_other_names_are_ignored_and_the_folder_is_not_created(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    store = new_store(conn)
    spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    spool_write(spool_dir, "notes.txt", *good_lines(20, 21))
    spool_write(spool_dir, "20260101.jsonl.tmp", *good_lines(22, 23))
    spool_write(spool_dir, "emitter-errors.log", *good_lines(24, 25))
    assert not (spool_dir / "rejected").exists()
    first = drain(store, spool_dir, state_path)
    assert (first.files, first.skipped_files, first.accepted) == (1, 0, 2)
    assert not (spool_dir / "rejected").exists()  # the drain never creates it
    rejected = spool_dir / "rejected"
    rejected.mkdir()
    kept = rejected / DAY_TWO
    kept.write_bytes(b"".join(good_lines(30, 31)))
    mtime = kept.stat().st_mtime_ns
    second = drain(store, spool_dir, state_path)
    assert (second.files, second.skipped_files, second.accepted) == (1, 0, 0)
    assert count(conn, "tel_event") == 2
    assert sorted(entry.name for entry in rejected.iterdir()) == [DAY_TWO]
    assert (kept.read_bytes(), kept.stat().st_mtime_ns) == (b"".join(good_lines(30, 31)), mtime)


def _snapshot(folder: Path) -> dict[str, tuple[bool, bytes | None, int, int, int]]:
    snapshot: dict[str, tuple[bool, bytes | None, int, int, int]] = {}
    for entry in sorted(folder.rglob("*")):
        info = entry.lstat()
        data = entry.read_bytes() if entry.is_file() and not entry.is_symlink() else None
        snapshot[str(entry.relative_to(folder))] = (
            entry.is_dir(),
            data,
            info.st_mode,
            info.st_mtime_ns,
            info.st_size,
        )
    return snapshot


def test_spool_bytes_are_identical_before_and_after_and_nothing_is_created_in_the_spool_dir(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    first, second, third = good_lines(1, 3)
    spool_write(
        spool_dir,
        DAY_ONE,
        first,
        b"garbage\n",
        b"z" * 6000 + b"\n",
        second,
        third[:-5],
    )
    spool_write(spool_dir, DAY_TWO, *good_lines(10, 12))
    before = _snapshot(spool_dir)
    store = new_store(conn)
    summary = drain(store, spool_dir, state_path)
    assert summary.accepted == 5
    assert summary.pending_partial_bytes == len(third) - 5
    drain(store, spool_dir, state_path)
    assert _snapshot(spool_dir) == before
    assert sorted(entry.name for entry in spool_dir.iterdir()) == [DAY_ONE, DAY_TWO]


def test_state_file_is_0600_atomic_and_its_folder_is_created_0700(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 3))
    assert not state_path.parent.exists()
    drain(new_store(conn), spool_dir, state_path)
    assert state_path.stat().st_mode & 0o777 == 0o600
    assert state_path.parent.stat().st_mode & 0o777 == 0o700
    assert [entry.name for entry in state_path.parent.iterdir()] == [STATE_FILE_NAME]
    assert json.loads(state_path.read_bytes()) == {
        "schema": 1,
        "files": {DAY_ONE: {"offset": path.stat().st_size}},
    }


CORRUPT_STATES: dict[str, bytes] = {
    "empty": b"",
    "not-json": b"{not json",
    "array": b"[]",
    "wrong-schema": b'{"schema":2,"files":{"20260101.jsonl":{"offset":9999}}}',
    "no-files": b'{"schema":1}',
    "files-not-a-mapping": b'{"schema":1,"files":[1]}',
    "negative-offset": b'{"schema":1,"files":{"20260101.jsonl":{"offset":-5}}}',
    "bool-offset": b'{"schema":1,"files":{"20260101.jsonl":{"offset":true}}}',
    "text-offset": b'{"schema":1,"files":{"20260101.jsonl":{"offset":"9"}}}',
    "entry-not-a-mapping": b'{"schema":1,"files":{"20260101.jsonl":7}}',
    "deeply-nested": b"[" * 100_000,
}


@pytest.mark.parametrize("name", sorted(CORRUPT_STATES))
def test_a_corrupt_state_means_offset_0_and_dedupe_keeps_the_counts_exact(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path, name: str
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 3))
    store = new_store(conn)
    assert drain(store, spool_dir, state_path).accepted == 3
    state_path.write_bytes(CORRUPT_STATES[name])
    replay = drain(store, spool_dir, state_path)
    assert (replay.lines_read, replay.accepted, replay.duplicate) == (3, 0, 3)
    assert count(conn, "tel_event") == 3
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_the_state_keeps_only_the_files_that_are_still_in_the_spool(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    path = spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    state_path.parent.mkdir()
    gone = json.dumps({"schema": 1, "files": {"20250101.jsonl": {"offset": 99}}})
    state_path.write_text(gone)
    drain(new_store(conn), spool_dir, state_path)
    assert state_offsets(state_path) == {DAY_ONE: path.stat().st_size}


def test_flush_state_file_is_never_touched(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    state_path.parent.mkdir()
    flush_state = state_path.parent / "flush-state.json"
    flush_state.write_bytes(b'{"schema":1,"files":{"20260101.jsonl":{"offset":1}}}')
    before = (flush_state.read_bytes(), flush_state.stat().st_mtime_ns)
    summary = drain(new_store(conn), spool_dir, state_path)
    assert summary.accepted == 2  # the offset 1 of the flush client was not used
    assert (flush_state.read_bytes(), flush_state.stat().st_mtime_ns) == before
    assert sorted(entry.name for entry in state_path.parent.iterdir()) == [
        STATE_FILE_NAME,
        "flush-state.json",
    ]


def test_files_drain_in_name_order(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    spool_write(spool_dir, DAY_THREE, *good_lines(1, 1, "S-3"))
    spool_write(spool_dir, DAY_ONE, *good_lines(2, 2, "S-1"))
    spool_write(spool_dir, DAY_TWO, *good_lines(3, 3, "S-2"))
    store = _Recording(conn)
    summary = drain(store, spool_dir, state_path)
    assert (summary.files, summary.batches, summary.accepted) == (3, 3, 3)
    assert store.sessions_per_call == [["S-1"], ["S-2"], ["S-3"]]
    assert state_offsets(state_path) == {
        name: (spool_dir / name).stat().st_size for name in (DAY_ONE, DAY_TWO, DAY_THREE)
    }


def test_raw_user_ids_reach_the_store_only_as_pseudonyms_and_the_eval_flag(
    conn: sqlite3.Connection, db_path: Path, spool_dir: Path, state_path: Path
) -> None:
    raw = "ur-drain-canary-7731"
    spool_write(spool_dir, DAY_ONE, line_of(envelope(1, user_ref=raw, is_eval=True)))
    assert drain(new_store(conn), spool_dir, state_path).accepted == 1
    conn.commit()
    row = conn.execute("SELECT user_key, is_eval FROM tel_session").fetchone()
    assert row["user_key"] == pseudonymize(raw, PSEUDONYM_KEY)
    assert row["is_eval"] == 1
    for suffix in ("", "-wal", "-shm"):
        file = Path(f"{db_path}{suffix}")
        if file.exists():
            assert raw.encode() not in file.read_bytes()


def test_a_missing_spool_folder_is_an_empty_drain(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path
) -> None:
    summary = drain(new_store(conn), spool_dir / "absent", state_path)
    assert summary == EMPTY
    assert not state_path.exists()
    assert count(conn, "tel_batch") == 0


@pytest.mark.parametrize("max_batch", [0, -1])
def test_a_max_batch_below_one_is_refused_before_anything_is_read(
    conn: sqlite3.Connection, spool_dir: Path, state_path: Path, max_batch: int
) -> None:
    spool_write(spool_dir, DAY_ONE, *good_lines(1, 2))
    with pytest.raises(ValueError, match="max_batch"):
        drain(new_store(conn), spool_dir, state_path, max_batch=max_batch)
    assert count(conn, "tel_event") == 0
    assert not state_path.exists()
