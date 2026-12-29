"""The telemetry store of the S05 pipeline (milestone M1): open the database, write one batch.

`open_store` opens `yakiire.db` with the modes and pragmas the telemetry data needs. A real path is
prepared in a fixed order: (1) the parent directory is created with mode 0700, (2) the database file
is pre-created with mode 0600 (`O_NOFOLLOW`, no truncation, `fchmod` so the umask cannot widen it),
(3) `core.db.open_db` applies the schema, (4) WAL, `synchronous=NORMAL`, `busy_timeout` and
`foreign_keys` are asserted again, (5) a SQLite older than 3.24 or without `json_extract` is a
`ConfigError` (exit 2), (6) the database and its `-wal` and `-shm` files are set to 0600.
A database that is busy or locked during steps (3) to (5) is `StoreBusy`.
`open_store_readonly` opens an existing database for reading and never creates one; one that
another program holds is `StoreBusy` there, not at the first query.

`TelemetryStore.ingest` writes one `DecodeResult` inside ONE `BEGIN IMMEDIATE` transaction, whatever
the number of records. The `tel_batch` row is inserted first and updated last with the counts of the
batch, so a failure anywhere rolls back every row, the batch row included. Per record, in body order
(contract rules 3 to 7): the writer privacy guard, the user pseudonyms, the event or API request
row, the session merge, and the alias reconcile (the stored user key is read before the session
upsert and the resolved key after it). `model_first` is refreshed for every touched session at the
end. Raw user ids live only in memory: they are turned into pseudonyms before any SQL runs.

`record_install_event` and `record_skill_version` (module `store_feeds`) write one install event or
one skill version each, in their own `BEGIN IMMEDIATE` transaction with the same busy mapping as
`ingest`; both return False for a row that is already there. The install event takes the raw
`user_ref` and stores its pseudonym, so the stored `user_key` joins `tel_session.user_key`.

PROPOSALS (spec silent): the unknown event names are capped again here (`cap_unknown`) although the
decoder caps them; a `session.ended` record sets `ended_at` to its own `ts` and `end_reason` to its
`reason` attribute when that is text; `ingest` re-raises every failure after the rollback, and a
busy or locked database (SQLite result code 5 or 6, or the words "database is locked" or "database
is busy") becomes `StoreBusy` with `retry_after` 2, chained to the SQLite error (U12b).

No network, no process start, no log output: an error text names an event or an attribute key at
most, never a value.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final, TypeVar

from yakiire.core.clock import Clock, format_utc_ms
from yakiire.core.db import BUSY_TIMEOUT_MS, MEMORY, open_db
from yakiire.core.errors import ConfigError
from yakiire.core.ids import UlidGenerator
from yakiire.telemetry.pipeline_types import (
    CHANNELS,
    DecodeResult,
    IngestSummary,
    InstallEvent,
    LogRecord,
    SkillVersion,
    StoreBusy,
    cap_unknown,
)
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store_feeds import insert_install_event, insert_skill_version
from yakiire.telemetry.store_rows import assert_clean, insert_api_request, insert_event
from yakiire.telemetry.store_session import (
    link_user_aliases,
    read_session_user,
    refresh_model_first,
    upsert_session,
)

__all__ = [
    "TelemetryStore",
    "open_store",
    "open_store_readonly",
    "sqlite_version",
    "tighten_modes",
]

#: The oldest SQLite the upserts of the pipeline run on (`ON CONFLICT DO UPDATE` is 3.24).
MIN_SQLITE: Final[tuple[int, int, int]] = (3, 24, 0)
_DIR_MODE: Final[int] = 0o700
_FILE_MODE: Final[int] = 0o600
_SIDECARS: Final[tuple[str, ...]] = ("", "-wal", "-shm")
_API_REQUEST: Final[str] = "api_request"
_SESSION_ENDED: Final[str] = "session.ended"
_PRIMARY_CODE_MASK: Final[int] = (
    0xFF  # an extended result code keeps its primary code in the low byte
)
_BUSY_CODES: Final[frozenset[int]] = frozenset({sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED})
_T = TypeVar("_T")
_NO_TRUNCATE_FLAGS: Final[int] = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
_CHMOD_FLAGS: Final[int] = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def sqlite_version() -> tuple[int, int, int]:
    """The version of the SQLite library this process runs on, read from the stdlib each call."""
    info = sqlite3.sqlite_version_info
    return (info[0], info[1], info[2])


def open_store(path: Path | str) -> sqlite3.Connection:
    """Open (creating if needed) the telemetry database; see the module docstring for the order."""
    target = str(path)
    if target == MEMORY:
        return open_db(MEMORY)
    db_path = Path(target)
    _prepare_files(db_path)
    try:
        conn = _open_prepared(db_path)
    except sqlite3.OperationalError as exc:
        if _is_busy(exc):
            raise _store_busy() from exc
        raise
    tighten_modes(db_path)
    return conn


def _open_prepared(db_path: Path) -> sqlite3.Connection:
    """Open an existing 0600 database, apply the schema and assert the settings."""
    conn = open_db(db_path)
    try:
        _require_modern_sqlite(conn)
        _assert_pragmas(conn)
    except BaseException:
        conn.close()
        raise
    return conn


def _is_private_file(path: str) -> bool:
    """True for a regular 0600 file, which is then never opened here.

    Closing any descriptor of a file drops every POSIX lock this process holds on it, the
    locks of an open SQLite connection included. Another process then believes it is alone,
    deletes the `-wal` file, and what is written afterwards is lost.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == _FILE_MODE


def _prepare_files(db_path: Path) -> None:
    """Create the 0700 parent, then the 0600 database file, in that order, without truncating."""
    try:
        db_path.parent.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        if _is_private_file(str(db_path)):
            return
        fd = os.open(db_path, _NO_TRUNCATE_FLAGS, _FILE_MODE)
        try:
            os.fchmod(fd, _FILE_MODE)  # exactly 0600 even under umask 000
        finally:
            os.close(fd)
    except OSError as exc:
        raise ConfigError(
            f"cannot prepare the telemetry database {db_path}: {exc.strerror}"
        ) from exc


def _require_modern_sqlite(conn: sqlite3.Connection) -> None:
    version = sqlite_version()
    if version < MIN_SQLITE:
        found = ".".join(str(part) for part in version)
        needed = ".".join(str(part) for part in MIN_SQLITE[:2])
        raise ConfigError(f"SQLite {found} is too old for telemetry: version {needed} or newer")
    try:
        conn.execute("SELECT json_extract('{\"a\":1}', '$.a')").fetchone()
    except sqlite3.OperationalError as exc:
        raise ConfigError("this SQLite build has no JSON functions (json_extract)") from exc


def _assert_pragmas(conn: sqlite3.Connection) -> None:
    journal = conn.execute("PRAGMA journal_mode=WAL").fetchone()
    if journal is None or str(journal[0]).lower() != "wal":
        raise ConfigError("SQLite could not switch the telemetry database to WAL mode")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys=ON")


def tighten_modes(db_path: Path) -> None:
    """Set the database and its `-wal` and `-shm` files that exist to mode 0600."""
    for suffix in _SIDECARS:
        candidate = f"{db_path}{suffix}"
        if _is_private_file(candidate):
            continue
        try:
            fd = os.open(candidate, _CHMOD_FLAGS)
        except FileNotFoundError:
            continue  # a sidecar exists only while a connection keeps the WAL open
        try:
            os.fchmod(fd, _FILE_MODE)
        finally:
            os.close(fd)


class StoreBusyOnRead(StoreBusy, sqlite3.OperationalError):
    """`StoreBusy` met by a reader; still an SQLite error to a caller that reports any of them."""


def open_store_readonly(path: Path | str) -> sqlite3.Connection:
    """Open an existing database for reading only; a missing one is a `ConfigError`.

    The schema is never applied and nothing is created. `query_only` makes any write fail.
    """
    target = Path(path)
    if str(path) == MEMORY or not target.is_file():
        raise ConfigError(f"no telemetry database at {target}")
    conn = sqlite3.connect(f"{target.absolute().as_uri()}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA schema_version").fetchone()  # a holder's lock is met here
    except sqlite3.OperationalError as exc:
        conn.close()
        if _is_busy(exc):
            raise _store_busy(StoreBusyOnRead) from exc
        raise
    except BaseException:
        conn.close()
        raise
    return conn


def _database_path(conn: sqlite3.Connection) -> Path | None:
    """The file of the `main` database of a connection, None for an in-memory one."""
    for row in conn.execute("PRAGMA database_list"):
        if row[1] == "main":
            return Path(row[2]) if row[2] else None
    return None


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    """True for SQLite's busy or locked errors (primary result code 5 or 6, extended codes too).

    The message is the fallback for a build that reports no code. "no such table" and every other
    operational error stay unchanged.
    """
    code = getattr(exc, "sqlite_errorcode", None)  # not set on an error of the module itself
    if code is not None and (code & _PRIMARY_CODE_MASK) in _BUSY_CODES:
        return True
    text = str(exc).lower()
    return "database is locked" in text or "database is busy" in text


def _store_busy(kind: type[StoreBusy] = StoreBusy) -> StoreBusy:
    return kind(f"the telemetry database is busy, retry after {kind.retry_after} seconds")


def _ended(rec: LogRecord) -> tuple[str | None, str | None]:
    """`(ended_at, end_reason)` a record contributes to its session."""
    if rec.event_name != _SESSION_ENDED:
        return (None, None)
    reason = rec.attrs.get("reason")
    return (rec.ts, reason if isinstance(reason, str) else None)


class TelemetryStore:
    """Writes decoded batches into the telemetry tables of one open connection."""

    def __init__(self, conn: sqlite3.Connection, *, pseudonym_key: bytes, clock: Clock) -> None:
        pseudonymize("probe", pseudonym_key)  # a key that is too short fails here, before a write
        self._conn = conn
        self._key = pseudonym_key
        self._clock = clock
        self._ids = UlidGenerator(clock)

    def ingest(self, result: DecodeResult, *, channel: str) -> IngestSummary:
        """Write one batch in one transaction and return what it did.

        A `channel` outside `CHANNELS` is a `ValueError` before any write. Any failure rolls back
        every row, the `tel_batch` row included, and is raised again after the rollback. A SQLite
        "busy" or "locked" error (raised by `BEGIN IMMEDIATE`, by a write past the busy timeout or
        by the commit) becomes `StoreBusy`, never a raw `sqlite3.OperationalError`; a
        `PrivacyViolation` and every other error is raised unchanged.
        """
        if channel not in CHANNELS:
            raise ValueError(f"channel must be one of {', '.join(CHANNELS)}")
        received_at = format_utc_ms(self._clock.now_ms())
        batch_id = self._ids.new()
        return self._transact(lambda: self._write_batch(result, channel, batch_id, received_at))

    def record_install_event(self, ev: InstallEvent) -> bool:
        """Store one install event in its own transaction; False when its `event_key` is known.

        The raw `ev.user_ref` is pseudonymized with the store key, so the stored `user_key` is the
        same string `tel_session.user_key` holds for that user. An action outside install, update
        and remove, or an empty `user_ref`, is a `ValueError` and nothing is written. A busy
        database is `StoreBusy`, as for `ingest`.
        """
        user_key = pseudonymize(ev.user_ref, self._key)
        return self._transact(
            lambda: insert_install_event(self._conn, ev, self._ids.new(), user_key)
        )

    def record_skill_version(self, sv: SkillVersion) -> bool:
        """Store one skill version in its own transaction; False when (skill, version) is known."""
        return self._transact(lambda: insert_skill_version(self._conn, sv, self._ids.new()))

    def _transact(self, write: Callable[[], _T]) -> _T:
        """Run `write` inside ONE `BEGIN IMMEDIATE` transaction and commit it.

        Any failure rolls back and is raised again; a busy or locked database (raised by the
        `BEGIN`, by a write past the busy timeout or by the commit) becomes `StoreBusy`. The files
        of the database are set to 0600 after a commit.
        """
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            outcome = write()
            self._conn.commit()
        except sqlite3.OperationalError as exc:
            self._conn.rollback()
            if _is_busy(exc):
                raise _store_busy() from exc
            raise
        except BaseException:
            self._conn.rollback()
            raise
        database = _database_path(self._conn)
        if database is not None:
            tighten_modes(database)
        return outcome

    def _write_batch(
        self, result: DecodeResult, channel: str, batch_id: str, received_at: str
    ) -> IngestSummary:
        conn = self._conn
        conn.execute(
            "INSERT INTO tel_batch (id, received_at, channel, content_type, bytes)"
            " VALUES (?, ?, ?, ?, ?)",
            (batch_id, received_at, channel, result.content_type, result.bytes_in),
        )
        outcomes = [
            self._write_record(rec, batch_id=batch_id, received_at=received_at)
            for rec in result.records
        ]
        sessions = tuple(dict.fromkeys(rec.session_id for rec in result.records))
        for session_id in sessions:
            refresh_model_first(conn, session_id)
        accepted = outcomes.count("inserted")
        duplicate = outcomes.count("duplicate") + outcomes.count("updated")
        rejected = sum(result.rejected.values())
        conn.execute(
            "UPDATE tel_batch SET records_total = ?, records_accepted = ?, records_duplicate = ?,"
            " records_rejected = ?, attrs_dropped = ?, unknown_events_json = ?,"
            " reject_reasons_json = ? WHERE id = ?",
            (
                result.records_total,
                accepted,
                duplicate,
                rejected,
                result.attrs_dropped,
                _dump(cap_unknown(result.unknown_events)),
                _dump(dict(result.rejected)),
                batch_id,
            ),
        )
        return IngestSummary(
            batch_id=batch_id,
            records_total=result.records_total,
            accepted=accepted,
            duplicate=duplicate,
            rejected=rejected,
            attrs_dropped=result.attrs_dropped,
            sessions=sessions,
        )

    def _write_record(self, rec: LogRecord, *, batch_id: str, received_at: str) -> str:
        """Write one record (row, session merge, aliases) and return the row outcome."""
        conn = self._conn
        assert_clean(rec)
        candidates = sorted(
            (rank, pseudonymize(raw, self._key)) for rank, raw in rec.user_candidates
        )
        if rec.event_name == _API_REQUEST:
            outcome: str = insert_api_request(
                conn, new_id=self._ids.new(), batch_id=batch_id, rec=rec
            )
        else:
            outcome = insert_event(
                conn, new_id=self._ids.new(), batch_id=batch_id, received_at=received_at, rec=rec
            )
        previous = read_session_user(conn, rec.session_id)
        best = candidates[0] if candidates else None
        ended_at, end_reason = _ended(rec)
        upsert_session(
            conn,
            new_id=self._ids.new(),
            session_id=rec.session_id,
            agent=rec.agent,
            agent_version=rec.agent_version,
            started_at=rec.ts,
            last_event_at=rec.ts,
            user_key=None if best is None else best[1],
            user_key_rank=None if best is None else best[0],
            team_key=rec.team_key,
            is_eval=rec.is_eval,
            has_hook=rec.source == "hook",
            has_otel=rec.source == "otel",
            ended_at=ended_at,
            end_reason=end_reason,
        )
        link_user_aliases(
            conn,
            new_ids=self._ids.new,
            session_id=rec.session_id,
            previous=previous,
            candidate_keys=[key for _, key in candidates],
        )
        return outcome


def _dump(value: dict[str, int]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
