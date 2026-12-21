"""The health checks behind the `doctor` command (S05 M3, plan step 12): pure and read-only.

PROPOSAL: this module lives in the `dash` package only because that is the one source folder this
milestone owns; a later wave may move it next to the telemetry modules.

`run_checks` takes every input explicitly and never reads the process environment: the caller passes
`environ`. It writes nothing, and it opens the database (read-only, through `open_store_readonly`)
only when the file exists. The checks come in this fixed order, each with one of the four statuses:

* `db`: skip without a database file, pass when it opens read-only, fail when it cannot.
* `db_modes`: fail when `yakiire.db`, its `-wal` or its `-shm` has group or other permission bits
  (S05-11). The modes are read BEFORE the database is opened, because opening a WAL database can
  make a side file. A file that is not there is left out without a word; skip when none is.
* `pseudonym_key`: skip without a database; fail when the key file is missing, is not a regular
  file or has group or other bits.
* `otel_log_env`: fail when any variable named `OTEL_LOG_*` is set; only the NAMES are listed.
* `last_rollup`: warn when no rollup ran; fail when the newest run (by `started_at`) failed or is
  still `running` after more than an hour. The `error` column is never selected: it can hold a path.
* `ingest_lag`: warn when the newest batch is more than 24 hours old; skip without batches.
* `hook_coverage`: warn when real (non-eval) sessions sent OpenTelemetry events without any hook
  event: the hooks may be switched off by `allowManagedHooksOnly` or `disableAllHooks`.

Every detail goes through `printable` once, when the `Check` is built, so text built from a stored
value, a variable name or a file name cannot drive a terminal. A query that fails (a table missing,
a damaged file) or a file that cannot be read turns that one check into a fail with a fixed text;
the message of the error is never printed, because it can carry a path.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.clock import parse_utc
from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.telemetry.pseudonym import key_path
from yakiire.telemetry.store import open_store_readonly

PASS: Final[str] = "pass"
WARN: Final[str] = "warn"
FAIL: Final[str] = "fail"
SKIP: Final[str] = "skip"

DB: Final[str] = "db"
DB_MODES: Final[str] = "db_modes"
PSEUDONYM_KEY: Final[str] = "pseudonym_key"
OTEL_LOG_ENV: Final[str] = "otel_log_env"
LAST_ROLLUP: Final[str] = "last_rollup"
INGEST_LAG: Final[str] = "ingest_lag"
HOOK_COVERAGE: Final[str] = "hook_coverage"
#: The ids of the checks in the order `run_checks` returns them.
CHECK_IDS: Final[tuple[str, ...]] = (
    DB,
    DB_MODES,
    PSEUDONYM_KEY,
    OTEL_LOG_ENV,
    LAST_ROLLUP,
    INGEST_LAG,
    HOOK_COVERAGE,
)

DOCTOR_SCHEMA: Final[int] = 1
OTEL_LOG_PREFIX: Final[str] = "OTEL_LOG_"
#: A rollup still `running` after this long is taken for dead.
STALE_ROLLUP_SECONDS: Final[int] = 3600
#: A newest batch older than this makes `ingest_lag` warn.
LAG_WARN_SECONDS: Final[int] = 24 * 3600

_SECONDS_PER_HOUR: Final[int] = 3600
_MS_PER_SECOND: Final[int] = 1000
_GROUP_OTHER_BITS: Final[int] = 0o077
_DB_SIDE_SUFFIXES: Final[tuple[str, ...]] = ("", "-wal", "-shm")
_ROLLUP_RUNNING: Final[str] = "running"
_ROLLUP_FAILED: Final[str] = "failed"
_ROLLUP_OK: Final[str] = "ok"
_NO_DATABASE: Final[str] = "no database yet"
_UNREADABLE_DATABASE: Final[str] = "the database cannot be read"

_LAST_ROLLUP_SQL: Final[str] = (
    "SELECT status, started_at FROM tel_rollup_run ORDER BY started_at DESC, id DESC LIMIT 1"
)
_NEWEST_BATCH_SQL: Final[str] = "SELECT MAX(received_at) FROM tel_batch"
_UNHOOKED_SQL: Final[str] = (
    "SELECT COUNT(*) FROM tel_session WHERE has_otel = 1 AND has_hook = 0 AND is_eval = 0"
)


@dataclass(frozen=True, slots=True)
class Check:
    """One result: a fixed `id`, a status (`pass`, `warn`, `fail`, `skip`) and a safe detail."""

    id: str
    status: str
    detail: str


@dataclass(frozen=True, slots=True)
class _Opened:
    """The database as the `db` check found it: the connection (or None) and the file's presence."""

    conn: sqlite3.Connection | None
    present: bool
    check: Check


def _check(check_id: str, status: str, detail: str) -> Check:
    return Check(check_id, status, printable(detail))


def _stat(path: Path, *, follow: bool = True) -> os.stat_result | None:
    """The stat of `path`, or None when nothing is there; any other error is raised."""
    try:
        return path.stat() if follow else path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None


def _guarded(check_id: str, probe: Callable[[], Check]) -> Check:
    """`probe()`, or a fail with a fixed text when a file or a query could not be read."""
    try:
        return probe()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        return _check(check_id, FAIL, f"cannot read a file: {reason}")
    except sqlite3.Error:
        return _check(check_id, FAIL, "cannot read the stored data")


def _with_database(
    check_id: str,
    conn: sqlite3.Connection | None,
    skip_reason: str,
    probe: Callable[[sqlite3.Connection], Check],
) -> Check:
    """`probe(conn)` when the database could be opened, else a skip with `skip_reason`."""
    return _guarded(
        check_id,
        lambda: _check(check_id, SKIP, skip_reason) if conn is None else probe(conn),
    )


def _open_database(db: Path) -> _Opened:
    """The `db` check: nothing is created, a missing file is a skip."""
    try:
        state = _stat(db)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        return _Opened(None, False, _check(DB, FAIL, f"cannot read the database file: {reason}"))
    if state is None:
        return _Opened(None, False, _check(DB, SKIP, f"{_NO_DATABASE} (nothing collected)"))
    if not stat.S_ISREG(state.st_mode):
        return _Opened(None, True, _check(DB, FAIL, "the database path is not a regular file"))
    conn: sqlite3.Connection | None = None
    try:
        conn = open_store_readonly(db)
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    except (sqlite3.Error, ConfigError):
        if conn is not None:
            conn.close()
        return _Opened(None, True, _check(DB, FAIL, "the database cannot be opened for reading"))
    return _Opened(conn, True, _check(DB, PASS, "opens read-only"))


def _db_modes(db: Path) -> Check:
    found: list[tuple[str, int]] = []
    for suffix in _DB_SIDE_SUFFIXES:
        side = db.with_name(db.name + suffix)
        state = _stat(side)
        if state is not None:
            found.append((side.name, stat.S_IMODE(state.st_mode)))
    if not found:
        return _check(DB_MODES, SKIP, "no database file yet")
    loose = [f"{name} {mode:#o}" for name, mode in found if mode & _GROUP_OTHER_BITS]
    if loose:
        shown = ", ".join(loose)
        return _check(DB_MODES, FAIL, f"group or other can reach: {shown} (chmod 600)")
    return _check(DB_MODES, PASS, "the database files are owner-only")


def _pseudonym_key(database_present: bool, telemetry_dir: Path) -> Check:
    if not database_present:
        return _check(PSEUDONYM_KEY, SKIP, _NO_DATABASE)
    key = key_path(telemetry_dir)
    state = _stat(key, follow=False)  # the key reader refuses a link, so a link is a problem here
    if state is None:
        return _check(PSEUDONYM_KEY, FAIL, f"{key.name} is missing while a database exists")
    if not stat.S_ISREG(state.st_mode):
        return _check(PSEUDONYM_KEY, FAIL, f"{key.name} is not a regular file")
    mode = stat.S_IMODE(state.st_mode)
    if mode & _GROUP_OTHER_BITS:
        return _check(
            PSEUDONYM_KEY, FAIL, f"{key.name} has mode {mode:#o}: group or other can read it"
        )
    return _check(PSEUDONYM_KEY, PASS, f"{key.name} is owner-only")


def _otel_log_env(environ: Mapping[str, str]) -> Check:
    names = sorted(name for name in environ if name.startswith(OTEL_LOG_PREFIX))
    if not names:
        return _check(OTEL_LOG_ENV, PASS, f"no {OTEL_LOG_PREFIX}* variable is set")
    listed = ", ".join(names)  # the names only: a value can hold the content the variable opts into
    return _check(
        OTEL_LOG_ENV, FAIL, f"set (names only): {listed}; they can add prompt or tool text"
    )


def _seconds_since(now_ms: int, stamp: str) -> float | None:
    """Seconds from `stamp` to now, floored at 0; None when `stamp` is not a UTC timestamp."""
    try:
        return max(0, now_ms - parse_utc(stamp)) / _MS_PER_SECOND
    except ValueError:
        return None


def _last_rollup(conn: sqlite3.Connection, now_ms: int) -> Check:
    row = conn.execute(_LAST_ROLLUP_SQL).fetchone()  # the `error` column is left out on purpose
    if row is None:
        return _check(LAST_ROLLUP, WARN, "no rollup has run yet (run `yakiire telemetry rollup`)")
    status, started = str(row[0]), str(row[1])
    if status == _ROLLUP_FAILED:
        return _check(LAST_ROLLUP, FAIL, f"the newest rollup failed (started {started})")
    if status == _ROLLUP_RUNNING:
        age = _seconds_since(now_ms, started)
        if age is None or age > STALE_ROLLUP_SECONDS:
            return _check(
                LAST_ROLLUP, FAIL, f"a rollup has been running since {started}: over 1 hour"
            )
        return _check(LAST_ROLLUP, PASS, f"a rollup is running (started {started})")
    if status != _ROLLUP_OK:
        return _check(LAST_ROLLUP, FAIL, "the newest rollup has a status that is not known")
    return _check(LAST_ROLLUP, PASS, f"the newest rollup is ok (started {started})")


def _ingest_lag(conn: sqlite3.Connection, now_ms: int) -> Check:
    newest = conn.execute(_NEWEST_BATCH_SQL).fetchone()[0]
    if newest is None:
        return _check(INGEST_LAG, SKIP, "no batch has been stored yet")
    lag = _seconds_since(now_ms, str(newest))
    if lag is None:
        return _check(INGEST_LAG, WARN, "the time of the newest batch cannot be read")
    hours = f"{lag / _SECONDS_PER_HOUR:.1f}"
    if lag > LAG_WARN_SECONDS:
        return _check(INGEST_LAG, WARN, f"the newest batch is {hours} hours old: over 24 hours")
    return _check(INGEST_LAG, PASS, f"the newest batch is {hours} hours old")


def _hook_coverage(conn: sqlite3.Connection) -> Check:
    count = int(conn.execute(_UNHOOKED_SQL).fetchone()[0])
    if count == 0:
        return _check(HOOK_COVERAGE, PASS, "every real OpenTelemetry session also has hook events")
    noun = "session" if count == 1 else "sessions"
    return _check(
        HOOK_COVERAGE,
        WARN,
        f"{count} real {noun} sent OpenTelemetry events but no hook event: the hooks may be off "
        "(allowManagedHooksOnly or disableAllHooks); set them in the managed settings",
    )


def run_checks(
    *, db: Path, telemetry_dir: Path, environ: Mapping[str, str], now: str
) -> list[Check]:
    """Every check, in `CHECK_IDS` order; `now` is a `...Z` UTC time (anything else: ValueError).

    Nothing is written or created. The database is opened read-only, and only when the file
    exists. `environ` is the only source of variables: `os.environ` is never read here.
    """
    now_ms = parse_utc(now)
    modes = _guarded(DB_MODES, lambda: _db_modes(db))  # before the open: it can make side files
    opened = _open_database(db)
    conn = opened.conn
    reason = _NO_DATABASE if not opened.present else _UNREADABLE_DATABASE
    try:
        return [
            opened.check,
            modes,
            _guarded(PSEUDONYM_KEY, lambda: _pseudonym_key(opened.present, telemetry_dir)),
            _guarded(OTEL_LOG_ENV, lambda: _otel_log_env(environ)),
            _with_database(LAST_ROLLUP, conn, reason, lambda c: _last_rollup(c, now_ms)),
            _with_database(INGEST_LAG, conn, reason, lambda c: _ingest_lag(c, now_ms)),
            _with_database(HOOK_COVERAGE, conn, reason, _hook_coverage),
        ]
    finally:
        if conn is not None:
            conn.close()


def has_failure(checks: Sequence[Check]) -> bool:
    """True when any check failed (the `doctor` command then exits 1)."""
    return any(check.status == FAIL for check in checks)


def as_payload(checks: Sequence[Check]) -> dict[str, object]:
    """The `doctor --json` document: `ok` is false exactly when a check failed."""
    return {
        "schema": DOCTOR_SCHEMA,
        "ok": not has_failure(checks),
        "checks": [
            {"id": check.id, "status": check.status, "detail": check.detail} for check in checks
        ],
    }


def render_text(checks: Sequence[Check]) -> str:
    """One `<status>  <id>: <detail>` line per check (the details are printable already)."""
    return "\n".join(f"{check.status}  {check.id}: {check.detail}" for check in checks)
