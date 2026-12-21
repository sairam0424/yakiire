"""The health read model of the dashboard and its API (S05): what the pipeline has stored, and when.

Pure reads over a connection (normally one opened with `store.open_store_readonly`): `SELECT`
only, bound parameters only, no transaction and no write. The result is a frozen `Health`.

* `ingest_lag_seconds`: `now` minus the newest `tel_batch.received_at`, never below 0 and None
  when no batch is stored (or the newest stamp cannot be read). `now` is a `...Z` UTC timestamp;
  anything else is a `ValueError`, also when there is no batch.
* `batches`, `records_accepted`, `records_duplicate`, `records_rejected`, `attrs_dropped_total`:
  sums over `tel_batch`.
* `unattributed`: the real (non-eval) invocations whose skill name was redacted by the agent, one
  count for each of `invocations.REDACTED_NAMES`. Those rows are kept out of every measure, so
  this is the only place that shows how many there are.
* `coverage`: the real (non-eval) SESSIONS per agent and agent version, ordered by agent and then
  version, a missing version first (SQLite order). These are session counts, never user counts.
* `last_rollup`: the newest `tel_rollup_run` by `started_at` as status, the two stamps and
  `sessions_built`. The `error` column can hold a path, so it is never selected.
* `newest_window_end`: the newest stored 28-day `window_end`, or None.

Every string here comes from the database and is returned as stored; a caller that prints or
renders it applies `printable` and `html.escape` itself.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from yakiire.core.clock import parse_utc
from yakiire.dash.read import newest_window_end
from yakiire.telemetry.invocations import REDACTED_NAMES
from yakiire.telemetry.measures import RETENTION_WINDOW

#: The window length whose newest `window_end` the health shows.
HEALTH_WINDOW_DAYS: Final[int] = RETENTION_WINDOW

_MS_PER_SECOND: Final[int] = 1000

_BATCH_SQL: Final[str] = (
    "SELECT COUNT(*), COALESCE(SUM(records_accepted), 0), COALESCE(SUM(records_duplicate), 0),"
    " COALESCE(SUM(records_rejected), 0), COALESCE(SUM(attrs_dropped), 0), MAX(received_at)"
    " FROM tel_batch"
)
_REDACTED_SQL: Final[str] = (
    "SELECT skill_key, COUNT(*) FROM tel_invocation"
    " WHERE name_redacted = 1 AND is_eval = 0 GROUP BY skill_key"
)
_COVERAGE_SQL: Final[str] = (
    "SELECT agent, agent_version, COUNT(*) FROM tel_session WHERE is_eval = 0"
    " GROUP BY agent, agent_version ORDER BY agent, agent_version"
)
# the `error` column is left out on purpose: it can hold a file path
_ROLLUP_SQL: Final[str] = (
    "SELECT status, started_at, finished_at, sessions_built FROM tel_rollup_run"
    " ORDER BY started_at DESC, id DESC LIMIT 1"
)


@dataclass(frozen=True, slots=True)
class CoverageRow:
    """The real sessions of one agent and agent version (a missing version is None)."""

    agent: str
    agent_version: str | None
    sessions: int


@dataclass(frozen=True, slots=True)
class RollupRun:
    """The newest rollup run; there is deliberately no field for its error text."""

    status: str
    started_at: str
    finished_at: str | None
    sessions_built: int


@dataclass(frozen=True, slots=True)
class Health:
    """The health of the stored telemetry; `unattributed` is a read-only copy."""

    ingest_lag_seconds: float | None
    batches: int
    records_accepted: int
    records_duplicate: int
    records_rejected: int
    attrs_dropped_total: int
    unattributed: Mapping[str, int]
    coverage: tuple[CoverageRow, ...]
    last_rollup: RollupRun | None
    newest_window_end: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "unattributed", MappingProxyType(dict(self.unattributed)))

    def as_payload(self) -> dict[str, object]:
        """A new JSON-safe dict of every field (the API adds its `schema` key around it)."""
        rollup = self.last_rollup
        return {
            "ingest_lag_seconds": self.ingest_lag_seconds,
            "batches": self.batches,
            "records_accepted": self.records_accepted,
            "records_duplicate": self.records_duplicate,
            "records_rejected": self.records_rejected,
            "attrs_dropped_total": self.attrs_dropped_total,
            "unattributed": dict(self.unattributed),
            "coverage": [
                {"agent": row.agent, "agent_version": row.agent_version, "sessions": row.sessions}
                for row in self.coverage
            ],
            "last_rollup": None
            if rollup is None
            else {
                "status": rollup.status,
                "started_at": rollup.started_at,
                "finished_at": rollup.finished_at,
                "sessions_built": rollup.sessions_built,
            },
            "newest_window_end": self.newest_window_end,
        }


def _lag_seconds(now_ms: int, newest_received: object) -> float | None:
    """Seconds from the newest `received_at` to `now`, floored at 0; None when it is unknown."""
    if newest_received is None:
        return None
    try:
        received_ms = parse_utc(str(newest_received))
    except ValueError:
        return None
    return max(0, now_ms - received_ms) / _MS_PER_SECOND


def _unattributed(conn: sqlite3.Connection) -> dict[str, int]:
    stored = {str(row[0]): int(row[1]) for row in conn.execute(_REDACTED_SQL)}
    return {name: stored.get(name, 0) for name in sorted(REDACTED_NAMES)}


def _coverage(conn: sqlite3.Connection) -> tuple[CoverageRow, ...]:
    return tuple(
        CoverageRow(
            agent=str(row[0]),
            agent_version=None if row[1] is None else str(row[1]),
            sessions=int(row[2]),
        )
        for row in conn.execute(_COVERAGE_SQL)
    )


def _last_rollup(conn: sqlite3.Connection) -> RollupRun | None:
    row = conn.execute(_ROLLUP_SQL).fetchone()
    if row is None:
        return None
    return RollupRun(
        status=str(row[0]),
        started_at=str(row[1]),
        finished_at=None if row[2] is None else str(row[2]),
        sessions_built=int(row[3]),
    )


def read_health(conn: sqlite3.Connection, *, now: str) -> Health:
    """The health of the database behind `conn` at the instant `now` (`...Z` UTC).

    A `now` that is not such a timestamp is a `ValueError`. Nothing is written.
    """
    now_ms = parse_utc(now)
    batches = conn.execute(_BATCH_SQL).fetchone()
    return Health(
        ingest_lag_seconds=_lag_seconds(now_ms, batches[5]),
        batches=int(batches[0]),
        records_accepted=int(batches[1]),
        records_duplicate=int(batches[2]),
        records_rejected=int(batches[3]),
        attrs_dropped_total=int(batches[4]),
        unattributed=_unattributed(conn),
        coverage=_coverage(conn),
        last_rollup=_last_rollup(conn),
        newest_window_end=newest_window_end(conn, HEALTH_WINDOW_DAYS),
    )
