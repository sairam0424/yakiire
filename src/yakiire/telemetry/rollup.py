"""The rollup of the S05 telemetry pipeline (M2): identity, install drain, measure refresh.

This module holds the third reader of the install identity file
(decision D16), the install drain (`drain_installs`), the alias merge (`merge_aliases`) and the
skill version sync (`sync_skill_versions`) and the measure refresh (`refresh_measures`), and the
`rollup` entry point that runs them in order.

The commands of this wave stay UNREGISTERED: nothing in `yakiire.cli` or `yakiire.telemetry.hook`
imports this module, and no console command calls it yet (the wiring is a later docs-queue wave and
milestone M3).

Deviations from the S05 spec, named here so a reader of the code finds them (the pull request body
lists the same):

* `build_invocations` lives in `inv_write.py`, not in `derive.py`: `derive.py` is a shipped file
  that may not be edited.
* `prune` and `rollup` are plain functions. Spec 5.5 puts the prune on `TelemetryStore`, but that
  needs an edit of `store.py`, for which no owner row exists.
* `dirty_sessions` takes the derive configuration and selects sessions by the time a batch was
  RECEIVED, by the last event time and by a user, team, agent or evaluation flag that differs from
  the session row. Spec 5.5 step 3 says last event time only; a late replay, or a hook copy that
  wins the dedupe upsert with an old timestamp, would then never be rebuilt, and an incremental
  rollup would differ from a full rebuild. This assumes the store clock and `cfg.now` are the same
  host clock.
* The alias merge rewrites the user key of SEALED invocation rows (that one column only).
* The quality of an invocation is folded in a fixed order (hook only, OTel only, degraded, full).
* The rollup event `telemetry.rollup.completed` is also emitted with status `failed`.

The identity file. `hook.py` and `cli.py` each keep a private reader of
`<telemetry dir>/identity.json` and may not be edited in this wave, so this module carries a third
one. It differs from the hook reader on one point on purpose: it never follows a symbolic link (the
hook follows one so that a dotfile manager can link the file into place; the rollup is a reader of
the owner's own store and takes no such guess). Standard library and M1 types only.

The install drain (spec T8). `drain_installs` moves the install events that `yakiire.install`
wrote into `ins_event` (the registry of the install layer) into `tel_install_event`, the table the
adoption measures read. It does nothing, and touches nothing, unless this install has an enabled
identity and a pseudonym key. Otherwise it runs ONE `inv_write.transaction` over the rows whose
`delivered_at` is NULL, in the time order of the events (a time is compared as a time, not as text,
and a tie is broken by the id of the `ins_event` row, which is a content key of the row):

* `item_installed` and `item_removed` rows that name a skill become one `InstallEvent` each,
  written by `store_feeds.insert_install_event` with the pseudonym of the user, never the raw
  reference (`ins_event` itself holds no user). The action is `remove` for `item_removed`, else
  `update` when an install or an update of the same (user key, agent, skill key) is already stored
  (rows written earlier in the same run count; so does a reinstall after a remove, the spec rule
  read literally), else `install`. A missing agent is stored as `unknown`.
* every other row (`item_drifted`, `sync_completed`, `mcp_call`, a row of a whole plugin with no
  skill) creates nothing and is only marked delivered.
* every handled row gets `delivered_at` (the given time, in the millisecond form) in the same
  transaction, after its insert; a duplicate event key counts as delivered, a failure rolls the
  whole run back, and a rerun finds nothing to do.
* a row whose time does not parse stays undelivered and is counted in `skipped_invalid`; it is
  tried again by every later run and nothing in an error message or a result carries its value.

The alias merge (decision D14). The store records that two pseudonyms are one person as a row of
`tel_user_alias` (alias key to user key). Rows written before the alias was known still carry the
alias key, so `merge_aliases` runs ONE `inv_write.transaction` that reads the alias table,
resolves every chain in Python to the key it ends at (a to b to c gives a to c), and rewrites
`user_key` on `tel_session`, `tel_invocation` and `tel_install_event`, one UPDATE per alias and
table. Only the `user_key` column changes, and sealed invocation rows are rewritten too (that
is one of the deviations above: a sealed row is never rebuilt, so this is the only way it can
follow a merged user). An alias whose chain runs into a cycle (a self alias included) or is
longer than `MAX_ALIAS_CHAIN` hops has no end and is skipped; its rows are left as they are, the
walk always stops, and an alias later in the same chain that is within the cap still resolves.
The alias rows themselves are not touched and the rank of a session user (`user_key_rank`) is not
changed. The result counts the rows rewritten and lists the days of the invocation rows it
rewrote (the rollup feeds them to the daily rebuild, because the users of those days changed). A
rerun finds no row that carries a resolvable alias key and returns zero. A connection that is
already in a transaction is a `ValueError`, a busy database is `StoreBusy`, any other failure
rolls the whole merge back and is raised unchanged.

The skill version feed (decision D15). `sync_skill_versions` copies the released versions of the
marketplace into `tel_skill_version`, the table the version measures read, by plain SQL over
`mk_skill_versions` joined to `mk_plugin_versions` on (plugin, version). This module never
imports `yakiire.market` or `yakiire.supplychain` (IC-07, OD-W2-11): the two tables are read as
tables, not through the code that fills them. The mapping is `skill_key` = the qualified name of
the skill (`plugin:skill`), `version` = the version, `sha256` = the hash of the SKILL (the
plugin row has a hash of its own, which is never used) and `released_at` = the first release
time of the plugin version. That time is written in the millisecond form (`norm_ts`), because
the version measures compare `released_at` as text and a time without milliseconds would sort
after one with them in the same second. A row whose time does not parse is skipped, so one bad
marketplace row cannot stop the feed (no message carries its value); a rerun after the row is
repaired inserts it. The rows go in one `inv_write.transaction`, in the order (released_at,
skill key, version); a (skill key, version) that is already stored is left alone, so a rerun
inserts nothing, and the result is the number of rows inserted. A connection that is already in
a transaction is a `ValueError`, a busy database is `StoreBusy`, any other failure rolls the
whole run back and is raised unchanged.

The measure refresh. `refresh_measures` recomputes the stored measure windows and the daily rows
that a rollup run changed, in ONE `inv_write.transaction`. The window end is the date of `now`
(today, UTC) and the windows are 28 and 7 days long. A skill is refreshed when it has a counted row
(not an evaluation row, not a redacted name) in the 28 days, OR already has a stored window of any
end, length, agent or team: a skill whose invocations have all left the window then gets zero
valued rows instead of keeping the stale ones. For every such skill the agents are `*`, every agent
seen for it in the 28 days and every agent of its stored team `*` windows, so a stale agent row is
overwritten with zeros too. A row with an empty skill key is skipped, so one bad row cannot stop
the refresh. Only the team `*` windows are stored (decision D11): a team window is computed live
later. Windows of an earlier end stay as they are (the window end is part of the row key, so they
are history), and the newest end wins in `measures.get_measures`. The daily rows are rebuilt for
the touched days only. A second call with the same arguments changes nothing; with a later `now` on
the same day it changes `built_at` only. A bad `now` or touched day is a `ValueError` and nothing
stays written; a connection that is already in a transaction is a `ValueError`, a busy database is
`StoreBusy`, any other failure rolls the whole refresh back and is raised unchanged.

The rollup (`rollup`, spec 4.5 and 5.5) is one run with a row in `tel_rollup_run`. It takes the
spec arguments (`conn`, `since`) plus the derive configuration and keyword only extras with
defaults; reading `pseudonym.key` and `identity.json` is the job of the command line (M3). Steps:

1. A connection that is already in a transaction is a `ValueError`, before any statement. `to_ts`
   is the configured `now` in the millisecond form (never the time of the last event). `from_ts`
   is `since` when given, else the `to_ts` of the last `ok` run minus `LATE_SLACK_MS` (15 minutes,
   so a batch in flight when that run ended is seen again), else the epoch; runs that are not
   `ok` never move it. A `since` that does not parse is a `ValueError`.
2. The run row is inserted as `running` (`started_at` = `to_ts`) in a transaction of its own.
3. `drain_installs`, `merge_aliases`, `sync_skill_versions`, each in its own transaction.
4. The sessions: all of `tel_session` by (started_at, session_id) with `full`, else
   `dirty_sessions(conn, from_ts, cfg)`; one `build_invocations` transaction each. Before a build
   the days of the session's UNSEALED rows are read (the rebuild deletes them, and a day that
   loses all its rows still needs a recompute). Touched days = those days, the days of the rows
   built and the days of the alias merge. A sealed row is never rebuilt, `full` included.
5. `refresh_measures` over the touched days at the configured `now`.
6. The row becomes `ok` (`finished_at` = `to_ts`: the run has no clock but the configured one)
   and `telemetry.rollup.completed` goes to the sink with exactly `run_id`, `from_ts`, `to_ts`,
   `sessions_built` and `status`.

A failure at any step marks the row `failed` with the CLASS NAME of the exception as `error` (a
message could carry a record value) and the sessions built so far (each session is its own
transaction, so that work stays), emits the event with status `failed`, and raises the original
exception again. If the failed mark itself cannot be written (a database error) the row stays
`running` and the original exception is still the one raised. Every step is idempotent, so the
next run redoes the work. Two runs over the same data differ only in `built_at` and the run table.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.core.events import NULL_SINK, EventSink
from yakiire.core.ids import new_ulid
from yakiire.telemetry import fileio, store_feeds
from yakiire.telemetry.inv_write import build_invocations, transaction
from yakiire.telemetry.invocations import DeriveConfig, dirty_sessions, norm_ts
from yakiire.telemetry.measures import (
    ANY,
    RETENTION_WINDOW,
    compute_measures,
    make_window,
    rebuild_daily,
    store_measures,
)
from yakiire.telemetry.pipeline_types import (
    InstallAction,
    InstallEvent,
    SkillVersion,
    TelemetryError,
)
from yakiire.telemetry.pseudonym import pseudonymize

IDENTITY_FILE_NAME: Final[str] = "identity.json"
#: The same cap as the hook emitter and the CLI: a real identity file is a few hundred bytes.
MAX_IDENTITY_BYTES: Final[int] = 64 * 1024
#: The agent stored for an `ins_event` row that names none (`tel_install_event.agent` is NOT NULL).
UNKNOWN_AGENT: Final[str] = "unknown"

_INSTALLED_KIND: Final[str] = "item_installed"
_REMOVED_KIND: Final[str] = "item_removed"
_UNDELIVERED_SQL: Final[str] = (
    "SELECT id, ts, kind, agent, skill, version, source_sha256 FROM ins_event"
    " WHERE delivered_at IS NULL"
)
_ALREADY_INSTALLED_SQL: Final[str] = (
    "SELECT 1 FROM tel_install_event WHERE user_key = ? AND agent = ? AND skill_key = ?"
    " AND action IN ('install', 'update') LIMIT 1"
)
_MARK_DELIVERED_SQL: Final[str] = (
    "UPDATE ins_event SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL"
)


@dataclass(frozen=True, slots=True)
class InstallIdentity:
    """Who this install is: the random user reference and the optional team.

    `user_ref` stays out of `repr` so that a log line or a failed assertion never carries it.
    """

    user_ref: str = field(repr=False)
    team: str | None = None


def read_install_identity(telemetry_dir: Path) -> InstallIdentity | None:
    """The identity of this install, or None when there is nothing to act on.

    Reads `identity.json` in `telemetry_dir` through one non-blocking descriptor opened without
    following a link, accepts a regular file of at most 64 KiB holding a JSON object, and returns
    an identity only when `enabled` is the JSON value true and `user_ref` is a non-empty string.
    `team` is kept when it is a non-empty string and is None otherwise (a PROPOSAL: the spec only
    says the team is optional). Every other case (a missing file or folder, a link, a folder, a
    pipe, a file that is too big or cannot be read, bad JSON, JSON that is not an object, `enabled`
    false, missing or not the value true, an empty or missing user reference) is None. Nothing is
    raised for those cases and no text of the file is echoed.
    """
    path = telemetry_dir / IDENTITY_FILE_NAME
    try:
        with fileio.open_regular_file(path, MAX_IDENTITY_BYTES) as handle:
            body = handle.read(MAX_IDENTITY_BYTES + 1)
        if len(body) > MAX_IDENTITY_BYTES:
            return None
        loaded = json.loads(body)
    except (OSError, ValueError, RecursionError):  # RecursionError: nested far too deep to parse
        return None
    if not isinstance(loaded, dict) or loaded.get("enabled") is not True:
        return None
    user_ref = loaded.get("user_ref")
    if not isinstance(user_ref, str) or not user_ref:
        return None
    team = loaded.get("team")
    return InstallIdentity(user_ref=user_ref, team=team if isinstance(team, str) and team else None)


@dataclass(frozen=True, slots=True)
class DrainInstalls:
    """What one `drain_installs` run did.

    `handled` rows were marked delivered, `created` of them became a new `tel_install_event` row,
    and `skipped_invalid` rows were left undelivered because their time does not parse.
    """

    handled: int
    created: int
    skipped_invalid: int


@dataclass(frozen=True, slots=True)
class _PendingEvent:
    """One undelivered `ins_event` row with its time already in the millisecond form."""

    event_id: str
    ts: str
    kind: str
    agent: str | None
    skill: str | None
    version: str | None
    sha256: str | None


def _pending_events(conn: sqlite3.Connection) -> tuple[list[_PendingEvent], int]:
    """The undelivered rows in time order, and how many were left out for a time that is bad."""
    pending: list[_PendingEvent] = []
    skipped_invalid = 0
    for row in conn.execute(_UNDELIVERED_SQL).fetchall():
        try:
            ts = norm_ts(str(row[1]))
        except ValueError:
            skipped_invalid += 1
            continue
        pending.append(_PendingEvent(str(row[0]), ts, str(row[2]), row[3], row[4], row[5], row[6]))
    pending.sort(key=lambda event: (event.ts, event.event_id))
    return pending, skipped_invalid


def _action_for(
    conn: sqlite3.Connection, event: _PendingEvent, agent: str, skill: str, user_key: str
) -> InstallAction:
    """`remove`, else `update` when an install or update is stored for this triple, else `install`.

    Reads the table at the time of the call, so a row written earlier in the same run counts.
    """
    if event.kind == _REMOVED_KIND:
        return "remove"
    known = conn.execute(_ALREADY_INSTALLED_SQL, (user_key, agent, skill)).fetchone()
    return "update" if known is not None else "install"


def _record_install(
    conn: sqlite3.Connection, event: _PendingEvent, identity: InstallIdentity, user_key: str
) -> bool:
    """Write the install event of a row that names a skill; True when a new row was written."""
    if event.skill is None or event.kind not in (_INSTALLED_KIND, _REMOVED_KIND):
        return False
    agent = UNKNOWN_AGENT if event.agent is None else event.agent
    install = InstallEvent(
        event_key=event.event_id,
        ts=event.ts,
        user_ref=identity.user_ref,
        team_key=identity.team,
        agent=agent,
        skill_key=event.skill,
        action=_action_for(conn, event, agent, event.skill, user_key),
        version=event.version,
        sha256=event.sha256,
    )
    return store_feeds.insert_install_event(conn, install, new_ulid(), user_key)


def drain_installs(
    conn: sqlite3.Connection,
    *,
    identity: InstallIdentity | None,
    pseudonym_key: bytes | None,
    now: str,
) -> DrainInstalls:
    """Move the undelivered `ins_event` rows into `tel_install_event` (see the module text).

    Without an identity or a key the result is all zeros and nothing is read or written. A `now`
    or a key that cannot be used is a `ValueError` before any statement, and so is a connection
    that already has a transaction. A busy database is `StoreBusy`; any other failure rolls the
    whole run back (no row is marked delivered) and is raised unchanged.
    """
    if identity is None or pseudonym_key is None:
        return DrainInstalls(handled=0, created=0, skipped_invalid=0)
    delivered_at = norm_ts(now)
    user_key = pseudonymize(identity.user_ref, pseudonym_key)
    with transaction(conn):
        pending, skipped_invalid = _pending_events(conn)
        created = 0
        for event in pending:
            if _record_install(conn, event, identity, user_key):
                created += 1
            conn.execute(_MARK_DELIVERED_SQL, (delivered_at, event.event_id))
    return DrainInstalls(handled=len(pending), created=created, skipped_invalid=skipped_invalid)


#: A chain of aliases longer than this many hops is not followed (decision D14).
MAX_ALIAS_CHAIN: Final[int] = 64

_READ_ALIASES_SQL: Final[str] = "SELECT alias_key, user_key FROM tel_user_alias"


@dataclass(frozen=True, slots=True)
class AliasMerge:
    """What one `merge_aliases` run did.

    `rows` is the number of rows rewritten across the three tables; `invocation_days` holds the
    `day` of every invocation row that was rewritten (the users of those days changed).
    """

    rows: int
    invocation_days: frozenset[str]


@dataclass(frozen=True, slots=True)
class _Rewrite:
    """The statements that move one table from an alias key to the end of its chain."""

    keys_sql: str
    update_sql: str
    days_sql: str | None = None


_REWRITES: Final[tuple[_Rewrite, ...]] = (
    _Rewrite(
        "SELECT DISTINCT user_key FROM tel_session",
        "UPDATE tel_session SET user_key = ? WHERE user_key = ?",
    ),
    _Rewrite(
        "SELECT DISTINCT user_key FROM tel_invocation",
        "UPDATE tel_invocation SET user_key = ? WHERE user_key = ?",
        "SELECT DISTINCT day FROM tel_invocation WHERE user_key = ?",
    ),
    _Rewrite(
        "SELECT DISTINCT user_key FROM tel_install_event",
        "UPDATE tel_install_event SET user_key = ? WHERE user_key = ?",
    ),
)


def _chain_end(aliases: Mapping[str, str], start: str) -> str | None:
    """The key the chain from `start` ends at, or None for a cycle or a chain over the cap.

    A chain of exactly `MAX_ALIAS_CHAIN` hops still resolves; one more hop does not.
    """
    current = start
    seen = {start}
    hops = 0
    while current in aliases:
        if hops == MAX_ALIAS_CHAIN:
            return None
        current = aliases[current]
        hops += 1
        if current in seen:
            return None
        seen.add(current)
    return current


def _resolve_chains(aliases: Mapping[str, str]) -> dict[str, str]:
    """Alias key to the key its chain ends at, for each alias that has an end (a cycle has none)."""
    ends = {alias_key: _chain_end(aliases, alias_key) for alias_key in sorted(aliases)}
    return {alias_key: end for alias_key, end in ends.items() if end is not None}


def merge_aliases(conn: sqlite3.Connection) -> AliasMerge:
    """Rewrite the user key of every row that still carries an alias key (see the module text).

    The ends of the chains are never alias keys, so the order of the UPDATE statements does not
    matter; they run in the order of the alias keys. Only keys that a table really holds are
    rewritten, so a rerun and a database without aliases cost three scans and no write.
    """
    with transaction(conn):
        resolved = _resolve_chains(
            {str(row[0]): str(row[1]) for row in conn.execute(_READ_ALIASES_SQL)}
        )
        rows = 0
        days: set[str] = set()
        for rewrite in _REWRITES:
            present = {row[0] for row in conn.execute(rewrite.keys_sql)}
            for alias_key in sorted(resolved.keys() & present):
                if rewrite.days_sql is not None:
                    days.update(str(row[0]) for row in conn.execute(rewrite.days_sql, (alias_key,)))
                rows += conn.execute(rewrite.update_sql, (resolved[alias_key], alias_key)).rowcount
    return AliasMerge(rows=rows, invocation_days=frozenset(days))


_SKILL_VERSIONS_SQL: Final[str] = (
    "SELECT s.qualified, s.version, s.content_hash, p.first_released_at"
    " FROM mk_skill_versions AS s JOIN mk_plugin_versions AS p"
    " ON p.plugin = s.plugin AND p.version = s.version"
)


def _released_skill_versions(conn: sqlite3.Connection) -> list[SkillVersion]:
    """Every released skill version of the marketplace tables, in the order they are written.

    The order is (released_at, skill key, version) with the time in the millisecond form, so equal
    times are broken by content. A row whose time does not parse is left out.
    """
    versions: list[SkillVersion] = []
    for row in conn.execute(_SKILL_VERSIONS_SQL):
        try:
            released_at = norm_ts(str(row[3]))
        except ValueError:
            continue  # decision D15: one bad marketplace row must not stop the feed
        versions.append(
            SkillVersion(
                skill_key=str(row[0]),
                version=str(row[1]),
                sha256=str(row[2]),
                released_at=released_at,
            )
        )
    return sorted(versions, key=lambda sv: (sv.released_at, sv.skill_key, sv.version))


def sync_skill_versions(conn: sqlite3.Connection) -> int:
    """Copy the released skill versions of `mk_*` into `tel_skill_version`; the number inserted.

    See the module text for the mapping (decision D15). A version that is already stored is not
    written again, so a rerun returns 0.
    """
    with transaction(conn):
        return sum(
            1
            for version in _released_skill_versions(conn)
            if store_feeds.insert_skill_version(conn, version, new_ulid())
        )


#: The window lengths in days that the refresh stores: the default 28 and the short 7.
WINDOW_LENGTHS: Final[tuple[int, ...]] = (RETENTION_WINDOW, 7)

_REFRESH_SKILLS_SQL: Final[str] = (
    "SELECT skill_key FROM tel_invocation WHERE day >= :start AND day <= :end"
    " AND is_eval = 0 AND name_redacted = 0 AND skill_key <> ''"
    " UNION SELECT skill_key FROM tel_measure_window WHERE skill_key <> '' ORDER BY 1"
)
_REFRESH_AGENTS_SQL: Final[str] = (
    "SELECT agent FROM tel_invocation WHERE skill_key = :skill AND day >= :start AND day <= :end"
    " AND is_eval = 0 AND name_redacted = 0"
    " UNION SELECT agent FROM tel_measure_window WHERE skill_key = :skill AND team = :any"
    " ORDER BY 1"
)


@dataclass(frozen=True, slots=True)
class RefreshSummary:
    """What `refresh_measures` stored: window rows upserted and daily rows written."""

    windows: int
    daily: int


def _refresh_agents(
    conn: sqlite3.Connection, skill_key: str, start_day: str, end_day: str
) -> list[str]:
    """`*` plus the agents seen for the skill in the window plus the agents it already stores."""
    rows = conn.execute(
        _REFRESH_AGENTS_SQL,
        {"skill": skill_key, "start": start_day, "end": end_day, "any": ANY},
    ).fetchall()
    return sorted({ANY, *(str(row[0]) for row in rows)})


def refresh_measures(
    conn: sqlite3.Connection, *, touched_days: Collection[str], now: str
) -> RefreshSummary:
    """Recompute the stored windows and the touched daily rows (see the module text).

    `touched_days` are the `YYYY-MM-DD` days whose invocations changed; `now` is `...Z` text and
    gives the window end (its date) and `built_at`. Runs ONE transaction.
    """
    stamp = norm_ts(now)
    window_end = stamp[:10]
    start_day = make_window(window_end, RETENTION_WINDOW).start_day
    windows = 0
    with transaction(conn):
        params = {"start": start_day, "end": window_end}
        skills = [str(row[0]) for row in conn.execute(_REFRESH_SKILLS_SQL, params).fetchall()]
        for skill_key in skills:
            for agent in _refresh_agents(conn, skill_key, start_day, window_end):
                for window_days in WINDOW_LENGTHS:
                    measures = compute_measures(
                        conn, skill_key, window_end, window_days, agent=agent, team=ANY
                    )
                    store_measures(conn, measures, now=stamp)
                    windows += 1
        daily = rebuild_daily(conn, touched_days)
    return RefreshSummary(windows=windows, daily=daily)


#: How often a scheduler is meant to call `rollup`, in hours (spec 5.5). The function never sleeps.
ROLLUP_EVERY_HOURS: Final[int] = 3

#: An incremental run starts this many milliseconds before the end of the last `ok` run (15 min).
LATE_SLACK_MS: Final[int] = 900_000

#: The `from_ts` of a first run: the start of the Unix epoch, which is before every event.
EPOCH_TS: Final[str] = "1970-01-01T00:00:00.000Z"

#: The event a finished run hands to its sink (EVENTS.md, section 1).
ROLLUP_COMPLETED_EVENT: Final[str] = "telemetry.rollup.completed"

_RUNNING: Final[str] = "running"
_OK: Final[str] = "ok"
_FAILED: Final[str] = "failed"
_LAST_OK_SQL: Final[str] = "SELECT max(to_ts) FROM tel_rollup_run WHERE status = 'ok'"
_START_RUN_SQL: Final[str] = (
    "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts, sessions_built,"
    " status, error) VALUES (?, ?, NULL, ?, ?, 0, ?, NULL)"
)
_FINISH_RUN_SQL: Final[str] = (
    "UPDATE tel_rollup_run SET finished_at = ?, sessions_built = ?, status = ?, error = ?"
    " WHERE id = ?"
)
_ALL_SESSIONS_SQL: Final[str] = "SELECT session_id FROM tel_session ORDER BY started_at, session_id"
_UNSEALED_DAYS_SQL: Final[str] = (
    "SELECT DISTINCT day FROM tel_invocation WHERE session_id = ? AND t0 >= ?"
)


@dataclass(frozen=True, slots=True)
class RollupSummary:
    """What one `rollup` run did.

    `run_id`, `from_ts`, `to_ts` and `status` are the values of its `tel_rollup_run` row.
    `sessions_built` counts the sessions that were selected and rebuilt (not the rows written).
    The rest are the counts of the steps: install events created, alias rows rewritten, skill
    versions added, stored measure windows upserted and daily rows written.
    """

    run_id: str
    from_ts: str
    to_ts: str
    sessions_built: int
    status: str
    installs_created: int
    aliases_merged: int
    skill_versions_added: int
    windows: int
    daily: int


@dataclass(frozen=True, slots=True)
class _Feeds:
    """The results of the three feeds that run before the sessions are built."""

    installs_created: int
    aliases_merged: int
    alias_days: frozenset[str]
    skill_versions_added: int


def _starting_point(conn: sqlite3.Connection, since: str | None) -> str:
    """`since` when given, else the end of the last `ok` run minus the slack, else the epoch."""
    if since is not None:
        return norm_ts(since)
    last_ok = conn.execute(_LAST_OK_SQL).fetchone()[0]
    if last_ok is None:
        return EPOCH_TS
    return format_utc_ms(max(0, parse_utc(str(last_ok)) - LATE_SLACK_MS))


def _start_run(conn: sqlite3.Connection, *, from_ts: str, to_ts: str) -> str:
    """Insert the `running` row in a transaction of its own (a crash leaves it visible)."""
    run_id = new_ulid()
    with transaction(conn):
        conn.execute(_START_RUN_SQL, (run_id, to_ts, from_ts, to_ts, _RUNNING))
    return run_id


def _finish_run(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    finished_at: str,
    sessions_built: int,
    status: str,
    error: str | None = None,
) -> None:
    with transaction(conn):
        conn.execute(_FINISH_RUN_SQL, (finished_at, sessions_built, status, error, run_id))


def _record_failure(
    conn: sqlite3.Connection, run_id: str, *, finished_at: str, sessions_built: int, error: str
) -> None:
    """Mark the run `failed`; a database error here must not hide the error that got us here."""
    with contextlib.suppress(sqlite3.Error, TelemetryError):
        _finish_run(
            conn,
            run_id,
            finished_at=finished_at,
            sessions_built=sessions_built,
            status=_FAILED,
            error=error,
        )


def _run_feeds(
    conn: sqlite3.Connection,
    cfg: DeriveConfig,
    identity: InstallIdentity | None,
    pseudonym_key: bytes | None,
) -> _Feeds:
    """Steps 1 to 3 of decision D12: the install drain, the alias merge, the skill versions."""
    drained = drain_installs(conn, identity=identity, pseudonym_key=pseudonym_key, now=cfg.now)
    merged = merge_aliases(conn)
    versions = sync_skill_versions(conn)
    return _Feeds(
        installs_created=drained.created,
        aliases_merged=merged.rows,
        alias_days=merged.invocation_days,
        skill_versions_added=versions,
    )


def _select_sessions(
    conn: sqlite3.Connection, *, full: bool, from_ts: str, cfg: DeriveConfig
) -> list[str]:
    """Every session by (started_at, session_id) for a full run, else the dirty ones."""
    if full:
        return [str(row[0]) for row in conn.execute(_ALL_SESSIONS_SQL)]
    return dirty_sessions(conn, from_ts, cfg)


def _rebuild_session(
    conn: sqlite3.Connection, session_id: str, cfg: DeriveConfig
) -> frozenset[str]:
    """Rebuild one session; the days its old unsealed rows had plus the days of the rows built.

    The old days are read first because the rebuild deletes those rows, and a day that loses all
    its rows still has to be recomputed. A sealed row is never rebuilt (`write_invocations`).
    """
    old_days = {str(row[0]) for row in conn.execute(_UNSEALED_DAYS_SQL, (session_id, cfg.horizon))}
    built = build_invocations(conn, [session_id], cfg)
    return frozenset(old_days | {row.day for row in built})


def _emit_completed(
    sink: EventSink, *, run_id: str, from_ts: str, to_ts: str, sessions_built: int, status: str
) -> None:
    sink.emit(
        ROLLUP_COMPLETED_EVENT,
        {
            "run_id": run_id,
            "from_ts": from_ts,
            "to_ts": to_ts,
            "sessions_built": sessions_built,
            "status": status,
        },
    )


def rollup(
    conn: sqlite3.Connection,
    *,
    since: str | None,
    cfg: DeriveConfig,
    full: bool = False,
    identity: InstallIdentity | None = None,
    pseudonym_key: bytes | None = None,
    sink: EventSink = NULL_SINK,
) -> RollupSummary:
    """Run the whole rollup once (see the module text for the steps, the run row and the event)."""
    if conn.in_transaction:
        raise ValueError("connection is already in a transaction")
    to_ts = norm_ts(cfg.now)
    from_ts = _starting_point(conn, since)
    run_id = _start_run(conn, from_ts=from_ts, to_ts=to_ts)
    sessions_built = 0
    status = _FAILED  # stays so for an error and for an interrupt; set to ok at the very end
    try:
        feeds = _run_feeds(conn, cfg, identity, pseudonym_key)
        touched = set(feeds.alias_days)
        for session_id in _select_sessions(conn, full=full, from_ts=from_ts, cfg=cfg):
            touched.update(_rebuild_session(conn, session_id, cfg))
            sessions_built += 1
        refreshed = refresh_measures(conn, touched_days=sorted(touched), now=cfg.now)
        _finish_run(conn, run_id, finished_at=to_ts, sessions_built=sessions_built, status=_OK)
        status = _OK
    except Exception as exc:
        _record_failure(
            conn, run_id, finished_at=to_ts, sessions_built=sessions_built, error=type(exc).__name__
        )
        raise
    finally:
        _emit_completed(
            sink,
            run_id=run_id,
            from_ts=from_ts,
            to_ts=to_ts,
            sessions_built=sessions_built,
            status=status,
        )
    return RollupSummary(
        run_id=run_id,
        from_ts=from_ts,
        to_ts=to_ts,
        sessions_built=sessions_built,
        status=status,
        installs_created=feeds.installs_created,
        aliases_merged=feeds.aliases_merged,
        skill_versions_added=feeds.skill_versions_added,
        windows=refreshed.windows,
        daily=refreshed.daily,
    )
