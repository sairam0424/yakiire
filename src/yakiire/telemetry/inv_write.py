"""Keys, ordinals, the guard and the public build of the invocation writer (S05 M2, 5.4).

This is the writer of `tel_invocation` rows; the retention is added to this module by a later part.
Everything here is a plain function: `inv_key` and `assign_keys` are pure, `apply_cardinality_guard`
reads the table and writes nothing, begins no transaction and prints nothing; `transaction` owns one
`BEGIN IMMEDIATE` transaction, `write_invocations` writes inside the transaction of its caller and
`build_invocations` is the public entry that runs stages A to C of spec 5.4 session by session.

Keys (spec 5.4 step 10). `inv_key` is the first 32 hex digits of the SHA-256 of
`session_id|prompt_id|skill_key|kind|ordinal` (a missing prompt id is the empty text). The ordinal
of a row is its 0-based index among the rows of one session with equal (prompt id, skill key,
kind), taken in the order the caller passes, which is the global order of spec 5.4 step 7
(`invocations.step7_key`). The lane is not part of the key (the spec is silent, so the cross-lane
order is the same global sort; a PROPOSAL). The group compares the prompt id as the hash does, so
None and '' form one group and no two rows of a session can get the same key. Residual, not fixed:
the text is joined with a bare `|`, so a session or prompt id that itself contains `|` can build the
same text as a different tuple; the separator is fixed by the spec, and the session id leads the
text, so a clash can only drop a row of the sender's own session.

Cardinality guard (spec 5.4 step 11, D-S05-21). One user can create at most `SKILLS_PER_USER_DAY`
distinct skill keys per day: an attacker or a bug that invents names must not grow the table
without bound. The cap counts per (user key, day), a missing user key being the empty text. The
count starts from the keys that stay in `tel_invocation` whatever this build does: the rows of
other sessions, and the rows of the same session that started before `cfg.horizon`, which are
sealed and never rewritten. The unsealed rows of the session being built are deleted and written
again, so their keys do not count. The rows to check are then walked in the order given: a row keeps
its key when that key is already counted or when fewer than the cap are counted (and then the key
is counted); any other row gets the skill key `other`, which is never counted. The caller applies
the guard FIRST and `assign_keys` SECOND, so that the `other` rows are numbered among themselves
and keep distinct keys. A second call on its own output changes nothing.

Known residual (the spec says the cap is best effort): sessions built at the same time, or in the
order of arrival rather than of time, can each stay under the cap and together pass it; a session
that is rebuilt after later sessions of the same user-day were stored sees their keys first. The
query has no index for (user key, day) and scans `tel_invocation` once per pair; the schema file is
not edited here.

Transaction (convention 4b of the frozen contract). `transaction(conn)` is a context manager. It
raises `ValueError('connection is already in a transaction')` before any statement when the
connection has one open, runs `BEGIN IMMEDIATE`, and commits on a clean exit. After a commit on a
file database it calls `store.tighten_modes`, so the database, `-wal` and `-shm` files stay at mode
0600 (S05-11); an in-memory database skips that step. A busy or locked database (primary result code
5 or 6, or the messages "database is locked" and "database is busy"; raised by the BEGIN, by the
body or by the COMMIT) becomes `StoreBusy` after a rollback. Any other failure rolls back and is
raised unchanged. The busy test is a private copy of the private one in `store`; it reads the
result code with `getattr` because an error raised by hand carries none. A function called inside
the transaction, such as `write_invocations`, begins and commits nothing.

Write and seal (spec 5.4 step 12, D7). `write_invocations` deletes the rows of the session that
started at or after `cfg.horizon`, then inserts the given rows with `INSERT OR IGNORE`, each with a
new ULID and the given `built_at` (in the millisecond form). A row that started before the horizon
is sealed: it is never deleted, never rewritten and never replaced, so a new row with the key of a
stored sealed row is dropped and counted in `kept_sealed`, and an old invocation seen for the first
time is inserted once and is sealed from then on. `kept_sealed` counts every insert that SQLite
ignored because its key was stored; that also covers a second row of the same call with the same
key (the `|` residual of `inv_key` above), which is dropped and never an error.

Documented residual, not fixed: when the raw activation of a sealed invocation was pruned
(`skill_activated` lives 90 days) and the same (session, prompt, skill, kind) group later gets a NEW
activation, its ordinal restarts at 0 and its key can equal the sealed key, so the new row is
dropped. That needs a session older than 90 days that is rebuilt after new events, in practice a
session without a prompt id.

Build (spec 5.4 stages A to C; deviation: the spec names `derive.py`, a shipped forbidden file, so
the entry lives here). `build_invocations(conn, session_ids, cfg)` takes the sessions in the order
given. For each one it opens ONE `transaction` and, inside it, loads the session, finds its
activations, derives the rows, applies the cardinality guard, assigns the keys (the guard comes
FIRST, so the `other` rows are numbered among themselves) and writes with `built_at` set to
`norm_ts(cfg.now)`, never the wall clock. A failure rolls back that session only and is raised
again; the sessions built before it stay committed (a rebuild is idempotent, so the caller can run
the rest again). An id without a `tel_session` row is skipped and deletes nothing. A known session
without events deletes its unsealed rows and keeps the sealed ones. The result lists every row built
(after guard and keys, also the rows left out of the table because a sealed row held their key) in
the order of the ids, then step-7 order, so two builds of the same data return equal lists. A bare
string is a `ValueError` (it would be read as a list of one-character ids); a repeated id is built
again and its rows are listed again. Sealing by the horizon is `write_invocations`: raw rows may be
gone for a sealed invocation, and no rebuild rewrites it (T9, T6(i)).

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
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final

from yakiire.core.ids import new_ulid
from yakiire.telemetry import fileio, store_feeds
from yakiire.telemetry.inv_ownership import derive_invocations
from yakiire.telemetry.invocations import (
    SKILLS_PER_USER_DAY,
    DeriveConfig,
    Invocation,
    find_activations,
    load_session,
    norm_ts,
)
from yakiire.telemetry.pipeline_types import InstallAction, InstallEvent, StoreBusy
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store import tighten_modes

OTHER_KEY: Final[str] = "other"

_KEY_SEPARATOR: Final[str] = "|"
_KEY_LENGTH: Final[int] = 32
_STORED_KEYS_SQL: Final[str] = (
    "SELECT DISTINCT skill_key, session_id, t0 < ?3 FROM tel_invocation"
    " WHERE coalesce(user_key, '') = ?1 AND day = ?2 AND skill_key <> ?4"
)
_BUSY_CODES: Final[frozenset[int]] = frozenset({sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED})
_PRIMARY_CODE_MASK: Final[int] = 0xFF
_BUSY_TEXTS: Final[tuple[str, ...]] = ("database is locked", "database is busy")
_COLUMN_COUNT: Final[int] = 39  # id, the 37 fields of `Invocation`, built_at
_DELETE_SQL: Final[str] = "DELETE FROM tel_invocation WHERE session_id = ? AND t0 >= ?"
_INSERT_SQL: Final[str] = (
    "INSERT OR IGNORE INTO tel_invocation (id, inv_key, session_id, prompt_id, lane, user_key,"
    " team_key, agent, skill_key, plugin_name, skill_source, name_redacted, kind, tool_use_id,"
    " skill_version, skill_sha256, t0, t1, day, batch_size, batch_rank, decision_request_key,"
    " cost_decision_micros, cost_window_micros, cost_inv_micros, cost_tag_micros, ctx_abs_tokens,"
    " ctx_added_tokens, window_requests, owner_model, latency_ms, load_ms, load_failed,"
    " tool_calls, error_count, tools_json, is_eval, quality, built_at) VALUES ("
    + ", ".join(["?"] * _COLUMN_COUNT)
    + ")"
)


def inv_key(session_id: str, prompt_id: str | None, skill_key: str, kind: str, ordinal: int) -> str:
    """The 32 hex digits that name one invocation (see the module text); ordinal below 0 raises."""
    if ordinal < 0:
        raise ValueError("ordinal must not be negative")
    text = _KEY_SEPARATOR.join([session_id, prompt_id or "", skill_key, kind, str(ordinal)])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:_KEY_LENGTH]


def _require_one_session(rows: Sequence[Invocation]) -> None:
    sessions = {row.session_id for row in rows}
    if len(sessions) > 1:
        raise ValueError("rows must belong to one session")


def assign_keys(rows: Sequence[Invocation]) -> list[Invocation]:
    """New rows with `inv_key` set; `rows` are one session in step-7 order and stay untouched.

    A row of a second session is a `ValueError`, raised before any key is built.
    """
    _require_one_session(rows)
    seen: dict[tuple[str, str, str, str], int] = {}
    keyed: list[Invocation] = []
    for row in rows:
        group = (row.session_id, row.prompt_id or "", row.skill_key, row.kind)
        ordinal = seen.get(group, 0)
        seen[group] = ordinal + 1
        keyed.append(
            replace(
                row,
                inv_key=inv_key(row.session_id, row.prompt_id, row.skill_key, row.kind, ordinal),
            )
        )
    return keyed


def _stored_keys(
    conn: sqlite3.Connection, user_key: str, day: str, sessions: frozenset[str], horizon: str
) -> set[str]:
    """The skill keys of this user-day that this build leaves in place (never `other`)."""
    cursor = conn.execute(_STORED_KEYS_SQL, (user_key, day, horizon, OTHER_KEY))
    return {
        str(skill_key)
        for skill_key, session_id, is_sealed in cursor.fetchall()
        if is_sealed or session_id not in sessions
    }


def apply_cardinality_guard(
    conn: sqlite3.Connection, rows: Sequence[Invocation], cfg: DeriveConfig
) -> list[Invocation]:
    """New rows with every key past the per-user-day cap replaced by `other` (see the module text).

    `rows` come in step-7 order. Read only: no statement writes and no transaction begins.
    """
    sessions = frozenset(row.session_id for row in rows)
    counted: dict[tuple[str, str], set[str]] = {}
    guarded: list[Invocation] = []
    for row in rows:
        bucket = (row.user_key or "", row.day)
        if bucket not in counted:
            counted[bucket] = _stored_keys(conn, bucket[0], bucket[1], sessions, cfg.horizon)
        keys = counted[bucket]
        if row.skill_key == OTHER_KEY or row.skill_key in keys:
            guarded.append(row)
        elif len(keys) < SKILLS_PER_USER_DAY:
            keys.add(row.skill_key)
            guarded.append(row)
        else:
            guarded.append(replace(row, skill_key=OTHER_KEY))
    return guarded


def database_path(conn: sqlite3.Connection) -> Path | None:
    """The file of the `main` database of `conn`, None for an in-memory database.

    The one helper that build, rollup and prune use to find the file for `store.tighten_modes`.
    """
    for row in conn.execute("PRAGMA database_list"):
        if row[1] == "main":
            return Path(row[2]) if row[2] else None
    return None


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    """True for SQLite's busy or locked errors (primary result code 5 or 6, extended codes too).

    The message is the fallback for an error that carries no code. Every other operational error,
    such as "no such table", is not busy.
    """
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int) and (code & _PRIMARY_CODE_MASK) in _BUSY_CODES:
        return True
    text = str(exc).lower()
    return any(marker in text for marker in _BUSY_TEXTS)


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Run the body inside ONE `BEGIN IMMEDIATE` transaction and commit it (see the module text).

    A connection that already has a transaction is a `ValueError`, raised before any statement.
    """
    if conn.in_transaction:
        raise ValueError("connection is already in a transaction")
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield
        conn.commit()
    except sqlite3.OperationalError as exc:
        conn.rollback()
        if _is_busy(exc):
            raise StoreBusy(
                f"the telemetry database is busy, retry after {StoreBusy.retry_after} seconds"
            ) from exc
        raise
    except BaseException:
        conn.rollback()
        raise
    database = database_path(conn)
    if database is not None:
        tighten_modes(database)


@dataclass(frozen=True, slots=True)
class WriteSummary:
    """What one `write_invocations` call did: rows deleted, rows inserted, inserts left out."""

    deleted: int
    inserted: int
    kept_sealed: int


def _values(row: Invocation, row_id: str, built_at: str) -> tuple[object, ...]:
    """The bound values of `_INSERT_SQL`, in its column order; booleans become 0 or 1."""
    return (
        row_id,
        row.inv_key,
        row.session_id,
        row.prompt_id,
        row.lane,
        row.user_key,
        row.team_key,
        row.agent,
        row.skill_key,
        row.plugin_name,
        row.skill_source,
        int(row.name_redacted),
        row.kind,
        row.tool_use_id,
        row.skill_version,
        row.skill_sha256,
        row.t0,
        row.t1,
        row.day,
        row.batch_size,
        row.batch_rank,
        row.decision_request_key,
        row.cost_decision_micros,
        row.cost_window_micros,
        row.cost_inv_micros,
        row.cost_tag_micros,
        row.ctx_abs_tokens,
        row.ctx_added_tokens,
        row.window_requests,
        row.owner_model,
        row.latency_ms,
        row.load_ms,
        int(row.load_failed),
        row.tool_calls,
        row.error_count,
        row.tools_json,
        int(row.is_eval),
        row.quality,
        built_at,
    )


def write_invocations(
    conn: sqlite3.Connection,
    session_id: str,
    rows: Sequence[Invocation],
    cfg: DeriveConfig,
    *,
    built_at: str,
) -> WriteSummary:
    """Replace the unsealed invocations of one session with `rows` (see the module text).

    Transaction-less: the caller owns the BEGIN and the commit (see `transaction`). `rows` are keyed
    (`assign_keys`) and belong to `session_id`, else a `ValueError` is raised before any statement,
    as it is for a `built_at` that is not a `...Z` timestamp.
    """
    if any(row.session_id != session_id for row in rows):
        raise ValueError("rows must belong to the session being written")
    stamp = norm_ts(built_at)
    deleted = conn.execute(_DELETE_SQL, (session_id, cfg.horizon)).rowcount
    inserted = 0
    for row in rows:
        inserted += conn.execute(_INSERT_SQL, _values(row, new_ulid(), stamp)).rowcount
    return WriteSummary(deleted=deleted, inserted=inserted, kept_sealed=len(rows) - inserted)


def _build_session(
    conn: sqlite3.Connection, session_id: str, cfg: DeriveConfig, built_at: str
) -> list[Invocation]:
    """Stages A to C for one session, inside the transaction of the caller; [] for an unknown id."""
    session = load_session(conn, session_id)
    if session is None:
        return []
    derived = derive_invocations(session, find_activations(session), cfg)
    keyed = assign_keys(apply_cardinality_guard(conn, derived, cfg))
    write_invocations(conn, session_id, keyed, cfg, built_at=built_at)
    return keyed


def build_invocations(
    conn: sqlite3.Connection, session_ids: Sequence[str], cfg: DeriveConfig
) -> list[Invocation]:
    """Build and write the invocations of the given sessions, one transaction each (module text).

    Returns every row built, in the order of `session_ids` and then step-7 order. A connection with
    an open transaction is a `ValueError` and a busy database is `StoreBusy` (from `transaction`).
    """
    if isinstance(session_ids, str):
        raise ValueError("session_ids must be a sequence of session ids, not one string")
    built_at = norm_ts(cfg.now)
    built: list[Invocation] = []
    for session_id in session_ids:
        with transaction(conn):
            built.extend(_build_session(conn, session_id, cfg, built_at))
    return built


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
