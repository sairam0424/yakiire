"""Writers of `tel_session` and `tel_user_alias` for the S05 pipeline (milestone M1).

Plain SQL over a `sqlite3.Connection` the caller owns: nothing here commits, the store runs every
ingest inside one `BEGIN IMMEDIATE` transaction and these functions take part in it.

The session row is a merge, not a log. `upsert_session` is ONE `INSERT ... ON CONFLICT DO UPDATE`
whose result does not depend on the order in which the records of a session arrive:

* `started_at` is the minimum and `last_event_at` the maximum.
* `agent`: a known agent beats `unknown`, otherwise the smaller name wins (`merge_agent`).
* `agent_version` and `team_key`: the smaller non-NULL value (compared as text, not parsed).
* `is_eval`, `has_hook`, `has_otel`: OR-ed, a later record never clears a flag.
* `ended_at`: the latest non-NULL value, together with its `end_reason`; on an equal `ended_at`
  the smaller non-NULL reason.
* `user_key` and `user_key_rank`: the lower rank number wins, an equal rank keeps the smaller key.
* `model_first` is never touched here; `refresh_model_first` derives it from the stored events.

Pseudonyms of one person can reach the store from different records (rank 1 `enduser.id`, rank 2
`user.account_uuid`, rank 3 `user.id`). `link_user_aliases` writes `alias -> resolved key` rows so
that a reader can fold them; `add_alias` keeps the alias table flat (an alias always points at a
key that is not itself an alias) and never stores a self alias or a cycle.

PROPOSAL (spec silent): a version or team key is "smaller" by plain text order; the alias target
of a key that is aliased twice is the smaller one; `refresh_model_first` ignores a
`session.started` event that carries no text model. Contradictory evidence (two people claiming
one rank 3 id) is order dependent by design; M2 may revisit it.

Standard library only. No network, no process start. Raw user ids never reach this module: it
sees pseudonyms (`u_` plus 24 hex digits) and no error text carries a value.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from typing import Final

UNKNOWN_AGENT: Final[str] = "unknown"
#: The best and the worst rank of a user id candidate (S05 section 5.3).
MIN_RANK: Final[int] = 1
MAX_RANK: Final[int] = 3
#: The hook and OTel event that carries the model of the first request of a session.
SESSION_STARTED_EVENT: Final[str] = "session.started"

# One statement, so a crash cannot leave a half merged row. Every right hand side reads the OLD
# row (SQL evaluates all assignments of an UPDATE against the row as it was), which is what makes
# `ended_at` and `end_reason` move together. scalar `min`/`max` give NULL when an argument is
# NULL, hence the coalesce wrappers where NULL means "no value yet".
_UPSERT_SESSION_SQL: Final[str] = """
INSERT INTO tel_session (id, session_id, user_key, user_key_rank, team_key, agent, agent_version,
  started_at, last_event_at, ended_at, end_reason, is_eval, has_hook, has_otel)
VALUES (:id, :session_id, :user_key, :user_key_rank, :team_key, :agent, :agent_version,
  :started_at, :last_event_at, :ended_at, :end_reason, :is_eval, :has_hook, :has_otel)
ON CONFLICT(session_id) DO UPDATE SET
  started_at = min(tel_session.started_at, excluded.started_at),
  last_event_at = max(tel_session.last_event_at, excluded.last_event_at),
  agent = CASE
    WHEN tel_session.agent = 'unknown' THEN excluded.agent
    WHEN excluded.agent = 'unknown' THEN tel_session.agent
    WHEN excluded.agent < tel_session.agent THEN excluded.agent
    ELSE tel_session.agent END,
  agent_version = coalesce(min(tel_session.agent_version, excluded.agent_version),
    tel_session.agent_version, excluded.agent_version),
  team_key = coalesce(min(tel_session.team_key, excluded.team_key),
    tel_session.team_key, excluded.team_key),
  user_key = CASE
    WHEN excluded.user_key_rank IS NOT NULL AND (tel_session.user_key_rank IS NULL
      OR excluded.user_key_rank < tel_session.user_key_rank
      OR (excluded.user_key_rank = tel_session.user_key_rank
        AND excluded.user_key < tel_session.user_key))
    THEN excluded.user_key ELSE tel_session.user_key END,
  user_key_rank = CASE
    WHEN excluded.user_key_rank IS NOT NULL AND (tel_session.user_key_rank IS NULL
      OR excluded.user_key_rank < tel_session.user_key_rank
      OR (excluded.user_key_rank = tel_session.user_key_rank
        AND excluded.user_key < tel_session.user_key))
    THEN excluded.user_key_rank ELSE tel_session.user_key_rank END,
  ended_at = coalesce(max(tel_session.ended_at, excluded.ended_at),
    tel_session.ended_at, excluded.ended_at),
  end_reason = CASE
    WHEN excluded.ended_at IS NULL THEN tel_session.end_reason
    WHEN tel_session.ended_at IS NULL OR excluded.ended_at > tel_session.ended_at
      THEN excluded.end_reason
    WHEN excluded.ended_at = tel_session.ended_at
      THEN coalesce(min(tel_session.end_reason, excluded.end_reason),
        tel_session.end_reason, excluded.end_reason)
    ELSE tel_session.end_reason END,
  is_eval = max(tel_session.is_eval, excluded.is_eval),
  has_hook = max(tel_session.has_hook, excluded.has_hook),
  has_otel = max(tel_session.has_otel, excluded.has_otel)
"""

# The earliest `session.started` event that carries a text model, else the earliest API request
# that names one. The order is total: (ts, seq with NULL first, key).
_REFRESH_MODEL_FIRST_SQL: Final[str] = """
UPDATE tel_session SET model_first = coalesce(
  (SELECT m FROM (
     SELECT CASE WHEN json_valid(attrs_json) THEN json_extract(attrs_json, '$.model') END AS m,
       ts, seq, dedupe_key FROM tel_event
     WHERE session_id = :sid AND event_name = :started)
   WHERE typeof(m) = 'text' AND m <> ''
   ORDER BY ts, coalesce(seq, -1), dedupe_key LIMIT 1),
  (SELECT model FROM tel_api_request
   WHERE session_id = :sid AND model IS NOT NULL AND model <> ''
   ORDER BY ts, coalesce(seq, -1), request_key LIMIT 1))
WHERE session_id = :sid
"""


def merge_agent(current: str, incoming: str) -> str:
    """The agent a session keeps after `incoming` meets `current` (the SQL rule, in Python).

    A known agent beats `unknown`; two known agents keep the smaller name; the result does not
    depend on the order of the arguments.
    """
    if current == UNKNOWN_AGENT:
        return incoming
    if incoming == UNKNOWN_AGENT:
        return current
    return min(current, incoming)


def upsert_session(
    conn: sqlite3.Connection,
    *,
    new_id: str,
    session_id: str,
    agent: str,
    agent_version: str | None,
    started_at: str,
    last_event_at: str,
    user_key: str | None,
    user_key_rank: int | None,
    team_key: str | None,
    is_eval: bool,
    has_hook: bool,
    has_otel: bool,
    ended_at: str | None = None,
    end_reason: str | None = None,
) -> None:
    """Insert the session or merge this record into the stored row; see the module docstring.

    `new_id` is used only when the row does not exist yet. `user_key` and `user_key_rank` go
    together (both given, rank 1 to 3, or both None). Nothing is committed.
    """
    if (user_key is None) != (user_key_rank is None):
        raise ValueError("user_key and user_key_rank must be given together")
    if user_key_rank is not None and not MIN_RANK <= user_key_rank <= MAX_RANK:
        raise ValueError("user_key_rank must be between 1 and 3")
    conn.execute(
        _UPSERT_SESSION_SQL,
        {
            "id": new_id,
            "session_id": session_id,
            "user_key": user_key,
            "user_key_rank": user_key_rank,
            "team_key": team_key,
            "agent": agent,
            "agent_version": agent_version,
            "started_at": started_at,
            "last_event_at": last_event_at,
            "ended_at": ended_at,
            "end_reason": end_reason,
            "is_eval": int(is_eval),
            "has_hook": int(has_hook),
            "has_otel": int(has_otel),
        },
    )


def read_session_user(
    conn: sqlite3.Connection, session_id: str
) -> tuple[str | None, int | None] | None:
    """The stored `(user_key, user_key_rank)` of a session, or None when it has no row yet."""
    row = conn.execute(
        "SELECT user_key, user_key_rank FROM tel_session WHERE session_id = ?", (session_id,)
    ).fetchone()
    if row is None:
        return None
    return (row[0], row[1])


def refresh_model_first(conn: sqlite3.Connection, session_id: str) -> None:
    """Set `model_first` from the stored events of the session; no row is created.

    The earliest `session.started` event with a text `model` attribute wins, else the earliest
    `tel_api_request.model`; the order is (ts, seq, key) so it is the same in every arrival order.
    The value is recomputed from the events each time, so calling it twice changes nothing.
    """
    conn.execute(_REFRESH_MODEL_FIRST_SQL, {"sid": session_id, "started": SESSION_STARTED_EVENT})


def _resolve(conn: sqlite3.Connection, key: str) -> str:
    """Follow existing alias rows from `key` to the key they end at (one hop when flat)."""
    seen = {key}
    current = key
    while True:
        row = conn.execute(
            "SELECT user_key FROM tel_user_alias WHERE alias_key = ?", (current,)
        ).fetchone()
        if row is None:
            return current
        following: str = row[0]
        if following in seen:  # a stored cycle cannot be walked out of: stop where we are
            return current
        seen.add(following)
        current = following


def add_alias(conn: sqlite3.Connection, *, new_id: str, alias_key: str, user_key: str) -> bool:
    """Record that `alias_key` is the same person as `user_key`; True iff a row was written.

    The target is first resolved through an existing alias row of `user_key`. No row is stored
    for a self alias or a cycle. When `alias_key` already has a target the smaller one is kept, so
    two writers in either order agree. After a write every alias that pointed at `alias_key` is
    moved to the target, which keeps chains one hop long.
    """
    target = _resolve(conn, user_key)
    if target == alias_key:
        return False
    row = conn.execute(
        "SELECT user_key FROM tel_user_alias WHERE alias_key = ?", (alias_key,)
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO tel_user_alias (id, alias_key, user_key) VALUES (?, ?, ?)",
            (new_id, alias_key, target),
        )
    elif target < row[0]:
        conn.execute(
            "UPDATE tel_user_alias SET user_key = ? WHERE alias_key = ?", (target, alias_key)
        )
    else:
        return False
    conn.execute(
        "UPDATE tel_user_alias SET user_key = ? WHERE user_key = ? AND alias_key <> ?",
        (target, alias_key, target),
    )
    return True


def link_user_aliases(
    conn: sqlite3.Connection,
    *,
    new_ids: Callable[[], str],
    session_id: str,
    previous: tuple[str | None, int | None] | None,
    candidate_keys: Sequence[str],
) -> int:
    """Alias every pseudonym of this record, and the key the session had before it, to the winner.

    Call it right after `upsert_session`, with `previous` read by `read_session_user` BEFORE that
    upsert. The key the session resolved to (read now) is the target; every distinct key of
    `candidate_keys` plus the previous key that differs from it becomes an alias. Returns the
    number of alias rows that were written; 0 when the session has no user key.
    """
    resolved_row = read_session_user(conn, session_id)
    if resolved_row is None or resolved_row[0] is None:
        return 0
    resolved = resolved_row[0]
    keys = set(candidate_keys)
    if previous is not None and previous[0] is not None:
        keys.add(previous[0])
    keys.discard(resolved)
    written = 0
    for key in sorted(keys):
        if add_alias(conn, new_id=new_ids(), alias_key=key, user_key=resolved):
            written += 1
    return written
