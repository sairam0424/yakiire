"""Keys, ordinals and the cardinality guard of the invocation writer (S05 milestone M2, 5.4).

This is the first part of the writer of `tel_invocation` rows; the transaction, the write and the
retention of later parts are added to this module. Everything here is a plain function: `inv_key`
and `assign_keys` are pure, `apply_cardinality_guard` reads the table and writes nothing, begins no
transaction and prints nothing.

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
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Sequence
from dataclasses import replace
from typing import Final

from yakiire.telemetry.invocations import SKILLS_PER_USER_DAY, DeriveConfig, Invocation

OTHER_KEY: Final[str] = "other"

_KEY_SEPARATOR: Final[str] = "|"
_KEY_LENGTH: Final[int] = 32
_STORED_KEYS_SQL: Final[str] = (
    "SELECT DISTINCT skill_key, session_id, t0 < ?3 FROM tel_invocation"
    " WHERE coalesce(user_key, '') = ?1 AND day = ?2 AND skill_key <> ?4"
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
