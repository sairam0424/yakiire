"""The two small feeds of the telemetry store: install events and skill versions (S05 M1).

`insert_install_event` writes one row of `tel_install_event`, `insert_skill_version` one row of
`tel_skill_version`. Both are plain statements on a connection whose transaction the caller owns
(`TelemetryStore.record_install_event` and `record_skill_version` open it with `BEGIN IMMEDIATE`).
Both are idempotent: a second call with the same unique key writes nothing and returns False.

PROPOSAL (spec silent): the conflict clause is `ON CONFLICT (...) DO NOTHING` on the one unique key
of each table, not `INSERT OR IGNORE`. `OR IGNORE` also swallows a NOT NULL or CHECK violation, so a
broken row would come back as "already there"; the named conflict target lets those raise
`sqlite3.IntegrityError` as they should. The first row of a key is kept (never replaced), so a
replay with other content does not rewrite history.

Privacy: `insert_install_event` takes the already pseudonymized `user_key`. The raw `ev.user_ref`
is never read here, so it cannot reach a statement, a row or an error message.

The install DRAIN (reading `ins_event`) and the `tel_skill_version` feed from `mk_skill_versions`
are M2. Standard library and the shared pipeline types only: no network, no process start.
"""

from __future__ import annotations

import sqlite3
from typing import Final, get_args

from yakiire.telemetry.pipeline_types import InstallAction, InstallEvent, SkillVersion

__all__ = ["INSTALL_ACTIONS", "insert_install_event", "insert_skill_version"]

#: The actions `tel_install_event.action` accepts (store_schema.sql CHECK).
INSTALL_ACTIONS: Final[frozenset[str]] = frozenset(get_args(InstallAction))


def insert_install_event(
    conn: sqlite3.Connection, ev: InstallEvent, new_id: str, user_key: str
) -> bool:
    """Insert one install event; True when it was written, False when its `event_key` was known.

    `user_key` is the pseudonym of the user, never the raw id. An action outside install, update
    and remove is a `ValueError` before any statement runs (the message names the allowed actions,
    not the value).
    """
    if ev.action not in INSTALL_ACTIONS:
        allowed = ", ".join(sorted(INSTALL_ACTIONS))
        raise ValueError(f"the install action must be one of: {allowed}")
    cursor = conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, team_key, agent, skill_key,"
        " action, version, sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (event_key) DO NOTHING",
        (
            new_id,
            ev.event_key,
            ev.ts,
            user_key,
            ev.team_key,
            ev.agent,
            ev.skill_key,
            ev.action,
            ev.version,
            ev.sha256,
        ),
    )
    return cursor.rowcount == 1


def insert_skill_version(conn: sqlite3.Connection, sv: SkillVersion, new_id: str) -> bool:
    """Insert one skill version; True when it was written, False when (skill, version) was known."""
    cursor = conn.execute(
        "INSERT INTO tel_skill_version (id, skill_key, version, sha256, released_at)"
        " VALUES (?, ?, ?, ?, ?) ON CONFLICT (skill_key, version) DO NOTHING",
        (new_id, sv.skill_key, sv.version, sv.sha256, sv.released_at),
    )
    return cursor.rowcount == 1
