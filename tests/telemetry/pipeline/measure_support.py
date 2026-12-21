"""Shared test support of the S05 measures (M2 unit U11 and later): the T5 oracle of spec section 6.

Plain helpers, no conftest and no guard module. Rows are written by plain SQL straight into the
tables the measures read, and every helper commits, so a connection is never inside a transaction
when a measure runs. It holds: `insert_invocation`, `insert_session`, `insert_install`,
`insert_skill_version`, the T5 fixture builder `build_t5`, and the spec's expected values
`ALPHA_EXPECTED` and `BETA_EXPECTED` (copied from the T5 block of spec 5.6, never computed by the
code under test).

T5 (spec section 6): `window_end` 2026-11-26 (2026-10-30 to 2026-11-26), sessions S1 to S6 where S6
belongs to U4 and holds no skill, every row has agent `claude-code` and quality `full`. The T5
column `cost` is `cost_inv_micros`, `ctx` is `ctx_added_tokens` (`ctx_abs_tokens` stays NULL),
`lat` is `latency_ms`, `err` is `error_count`, `ver` is `skill_version` and `tools` is
`tools_json` written as the builder writes it (sorted keys, compact separators). PROPOSALS where
the spec is silent: the user keys are `U1` to `U4`, a row starts at 10:00 on its day, a session
starts at 10:00 on the day of its first invocation (S6 on 2026-11-26), the team key is NULL, `t1`
equals `t0`, `built_at` is a fixed text and `sha256` of an install is NULL.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Final, NamedTuple

T5_WINDOW_END: Final[str] = "2026-11-26"
T5_AGENT: Final[str] = "claude-code"
BUILT_AT: Final[str] = "2026-11-26T12:00:00.000Z"

# The T5 table of spec section 6, one row per line: inv skill user sess day kind cost lat err ctx
# ver model tools.
_T5_TABLE: Final[str] = """
i1 alpha U1 S1 2026-11-20 agent  100 1000 0 2000 aaaa claude-haiku-5-5  Read:1
i2 alpha U1 S2 2026-11-22 user   200 2000 0 2200 aaaa claude-haiku-5-5  Read:2,Bash:1
i3 alpha U1 S3 2026-11-25 agent  300 3000 1 2400 bbbb claude-haiku-5-5  Bash:2
i4 alpha U2 S4 2026-11-25 agent  400 4000 0 2600 bbbb claude-haiku-5-5  Read:1
i5 alpha U2 S4 2026-11-25 nested 500 5000 2 2800 bbbb claude-sonnet-5-5 -
i6 beta  U1 S1 2026-11-20 user    50  500 0  900 cccc claude-haiku-5-5  -
i7 beta  U3 S5 2026-11-24 agent   70  700 0 1100 cccc claude-haiku-5-5  -
i8 beta  U1 S3 2026-11-25 agent   90  900 0 1300 cccc claude-haiku-5-5  -
i9 beta  U1 S2 2026-11-22 user    60  600 0 1000 cccc claude-haiku-5-5  -
"""


class T5Row(NamedTuple):
    """One line of the T5 table (the column names of the spec, `ctx` is `ctx_added_tokens`)."""

    inv: str
    skill: str
    user: str
    session: str
    day: str
    kind: str
    cost: int
    lat: int
    err: int
    ctx: int
    ver: str
    model: str
    tools: str


def _parse_t5(table: str) -> tuple[T5Row, ...]:
    rows = []
    for line in table.strip().splitlines():
        inv, skill, user, session, day, kind, cost, lat, err, ctx, ver, model, tools = line.split()
        rows.append(
            T5Row(
                inv,
                skill,
                user,
                session,
                day,
                kind,
                int(cost),
                int(lat),
                int(err),
                int(ctx),
                ver,
                model,
                tools,
            )
        )
    return tuple(rows)


T5_ROWS: Final[tuple[T5Row, ...]] = _parse_t5(_T5_TABLE)

# session, user, day it started
T5_SESSIONS: Final[tuple[tuple[str, str, str], ...]] = (
    ("S1", "U1", "2026-11-20"),
    ("S2", "U1", "2026-11-22"),
    ("S3", "U1", "2026-11-25"),
    ("S4", "U2", "2026-11-25"),
    ("S5", "U3", "2026-11-24"),
    ("S6", "U4", "2026-11-26"),
)

# user, action, day: the installs of claude-code for alpha
T5_INSTALLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("U1", "install", "2026-11-01"),
    ("U2", "install", "2026-11-24"),
    ("U3", "install", "2026-11-24"),
    ("U3", "remove", "2026-11-25"),
)

T5_VERSIONS: Final[tuple[tuple[str, str, str], ...]] = (
    ("alpha", "aaaa", "2026-11-01T00:00:00Z"),
    ("alpha", "bbbb", "2026-11-24T00:00:00Z"),
)

ALPHA_EXPECTED: Final[Mapping[str, object]] = {
    "invocations": 5,
    "inv_agent": 3,
    "inv_user": 1,
    "inv_nested": 1,
    "usage_excl_nested": 4,
    "users": 2,
    "sessions": 4,
    "retained_users": 1,
    "retention_rate": 0.5,
    "active_users": 4,
    "reach": 0.5,
    "co_use": [{"skill": "beta", "sessions_both": 3, "jaccard": 0.6}],
    "cost_mean_micros": 300.0,
    "cost_p50_micros": 300,
    "cost_p90_micros": 500,
    "ctx_added_p50": 2400,
    "ctx_added_mean": 2400.0,
    "latency_p50_ms": 3000,
    "latency_p90_ms": 5000,
    "errors_total": 3,
    "inv_with_error": 2,
    "error_rate": 0.4,
    "tools": {"Read": 4, "Bash": 3},
    "models": {"claude-haiku-5-5": 4, "claude-sonnet-5-5": 1},
    "versions": [
        {"version": "bbbb", "invocations": 3, "users": 2},
        {"version": "aaaa", "invocations": 2, "users": 1},
    ],
    "latest_version": "bbbb",
    "share_on_latest": 0.6,
    "agents": {"claude-code": 5},
    "coverage": {"claude-code": "hook"},
    "installs_active": 2,
    "installs_new": 3,
    "installs_removed": 1,
    "adoption": 1.0,
}

BETA_EXPECTED: Final[Mapping[str, object]] = {
    "invocations": 4,
    "users": 2,
    "retained_users": 1,
    "retention_rate": 0.5,
    "reach": 0.5,
    "cost_mean_micros": 67.5,
    "cost_p50_micros": 60,
    "cost_p90_micros": 90,
    "latency_p90_ms": 900,
    "error_rate": 0.0,
    "co_use": [{"skill": "alpha", "sessions_both": 3, "jaccard": 0.6}],
}


def insert_invocation(
    conn: sqlite3.Connection,
    inv_key: str,
    *,
    skill_key: str,
    user_key: str | None,
    session_id: str,
    day: str,
    kind: str = "agent",
    agent: str = T5_AGENT,
    quality: str = "full",
    team_key: str | None = None,
    is_eval: int = 0,
    name_redacted: int = 0,
    cost_inv_micros: int | None = None,
    latency_ms: int | None = None,
    error_count: int | None = None,
    ctx_added_tokens: int | None = None,
    skill_version: str | None = None,
    owner_model: str | None = None,
    tools: Mapping[str, int] | None = None,
) -> None:
    """One `tel_invocation` row with every NOT NULL column filled; `day` is its date, 10:00 UTC."""
    started = f"{day}T10:00:00.000Z"
    conn.execute(
        "INSERT INTO tel_invocation (id, inv_key, session_id, user_key, team_key, agent, skill_key,"
        " name_redacted, kind, skill_version, t0, t1, day, cost_inv_micros, ctx_added_tokens,"
        " owner_model, latency_ms, error_count, tools_json, is_eval, quality, built_at)"
        " VALUES (:id, :key, :session, :user, :team, :agent, :skill, :redacted, :kind, :version,"
        " :t0, :t0, :day, :cost, :ctx, :model, :latency, :errors, :tools, :eval, :quality, :built)",
        {
            "id": f"id-{inv_key}",
            "key": inv_key,
            "session": session_id,
            "user": user_key,
            "team": team_key,
            "agent": agent,
            "skill": skill_key,
            "redacted": name_redacted,
            "kind": kind,
            "version": skill_version,
            "t0": started,
            "day": day,
            "cost": cost_inv_micros,
            "ctx": ctx_added_tokens,
            "model": owner_model,
            "latency": latency_ms,
            "errors": error_count,
            "tools": None
            if tools is None
            else json.dumps(dict(tools), sort_keys=True, separators=(",", ":")),
            "eval": is_eval,
            "quality": quality,
            "built": BUILT_AT,
        },
    )
    conn.commit()


def insert_session(
    conn: sqlite3.Connection,
    session_id: str,
    user_key: str | None,
    day: str,
    *,
    agent: str = T5_AGENT,
    team_key: str | None = None,
    is_eval: int = 0,
) -> None:
    """One `tel_session` row that started at 10:00 UTC on `day`."""
    started = f"{day}T10:00:00.000Z"
    conn.execute(
        "INSERT INTO tel_session (id, session_id, user_key, team_key, agent, started_at,"
        " last_event_at, is_eval, has_hook, has_otel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1)",
        (f"id-{session_id}", session_id, user_key, team_key, agent, started, started, is_eval),
    )
    conn.commit()


def insert_install(
    conn: sqlite3.Connection, user_key: str, skill_key: str, action: str, day: str
) -> None:
    """One `tel_install_event` row of the agent `claude-code` at 10:00 UTC on `day`."""
    conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, agent, skill_key, action)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            f"id-{user_key}-{skill_key}-{action}-{day}",
            f"{user_key}|{skill_key}|{action}|{day}",
            f"{day}T10:00:00.000Z",
            user_key,
            T5_AGENT,
            skill_key,
            action,
        ),
    )
    conn.commit()


def insert_skill_version(
    conn: sqlite3.Connection, skill_key: str, version: str, released_at: str
) -> None:
    """One `tel_skill_version` row."""
    conn.execute(
        "INSERT INTO tel_skill_version (id, skill_key, version, released_at) VALUES (?, ?, ?, ?)",
        (f"id-{skill_key}-{version}", skill_key, version, released_at),
    )
    conn.commit()


def _tools_of(text: str) -> dict[str, int] | None:
    """`Read:1,Bash:2` as a mapping; `-` is no tool call at all (an empty mapping)."""
    if text == "-":
        return {}
    pairs = (part.split(":") for part in text.split(","))
    return {name: int(count) for name, count in pairs}


def build_t5(conn: sqlite3.Connection) -> None:
    """Write the T5 fixture: rows i1 to i9, sessions S1 to S6, the installs and the versions."""
    for row in T5_ROWS:
        insert_invocation(
            conn,
            row.inv,
            skill_key=row.skill,
            user_key=row.user,
            session_id=row.session,
            day=row.day,
            kind=row.kind,
            cost_inv_micros=row.cost,
            latency_ms=row.lat,
            error_count=row.err,
            ctx_added_tokens=row.ctx,
            skill_version=row.ver,
            owner_model=row.model,
            tools=_tools_of(row.tools),
        )
    for session, user, day in T5_SESSIONS:
        insert_session(conn, session, user, day)
    for user, action, day in T5_INSTALLS:
        insert_install(conn, user, "alpha", action, day)
    for skill, version, released in T5_VERSIONS:
        insert_skill_version(conn, skill, version, released)
