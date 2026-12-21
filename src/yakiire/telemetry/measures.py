"""The skill measures of S05, part 1: window, `SkillMeasures`, nearest rank, measures 1-4 and 11.

This module reads `tel_invocation` (and `tel_session` for reach) and nothing else; it never writes,
begins no transaction, prints nothing and imports no other pipeline module. Part 2 adds the
remaining measures (5 to 10 and 12), `compute_measures` and the stored windows to this file.

Window (D9, spec 5.6). A window is `window_days` calendar days ending on `window_end`
(`YYYY-MM-DD`) inclusive, so its first day is `window_end` minus `window_days - 1` days. A row of
`tel_invocation` counts when its `day` is inside the window and `is_eval = 0` and
`name_redacted = 0`. `agent` and `team` narrow the rows (`'*'` keeps every one; a team filter drops
rows without a team key). A NULL column value is skipped by the measure that reads it. The day
arithmetic goes through `core.clock`, so a bad day or a window before the epoch is a `ValueError`.

Shape of a result (PROPOSALS where the spec is silent). A COUNT over no rows is 0 (no invocations
is a fact). A mean, a percentile or a ratio with nothing to divide is None, never 0 (D9). A
collection over no rows is empty: `co_use` is `[]`, `agents` and `coverage` are `{}`. Every key of
a measure is present in every result, so a reader never tests for a missing key.

Counts and ratios (spec 5.6):

* measure 1 `usage`: `invocations` (every kind), `inv_agent`, `inv_user`, `inv_nested`,
  `usage_excl_nested` (every row whose kind is not `nested`), `users` (distinct non-NULL
  `user_key`), `sessions` (distinct `session_id`);
* measure 2 `retention`: `retained_users` = users with rows on at least `RETENTION_DAYS` distinct
  days of the window; `retention_rate` = `retained_users / users`;
* measure 3 `reach`: `active_users` = distinct non-NULL `user_key` of non-eval sessions whose
  `started_at` day lies in the window (the same agent and team filters), `reach = users /
  active_users`;
* measure 4 `co_use`: for each other skill, `sessions_both` = sessions of the window that hold both
  skills, `jaccard = both / (sessions_s + sessions_t - both)` as the raw float; pairs under
  `MIN_SUPPORT` sessions are dropped and at most `CO_USE_TOP` stay, ordered by
  `(-sessions_both, -jaccard, skill)`. The other skill is any skill key of the filtered rows,
  including the guard bucket `other` (the spec says "per other skill"); a PROPOSAL, not a rule;
* measure 11 `agent`: `agents` = invocations per agent and `coverage` per agent = `inferred` when
  every row of that agent has kind `inferred`, else `hook` when any row has quality `full`,
  `degraded` or `hook_only`, else `otel` (D-S05-17).

Percentiles are nearest rank (`nearest_rank`, D17). Ties are broken by content (skill key, count),
never by id or insertion order, so two runs over equal rows return equal results.

Strings in the results (skill and agent keys) come from the database and are returned as they are;
the display layer prints them through `core.terminal.printable` (S05-12).
"""

from __future__ import annotations

import math
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from yakiire.core.clock import format_utc_ms, parse_utc

#: Distinct days of use that make a user "retained" (spec 5.6 measure 2).
RETENTION_DAYS: Final[int] = 3
#: The default window length in days, also the window of the retention definition.
RETENTION_WINDOW: Final[int] = 28
#: The fewest sessions holding both skills for a co-use pair to be shown (D-S05-22).
MIN_SUPPORT: Final[int] = 3
#: The fewest users for a count to be shown on a non-owner surface (D-S05-22).
MIN_GROUP: Final[int] = 3
#: How many co-use pairs one skill keeps.
CO_USE_TOP: Final[int] = 10
#: The agent or team filter value that keeps every row.
ANY: Final[str] = "*"

_MS_PER_DAY: Final[int] = 86_400_000

_INV_FILTER: Final[str] = (
    "day >= :start AND day <= :end AND is_eval = 0 AND name_redacted = 0"
    " AND (:agent = '*' OR agent = :agent) AND (:team = '*' OR team_key = :team)"
)
_SESSION_FILTER: Final[str] = (
    "is_eval = 0 AND substr(started_at, 1, 10) >= :start AND substr(started_at, 1, 10) <= :end"
    " AND (:agent = '*' OR agent = :agent) AND (:team = '*' OR team_key = :team)"
)
_USAGE_SQL: Final[str] = (
    "SELECT COUNT(*),"
    " COUNT(CASE WHEN kind = 'agent' THEN 1 END),"
    " COUNT(CASE WHEN kind = 'user' THEN 1 END),"
    " COUNT(CASE WHEN kind = 'nested' THEN 1 END),"
    " COUNT(CASE WHEN kind <> 'nested' THEN 1 END),"
    " COUNT(DISTINCT user_key), COUNT(DISTINCT session_id)"
    " FROM tel_invocation WHERE skill_key = :skill AND " + _INV_FILTER
)
_RETENTION_SQL: Final[str] = (
    "SELECT COUNT(*), COALESCE(SUM(days >= :min_days), 0) FROM ("
    "SELECT COUNT(DISTINCT day) AS days FROM tel_invocation"
    " WHERE skill_key = :skill AND user_key IS NOT NULL AND " + _INV_FILTER + " GROUP BY user_key)"
)
_ACTIVE_SQL: Final[str] = (
    "SELECT COUNT(DISTINCT user_key) FROM tel_session WHERE " + _SESSION_FILTER
)
_CO_USE_SQL: Final[str] = (
    "WITH base AS (SELECT DISTINCT session_id, skill_key FROM tel_invocation WHERE "
    + _INV_FILTER
    + "), mine AS (SELECT session_id FROM base WHERE skill_key = :skill),"
    " sizes AS (SELECT skill_key, COUNT(*) AS sessions FROM base GROUP BY skill_key),"
    " pairs AS (SELECT base.skill_key AS skill_key, COUNT(*) AS sessions_both"
    " FROM base JOIN mine ON mine.session_id = base.session_id"
    " WHERE base.skill_key <> :skill GROUP BY base.skill_key)"
    " SELECT pairs.skill_key, pairs.sessions_both, sizes.sessions, (SELECT COUNT(*) FROM mine)"
    " FROM pairs JOIN sizes ON sizes.skill_key = pairs.skill_key"
    " WHERE pairs.sessions_both >= :support"
)
_AGENTS_SQL: Final[str] = (
    "SELECT agent, COUNT(*), COUNT(CASE WHEN kind = 'inferred' THEN 1 END),"
    " COUNT(CASE WHEN quality IN ('full', 'degraded', 'hook_only') THEN 1 END)"
    " FROM tel_invocation WHERE skill_key = :skill AND " + _INV_FILTER + " GROUP BY agent"
)


@dataclass(frozen=True, slots=True)
class Window:
    """The rows a measure reads: the first and last day, the agent and the team (`'*'` = all)."""

    start_day: str
    end_day: str
    agent: str = ANY
    team: str = ANY

    def params(self, **extra: object) -> dict[str, object]:
        """The named SQL parameters of the window filters, plus the given extra ones."""
        return {
            "start": self.start_day,
            "end": self.end_day,
            "agent": self.agent,
            "team": self.team,
            **extra,
        }


@dataclass(frozen=True, slots=True)
class SkillMeasures:
    """The measures of one skill over one window; `data` is a read-only copy of the measure keys."""

    skill_key: str
    window_end: str
    window_days: int
    agent: str
    team: str
    quality: str
    data: Mapping[str, object]

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))

    def as_dict(self) -> dict[str, object]:
        """A new dict: the measure keys, then the identity keys (which win a name clash)."""
        return {
            **self.data,
            "skill_key": self.skill_key,
            "window_end": self.window_end,
            "window_days": self.window_days,
            "agent": self.agent,
            "team": self.team,
            "quality": self.quality,
        }


def make_window(
    window_end: str, window_days: int = RETENTION_WINDOW, agent: str = ANY, team: str = ANY
) -> Window:
    """The window of `window_days` days ending on `window_end` (`YYYY-MM-DD`) inclusive.

    A `window_end` that is not a calendar day in exactly that form, a `window_days` under 1 and a
    window that starts before the epoch are a `ValueError`.
    """
    if window_days < 1:
        raise ValueError("window_days must be at least 1")
    end_ms = parse_utc(window_end + "T00:00:00.000Z")
    if format_utc_ms(end_ms)[:10] != window_end:
        raise ValueError("window_end must be a day in the form YYYY-MM-DD")
    start_day = format_utc_ms(end_ms - (window_days - 1) * _MS_PER_DAY)[:10]
    return Window(start_day=start_day, end_day=window_end, agent=agent, team=team)


def nearest_rank(values: Sequence[int | float], q: float) -> int | float | None:
    """The nearest-rank percentile `v[ceil(q * n) - 1]` of the sorted values; None for no values.

    The product is rounded to 9 places before the ceiling, so float noise (`0.7 * 10` is
    `7.000000000000001`) cannot push the rank one place up. The result is a member of `values`.
    A `q` outside `(0, 1]` and a NaN value are a `ValueError`.
    """
    if not 0 < q <= 1:
        raise ValueError("q must be in the range (0, 1]")
    if any(math.isnan(value) for value in values):
        raise ValueError("values must not contain NaN")
    if not values:
        return None
    ordered = sorted(values)
    return ordered[math.ceil(round(q * len(ordered), 9)) - 1]


def _ratio(numerator: int, denominator: int) -> float | None:
    """`numerator / denominator`, or None when there is nothing to divide by."""
    return numerator / denominator if denominator else None


def measure_usage(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 1: the invocation counts of a skill, split by kind, plus its users and sessions."""
    row = conn.execute(_USAGE_SQL, window.params(skill=skill_key)).fetchone()
    return {
        "invocations": row[0],
        "inv_agent": row[1],
        "inv_user": row[2],
        "inv_nested": row[3],
        "usage_excl_nested": row[4],
        "users": row[5],
        "sessions": row[6],
    }


def measure_retention(
    conn: sqlite3.Connection, skill_key: str, window: Window
) -> dict[str, object]:
    """Measure 2: users on at least `RETENTION_DAYS` distinct days, and their share of all users."""
    row = conn.execute(
        _RETENTION_SQL, window.params(skill=skill_key, min_days=RETENTION_DAYS)
    ).fetchone()
    users, retained = int(row[0]), int(row[1])
    return {"retained_users": retained, "retention_rate": _ratio(retained, users)}


def measure_reach(conn: sqlite3.Connection, window: Window, users: int) -> dict[str, object]:
    """Measure 3: the active users of the window and the share of them that use the skill.

    `users` is the `users` count of measure 1 for the same skill and window.
    """
    active = int(conn.execute(_ACTIVE_SQL, window.params()).fetchone()[0])
    return {"active_users": active, "reach": _ratio(users, active)}


def measure_co_use(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 4: the other skills that share at least `MIN_SUPPORT` sessions, best `CO_USE_TOP`."""
    rows = conn.execute(_CO_USE_SQL, window.params(skill=skill_key, support=MIN_SUPPORT)).fetchall()
    ranked = sorted(
        (
            (int(row[1]), int(row[1]) / (int(row[3]) + int(row[2]) - int(row[1])), str(row[0]))
            for row in rows
        ),
        key=lambda pair: (-pair[0], -pair[1], pair[2]),
    )
    return {
        "co_use": [
            {"skill": skill, "sessions_both": both, "jaccard": jaccard}
            for both, jaccard, skill in ranked[:CO_USE_TOP]
        ]
    }


def measure_agents(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 11: the invocations per agent and how each agent is covered."""
    rows = sorted(
        conn.execute(_AGENTS_SQL, window.params(skill=skill_key)).fetchall(),
        key=lambda row: str(row[0]),
    )
    agents = {str(row[0]): int(row[1]) for row in rows}
    coverage = {str(row[0]): _coverage(int(row[1]), int(row[2]), int(row[3])) for row in rows}
    return {"agents": agents, "coverage": coverage}


def _coverage(rows: int, inferred: int, hooked: int) -> str:
    """`inferred` when every row is inferred, else `hook` when a row came through a hook."""
    if inferred == rows:
        return "inferred"
    return "hook" if hooked else "otel"
