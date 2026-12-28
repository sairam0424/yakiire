"""The skill measures of S05: window, `SkillMeasures`, nearest rank and measures 1 to 12.

The measure functions read `tel_invocation` (and `tel_session` for reach, `tel_skill_version` for
measure 10 and `tel_install_event` for measure 12) and nothing else; they never write and begin no
transaction. `compute_measures` merges the twelve measures of one skill and window. The stored
windows (`store_measures`, `rebuild_daily`, `get_measures`, last section of this text) are the only
writers of this module; the module prints nothing and imports `invocations.norm_ts` for the clock.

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

* measure 10 `versions`: one `{version, invocations, users}` per non-NULL `skill_version` of the
  window rows, ordered by `(-invocations, version)`; `latest_version` = the version of
  `tel_skill_version` with the greatest `released_at` for the skill (compared as the stored text,
  one writer; a tie is broken by the greater version name; None without a release row; NOT cut at
  the window: a spec literal); `share_on_latest` = invocations on `latest_version` / invocations
  that carry a version (None without a latest version and without any invocation that has one;
  0.0 when the latest version has no invocation);
* measure 12 `installs`, read at `window_end`: an install event of the skill counts when its day
  (`substr(ts, 1, 10)`, so a timestamp with or without milliseconds works) is not after
  `window_end` and its agent and team pass the filters. `installs_active` = the `(user_key, agent)`
  pairs whose latest event is `install` or `update` (latest = greatest `ts`, a tie broken by the
  greater `event_key`, never by id or insertion order; `ts` is one writer's text, so it compares as
  text); `installs_new` and `installs_removed` = the `install` and the `remove` rows whose day lies
  inside the window (an `update` is not new); `adoption` = the number of users of the skill that
  are also installed users, divided by the number of installed users, where the users of the skill
  are the distinct non-NULL `user_key` of the window rows of measure 1 and the installed users are
  the distinct `user_key` of the active pairs; `adopters` = that first number (D10, so a public
  view can hide adoption without rebuilding it). `adoption` and `adopters` are None when no pair
  is active (D9).

* measure 5 `cost`: over the rows with a non-NULL `cost_inv_micros` (n of them) `cost_mean_micros`
  = sum / n as a float, `cost_p50_micros` and `cost_p90_micros`; `cost_decision_sum_micros`,
  `cost_window_sum_micros` and `cost_tag_sum_micros` sum their column over its non-NULL values. Rows
  of a session without OTel carry no cost, so a skill seen only there has every cost key None;
* measure 6 `context`: `ctx_added_mean` (float) and `ctx_added_p50` over the non-NULL
  `ctx_added_tokens`, `ctx_abs_p50` over the non-NULL `ctx_abs_tokens`;
* measure 7 `latency`: `latency_p50_ms` and `latency_p90_ms` over the non-NULL `latency_ms`,
  `load_p50_ms` over the non-NULL `load_ms`;
* measure 8 `errors`: `errors_total` = sum of `error_count` (NULLs skipped), `inv_with_error` = rows
  with `error_count >= 1`, `error_rate = inv_with_error / invocations` where `invocations` counts
  EVERY row of the window (a ratio of invocation counts, not a user count). `errors_total` and
  `error_rate` are None when no row carries an error count (D9: no data is None, never 0; a
  PROPOSAL where the spec only names the zero-invocation case);
* measure 9 `tools` and `models`: `tools` sums the parsed `tools_json` per tool, `models` counts
  the invocations per `owner_model` (NULL skipped); both come ordered by `(-count, name)`. A
  `tools_json` that is not text, not a JSON object, or holds a count that is not an integer of at
  least 1 is skipped as a whole row and never raises (a PROPOSAL; the spec says only "skipped").

Window quality (D18): the worst quality among the rows of the window (the rows every measure
reads), by the order `full` < `degraded` < `otel_only` < `hook_only`; a window without rows is
`full`, so a skill that was never seen is not reported as degraded.

`compute_measures` runs its statements one after the other and begins no transaction (a read
function never does), so a rollup that commits between two of them can show a count and a ratio of
different moments; a caller that needs one snapshot calls it inside its own read transaction.

Stored windows (D11). `store_measures` upserts one `tel_measure_window` row on the key
`(window_end, window_days, skill_key, agent, team)`: the row keeps its id, `measures_json` is
canonical (sorted keys, compact separators, no NaN) and holds `SkillMeasures.as_dict()`, `quality`
is the column, `built_at` is the given `now` in millisecond form. `rebuild_daily` rewrites
`tel_measure_daily` for the given days only: one row per skill for the agent `'*'` and one per
agent, over the rows that count (`is_eval = 0`, `name_redacted = 0`), with a day's rows that no
longer have an invocation deleted. `get_measures` reads the newest stored window of the skill for
the agent `'*'` and the team `'*'`. The two writers run inside the caller's transaction (they begin
and commit none) and running either twice changes nothing but `built_at`.

Percentiles are nearest rank (`nearest_rank`, D17). Ties are broken by content (skill key, count),
never by id or insertion order, so two runs over equal rows return equal results.

Strings in the results (skill and agent keys) come from the database and are returned as they are;
the display layer prints them through `core.terminal.printable` (S05-12).
"""

from __future__ import annotations

import json
import math
import sqlite3
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, cast

from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.core.ids import new_ulid
from yakiire.telemetry.invocations import norm_ts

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
#: The row qualities from the best to the worst; a window takes the worst of its rows (D18).
QUALITY_ORDER: Final[tuple[str, ...]] = ("full", "degraded", "otel_only", "hook_only")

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
_P50: Final[float] = 0.5
_P90: Final[float] = 0.9

#: The numeric columns whose non-NULL values a measure reads; one fixed statement per column.
_VALUE_COLUMNS: Final[tuple[str, ...]] = (
    "cost_inv_micros",
    "ctx_added_tokens",
    "ctx_abs_tokens",
    "latency_ms",
    "load_ms",
)
_VALUES_SQL: Final[Mapping[str, str]] = MappingProxyType(
    {
        column: "SELECT "
        + column
        + " FROM tel_invocation WHERE skill_key = :skill AND "
        + column
        + " IS NOT NULL AND "
        + _INV_FILTER
        for column in _VALUE_COLUMNS
    }
)
#: The cost and latency sums add REAL values: an integer SUM raises once it passes int64, a REAL
#: one does not, and CAST stops at the int64 limits. Exact while the running sum is within 2^53.
_COST_PARTS_SQL: Final[str] = (
    "SELECT CAST(SUM(cost_decision_micros * 1.0) AS INTEGER),"
    " CAST(SUM(cost_window_micros * 1.0) AS INTEGER),"
    " CAST(SUM(cost_tag_micros * 1.0) AS INTEGER)"
    " FROM tel_invocation WHERE skill_key = :skill AND " + _INV_FILTER
)
_ERRORS_SQL: Final[str] = (
    "SELECT COUNT(*), COUNT(error_count), SUM(error_count),"
    " COUNT(CASE WHEN error_count >= 1 THEN 1 END)"
    " FROM tel_invocation WHERE skill_key = :skill AND " + _INV_FILTER
)
_TOOLS_SQL: Final[str] = (
    "SELECT tools_json FROM tel_invocation WHERE skill_key = :skill AND tools_json IS NOT NULL AND "
    + _INV_FILTER
)
_MODELS_SQL: Final[str] = (
    "SELECT owner_model, COUNT(*) FROM tel_invocation"
    " WHERE skill_key = :skill AND owner_model IS NOT NULL AND "
    + _INV_FILTER
    + " GROUP BY owner_model"
)
_VERSIONS_SQL: Final[str] = (
    "SELECT skill_version, COUNT(*), COUNT(DISTINCT user_key) FROM tel_invocation"
    " WHERE skill_key = :skill AND skill_version IS NOT NULL AND "
    + _INV_FILTER
    + " GROUP BY skill_version"
)
_LATEST_VERSION_SQL: Final[str] = (
    "SELECT version FROM tel_skill_version WHERE skill_key = :skill"
    " ORDER BY released_at DESC, version DESC LIMIT 1"
)
_INSTALL_FILTER: Final[str] = (
    "skill_key = :skill AND (:agent = '*' OR agent = :agent) AND (:team = '*' OR team_key = :team)"
)
_INSTALL_STATE_SQL: Final[str] = (
    "SELECT user_key, agent, action FROM tel_install_event WHERE "
    + _INSTALL_FILTER
    + " AND substr(ts, 1, 10) <= :end ORDER BY ts, event_key"
)
_INSTALL_COUNT_SQL: Final[str] = (
    "SELECT COUNT(CASE WHEN action = 'install' THEN 1 END),"
    " COUNT(CASE WHEN action = 'remove' THEN 1 END) FROM tel_install_event WHERE "
    + _INSTALL_FILTER
    + " AND substr(ts, 1, 10) >= :start AND substr(ts, 1, 10) <= :end"
)
_SKILL_USERS_SQL: Final[str] = (
    "SELECT DISTINCT user_key FROM tel_invocation"
    " WHERE skill_key = :skill AND user_key IS NOT NULL AND " + _INV_FILTER
)
#: The install actions that leave a skill installed (a `remove` does not).
_INSTALLED_ACTIONS: Final[frozenset[str]] = frozenset({"install", "update"})
_QUALITIES_SQL: Final[str] = (
    "SELECT DISTINCT quality FROM tel_invocation WHERE skill_key = :skill AND " + _INV_FILTER
)
_UPSERT_WINDOW_SQL: Final[str] = (
    "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, agent, team,"
    " measures_json, quality, built_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (window_end, window_days, skill_key, agent, team) DO UPDATE SET"
    " measures_json = excluded.measures_json, quality = excluded.quality,"
    " built_at = excluded.built_at"
)
_LATEST_WINDOW_SQL: Final[str] = (
    "SELECT window_end, window_days, skill_key, agent, team, measures_json, quality"
    " FROM tel_measure_window WHERE skill_key = ? AND window_days = ? AND agent = '*'"
    " AND team = '*' ORDER BY window_end DESC LIMIT 1"
)
#: The keys `as_dict` adds to the measure keys; `get_measures` takes them from the row instead.
_IDENTITY_KEYS: Final[frozenset[str]] = frozenset(
    {"skill_key", "window_end", "window_days", "agent", "team", "quality"}
)
_DAILY_FILTER: Final[str] = "day = :day AND is_eval = 0 AND name_redacted = 0"
_DAILY_AGGREGATES: Final[str] = (
    "COUNT(*), COUNT(DISTINCT user_key), CAST(SUM(cost_inv_micros * 1.0) AS INTEGER),"
    " COUNT(cost_inv_micros), COUNT(CASE WHEN error_count >= 1 THEN 1 END),"
    " CAST(SUM(latency_ms * 1.0) AS INTEGER), COUNT(latency_ms)"
)
#: One row per skill and agent, then one per skill for the agent `'*'` (its users are counted over
#: every agent, so they are not the sum of the agent rows); an agent literally named `*` is `'*'`.
_DAILY_SQL: Final[str] = (
    "SELECT skill_key, agent, "
    + _DAILY_AGGREGATES
    + " FROM tel_invocation WHERE "
    + _DAILY_FILTER
    + " AND agent <> '*' GROUP BY skill_key, agent UNION ALL SELECT skill_key, '*', "
    + _DAILY_AGGREGATES
    + " FROM tel_invocation WHERE "
    + _DAILY_FILTER
    + " GROUP BY skill_key ORDER BY 1, 2"
)
_DAILY_STALE_SQL: Final[str] = (
    "DELETE FROM tel_measure_daily WHERE day = :day AND NOT EXISTS (SELECT 1 FROM tel_invocation"
    " AS i WHERE i.day = tel_measure_daily.day AND i.skill_key = tel_measure_daily.skill_key"
    " AND i.is_eval = 0 AND i.name_redacted = 0"
    " AND (tel_measure_daily.agent = '*' OR i.agent = tel_measure_daily.agent))"
)
_UPSERT_DAILY_SQL: Final[str] = (
    "INSERT INTO tel_measure_daily (id, day, skill_key, agent, invocations, users,"
    " cost_sum_micros, cost_n, error_inv, latency_sum_ms, latency_n)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (day, skill_key, agent) DO UPDATE SET invocations = excluded.invocations,"
    " users = excluded.users, cost_sum_micros = excluded.cost_sum_micros,"
    " cost_n = excluded.cost_n, error_inv = excluded.error_inv,"
    " latency_sum_ms = excluded.latency_sum_ms, latency_n = excluded.latency_n"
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


def _day_start_ms(day: str, name: str) -> int:
    """The epoch milliseconds at the start of `day`; anything but a `YYYY-MM-DD` day is an error."""
    start_ms = parse_utc(day + "T00:00:00.000Z")
    if format_utc_ms(start_ms)[:10] != day:
        raise ValueError(name + " must be a day in the form YYYY-MM-DD")
    return start_ms


def make_window(
    window_end: str, window_days: int = RETENTION_WINDOW, agent: str = ANY, team: str = ANY
) -> Window:
    """The window of `window_days` days ending on `window_end` (`YYYY-MM-DD`) inclusive.

    A `window_end` that is not a calendar day in exactly that form, a `window_days` under 1 and a
    window that starts before the epoch are a `ValueError`.
    """
    if window_days < 1:
        raise ValueError("window_days must be at least 1")
    end_ms = _day_start_ms(window_end, "window_end")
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


def _values(
    conn: sqlite3.Connection, skill_key: str, window: Window, column: str
) -> list[int | float]:
    """The non-NULL values of one numeric column over the skill's rows in the window."""
    rows = conn.execute(_VALUES_SQL[column], window.params(skill=skill_key)).fetchall()
    return [row[0] for row in rows]


def _mean(values: Sequence[int | float]) -> float | None:
    """The arithmetic mean as a float, or None for no values."""
    return sum(values) / len(values) if values else None


def measure_cost(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 5: the mean and percentiles of the invocation cost, plus the sums of its parts.

    The mean and the percentiles read only the rows that carry a cost (n of them): a NULL cost is
    neither a row of the mean nor a zero in it.
    """
    totals = _values(conn, skill_key, window, "cost_inv_micros")
    parts = conn.execute(_COST_PARTS_SQL, window.params(skill=skill_key)).fetchone()
    return {
        "cost_mean_micros": _mean(totals),
        "cost_p50_micros": nearest_rank(totals, _P50),
        "cost_p90_micros": nearest_rank(totals, _P90),
        "cost_decision_sum_micros": parts[0],
        "cost_window_sum_micros": parts[1],
        "cost_tag_sum_micros": parts[2],
    }


def measure_context(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 6: the context a skill adds (mean and median) and the absolute context (median)."""
    added = _values(conn, skill_key, window, "ctx_added_tokens")
    absolute = _values(conn, skill_key, window, "ctx_abs_tokens")
    return {
        "ctx_added_mean": _mean(added),
        "ctx_added_p50": nearest_rank(added, _P50),
        "ctx_abs_p50": nearest_rank(absolute, _P50),
    }


def measure_latency(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 7: the latency percentiles of an invocation and the median load time."""
    latency = _values(conn, skill_key, window, "latency_ms")
    load = _values(conn, skill_key, window, "load_ms")
    return {
        "latency_p50_ms": nearest_rank(latency, _P50),
        "latency_p90_ms": nearest_rank(latency, _P90),
        "load_p50_ms": nearest_rank(load, _P50),
    }


def measure_errors(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 8: the error total, the invocations with an error and their share of all of them.

    The share divides by every invocation of the window, not by users and not by the rows that
    carry an error count; it is None (like the total) when no row carries one.
    """
    row = conn.execute(_ERRORS_SQL, window.params(skill=skill_key)).fetchone()
    invocations, with_count, total, failing = int(row[0]), int(row[1]), row[2], int(row[3])
    return {
        "errors_total": total,
        "inv_with_error": failing,
        "error_rate": _ratio(failing, invocations) if with_count else None,
    }


def _parse_tools(text: object) -> dict[str, int] | None:
    """A `tools_json` as a mapping of tool name to call count, or None when it is malformed.

    Malformed is: not text, not JSON (including a document nested past the parser's limit), not an
    object, or an object with a count that is not an integer of at least 1. A bool is not a count.
    """
    if not isinstance(text, str):
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    counts: dict[str, int] = {}
    for name, count in parsed.items():
        if type(count) is not int or count < 1:
            return None
        counts[str(name)] = count
    return counts


def _ranked(counts: Mapping[str, int]) -> dict[str, int]:
    """The counts as a new mapping ordered by `(-count, name)`: a tie is broken by the name."""
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def measure_tools(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 9: the tool calls made inside the skill and the models that owned its invocations."""
    calls: dict[str, int] = {}
    for row in conn.execute(_TOOLS_SQL, window.params(skill=skill_key)).fetchall():
        parsed = _parse_tools(row[0])
        for name, count in (parsed or {}).items():
            calls[name] = calls.get(name, 0) + count
    models = {
        str(row[0]): int(row[1])
        for row in conn.execute(_MODELS_SQL, window.params(skill=skill_key)).fetchall()
    }
    return {"tools": _ranked(calls), "models": _ranked(models)}


def measure_versions(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 10: the invocations and users per skill version, the latest release and its share.

    The share divides by the invocations that carry a version, not by every invocation.
    """
    rows = conn.execute(_VERSIONS_SQL, window.params(skill=skill_key)).fetchall()
    counted = sorted(
        ((str(row[0]), int(row[1]), int(row[2])) for row in rows),
        key=lambda item: (-item[1], item[0]),
    )
    released = conn.execute(_LATEST_VERSION_SQL, {"skill": skill_key}).fetchone()
    latest = None if released is None else str(released[0])
    with_version = sum(count for _, count, _ in counted)
    on_latest = sum(count for version, count, _ in counted if version == latest)
    return {
        "versions": [
            {"version": version, "invocations": count, "users": users}
            for version, count, users in counted
        ],
        "latest_version": latest,
        "share_on_latest": None if latest is None else _ratio(on_latest, with_version),
    }


def measure_installs(conn: sqlite3.Connection, skill_key: str, window: Window) -> dict[str, object]:
    """Measure 12: the active installs at `window_end`, the new and removed ones, and adoption.

    `adoption` and `adopters` are None when no `(user_key, agent)` pair is installed; a pair
    that is installed by users who never used the skill gives 0.0 and 0.
    """
    params = window.params(skill=skill_key)
    latest_action: dict[tuple[str, str], str] = {}
    for user, agent, action in conn.execute(_INSTALL_STATE_SQL, params).fetchall():
        latest_action[(str(user), str(agent))] = str(action)
    active = [pair for pair, action in latest_action.items() if action in _INSTALLED_ACTIONS]
    installed_users = {user for user, _ in active}
    new, removed = conn.execute(_INSTALL_COUNT_SQL, params).fetchone()
    adopters: int | None = None
    adoption: float | None = None
    if active:
        skill_users = {str(row[0]) for row in conn.execute(_SKILL_USERS_SQL, params).fetchall()}
        adopters = len(skill_users & installed_users)
        adoption = adopters / len(installed_users)
    return {
        "installs_active": len(active),
        "installs_new": int(new),
        "installs_removed": int(removed),
        "adoption": adoption,
        "adopters": adopters,
    }


def worst_quality(qualities: Iterable[str]) -> str:
    """The worst of the row qualities by `QUALITY_ORDER` (D18); `full` when there is none.

    A quality outside `QUALITY_ORDER` is a `ValueError` whose text does not carry the value.
    """
    rank = {quality: index for index, quality in enumerate(QUALITY_ORDER)}
    worst = 0
    for quality in qualities:
        if quality not in rank:
            raise ValueError("a row quality is not one of " + ", ".join(QUALITY_ORDER))
        worst = max(worst, rank[quality])
    return QUALITY_ORDER[worst]


def window_quality(conn: sqlite3.Connection, skill_key: str, window: Window) -> str:
    """The quality of a window: the worst quality among the rows the measures read (D18)."""
    rows = conn.execute(_QUALITIES_SQL, window.params(skill=skill_key)).fetchall()
    return worst_quality(str(row[0]) for row in rows)


def compute_measures(
    conn: sqlite3.Connection,
    skill_key: str,
    window_end: str,
    window_days: int = RETENTION_WINDOW,
    agent: str = ANY,
    team: str = ANY,
) -> SkillMeasures:
    """The twelve measures of `skill_key` over the `window_days` days ending on `window_end`.

    `agent` and `team` narrow the rows (`'*'` keeps every one). Read only: nothing is written and
    no transaction is begun. A skill without rows gets zero counts and None for every ratio whose
    denominator is zero, every percentile and every mean. An empty `skill_key`, a `window_end` that
    is not a `YYYY-MM-DD` day and a `window_days` under 1 are a `ValueError`.
    """
    if not skill_key:
        raise ValueError("skill_key must not be empty")
    window = make_window(window_end, window_days, agent, team)
    usage = measure_usage(conn, skill_key, window)
    data: dict[str, object] = {
        **usage,
        **measure_retention(conn, skill_key, window),
        **measure_reach(conn, window, cast(int, usage["users"])),
        **measure_co_use(conn, skill_key, window),
        **measure_cost(conn, skill_key, window),
        **measure_context(conn, skill_key, window),
        **measure_latency(conn, skill_key, window),
        **measure_errors(conn, skill_key, window),
        **measure_tools(conn, skill_key, window),
        **measure_versions(conn, skill_key, window),
        **measure_agents(conn, skill_key, window),
        **measure_installs(conn, skill_key, window),
    }
    return SkillMeasures(
        skill_key=skill_key,
        window_end=window_end,
        window_days=window_days,
        agent=agent,
        team=team,
        quality=window_quality(conn, skill_key, window),
        data=data,
    )


def store_measures(conn: sqlite3.Connection, m: SkillMeasures, *, now: str) -> None:
    """Upsert the stored window of `m` (one row per window end, length, skill, agent and team).

    Runs inside the caller's transaction: it begins and commits none. A second call for the same
    key changes the measures, the quality and `built_at` and keeps the row and its id. `now` is
    `...Z` text and `built_at` is written in millisecond form; a bad `now` and a NaN or an infinity
    in the measures are a `ValueError` and nothing is written.
    """
    payload = json.dumps(m.as_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)
    conn.execute(
        _UPSERT_WINDOW_SQL,
        (
            new_ulid(),
            m.window_end,
            m.window_days,
            m.skill_key,
            m.agent,
            m.team,
            payload,
            m.quality,
            norm_ts(now),
        ),
    )


def rebuild_daily(conn: sqlite3.Connection, days: Collection[str]) -> int:
    """Rewrite `tel_measure_daily` for the given `YYYY-MM-DD` days and return the rows written.

    A day gets one row per skill for the agent `'*'` and one per skill and agent, over the rows of
    `tel_invocation` that count (`is_eval = 0`, `name_redacted = 0`): the invocations, the distinct
    non-NULL users, the sum and the count of the non-NULL costs (the sum is NULL without a cost),
    the invocations with an error and the sum and the count of the non-NULL latencies. The rows of
    a day that no longer have an invocation are deleted; days not in `days` are not touched. Runs
    inside the caller's transaction. Every day is checked before the first write, so an unparseable
    day is a `ValueError` and leaves the table as it was.
    """
    ordered = sorted(set(days))
    for day in ordered:
        _day_start_ms(day, "every day")
    written = 0
    for day in ordered:
        conn.execute(_DAILY_STALE_SQL, {"day": day})
        for row in conn.execute(_DAILY_SQL, {"day": day}).fetchall():
            conn.execute(_UPSERT_DAILY_SQL, (new_ulid(), day, *row))
            written += 1
    return written


def get_measures(
    conn: sqlite3.Connection, skill_key: str, window_days: int = RETENTION_WINDOW
) -> SkillMeasures | None:
    """The newest stored window of `skill_key` for the agent `'*'` and the team `'*'`, or None.

    Read only. The identity comes from the row, the quality from its column and the measure keys
    from `measures_json`; a row whose `measures_json` is not a JSON object is None, never an error.
    """
    row = conn.execute(_LATEST_WINDOW_SQL, (skill_key, window_days)).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row[5])
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    return SkillMeasures(
        skill_key=row[2],
        window_end=row[0],
        window_days=row[1],
        agent=row[3],
        team=row[4],
        quality=row[6],
        data={key: value for key, value in payload.items() if key not in _IDENTITY_KEYS},
    )
