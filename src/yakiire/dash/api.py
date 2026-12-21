"""The payload functions of the dashboard API (S05): pure reads that return JSON-safe dicts.

The held HTTP routes (OD-W2-4) will call exactly these functions, and the static page builder
uses them too. Each takes a connection opened with `store.open_store_readonly`, writes nothing,
begins no transaction and imports no HTTP or Typer code. All SQL is parameterised: a skill key or
an agent name is only ever a bound value.

Routes of the held server: `GET /api/v1/skills?by=users&days=28`,
`GET /api/v1/skills/{skill_key}/measures?days=28&agent=*`, `GET /api/v1/health`, `GET /healthz`.

* Every payload is a plain dict that `json.dumps(..., allow_nan=False)` accepts: a stored number
  that is not finite (a damaged row) becomes None.
* Every user count and every ratio built from one goes through `measure_display.present(m,
  'public')`, so a value below the floor is the string `'<3'`. Rankings read the same public view,
  so a hidden count never decides an order.
* A bad argument (a ranking, window length or limit outside the allowed values, a malformed day)
  is a `ValueError` raised before the database is touched; the server answers 400.

Text from the database (skill keys, agents, qualities) is returned as stored; a caller that
prints or renders it applies `printable` and `html.escape` itself.
"""

from __future__ import annotations

import math
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import date, timedelta
from typing import Final

from yakiire.dash.health import read_health
from yakiire.dash.read import (
    LEADER_KEYS,
    WINDOW_DAYS,
    leader_rows,
    newest_window_end,
    read_window,
    read_windows,
)
from yakiire.telemetry.measure_display import present
from yakiire.telemetry.measures import ANY, SkillMeasures, make_window

#: The version of every payload shape in this module.
API_SCHEMA: Final[int] = 1
#: Rows of a ranking when the caller gives no limit, and the most it may ask for.
DEFAULT_LIMIT: Final[int] = 50
MAX_LIMIT: Final[int] = 200

# the measures a ranking row shows besides its rank, key and quality
_SKILL_FIELDS: Final[tuple[str, ...]] = (
    "invocations",
    "usage_excl_nested",
    "users",
    "retention_rate",
    "cost_mean_micros",
    "error_rate",
    "errors_total",
)
# `users` of the daily table is never selected: a per-day count below the floor must not leak
_DAILY_SQL: Final[str] = (
    "SELECT day, invocations, cost_sum_micros, cost_n, error_inv FROM tel_measure_daily"
    " WHERE skill_key = ? AND agent = ? AND day >= ? AND day <= ?"
)


def _require_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return value


def _require_text(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _check_days(days: object) -> int:
    value = _require_int("days", days)
    if value not in WINDOW_DAYS:
        raise ValueError(f"days must be one of {WINDOW_DAYS}")
    return value


def _check_limit(limit: object) -> int:
    value = _require_int("limit", limit)
    if not 1 <= value <= MAX_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_LIMIT}")
    return value


def _json_safe(value: object) -> object:
    """A copy of a decoded JSON value in which every float that is not finite is None."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_json_safe(item) for item in value]
    return value


def _safe_mapping(shown: Mapping[str, object]) -> dict[str, object]:
    return {str(key): _json_safe(item) for key, item in shown.items()}


def _skill_entry(rank: object, m: SkillMeasures) -> dict[str, object]:
    shown = _safe_mapping(present(m, "public"))
    return {
        "rank": rank,
        "skill_key": m.skill_key,
        "quality": m.quality,
        **{field: shown.get(field) for field in _SKILL_FIELDS},
    }


def skills_payload(
    conn: sqlite3.Connection,
    *,
    by: str = "users",
    days: int = 28,
    limit: int = DEFAULT_LIMIT,
    agent: str = ANY,
) -> dict[str, object]:
    """The ranked skills of the newest stored `days`-day window, as the public surface shows them.

    `by` is one of `read.LEADER_KEYS`, `days` one of `read.WINDOW_DAYS`, `limit` is 1 to
    `MAX_LIMIT`; anything else is a `ValueError`. `window_end` is the newest stored end of that
    window length, or None when none is stored (then `skills` is empty). A skill with a hidden
    count ranks below every visible one, and hidden ties go by `skill_key`.
    """
    if by not in LEADER_KEYS:
        raise ValueError(f"by must be one of {LEADER_KEYS}")
    window_days = _check_days(days)
    row_limit = _check_limit(limit)
    agent_name = _require_text("agent", agent)
    windows = read_windows(conn, window_days=window_days, agent=agent_name)
    ranked = leader_rows(windows, by=by, surface="public", limit=row_limit)
    by_key = {m.skill_key: m for m in windows}
    skills = [_skill_entry(row["rank"], by_key[str(row["skill_key"])]) for row in ranked]
    return {
        "schema": API_SCHEMA,
        "by": by,
        "days": window_days,
        "window_end": newest_window_end(conn, window_days),
        "skills": skills,
    }


def skill_measures_payload(
    conn: sqlite3.Connection, skill_key: str, *, days: int = 28, agent: str = ANY
) -> dict[str, object] | None:
    """Every public measure of one skill in its newest stored window, or None when none is stored.

    The result is `{schema, **present(m, 'public')}`: the measure keys plus `skill_key`,
    `window_end`, `window_days`, `agent`, `team` and `quality`. A measure key named `schema` can
    never replace the schema number.
    """
    window_days = _check_days(days)
    agent_name = _require_text("agent", agent)
    key = _require_text("skill_key", skill_key)
    m = read_window(conn, key, window_days=window_days, agent=agent_name)
    if m is None:
        return None
    shown = _safe_mapping(present(m, "public"))
    return {"schema": API_SCHEMA, **{k: v for k, v in shown.items() if k != "schema"}}


def health_payload(conn: sqlite3.Connection, *, now: str) -> dict[str, object]:
    """The health of the stored telemetry at `now` (see `dash.health.Health` for each field)."""
    return {"schema": API_SCHEMA, **read_health(conn, now=now).as_payload()}


def healthz_payload() -> dict[str, object]:
    """The body of `GET /healthz`: the process is up (it says nothing about the database)."""
    return {"ok": True}


def _day_entry(day: str, row: Sequence[object] | None) -> dict[str, object]:
    if row is None:
        return {"day": day, "invocations": 0, "cost_mean_micros": None, "error_rate": None}
    invocations = int(str(row[1]))
    cost_sum, cost_n = row[2], int(str(row[3]))
    cost_mean = None if cost_sum is None or cost_n == 0 else int(str(cost_sum)) / cost_n
    error_rate = None if invocations == 0 else int(str(row[4])) / invocations
    return {
        "day": day,
        "invocations": invocations,
        "cost_mean_micros": cost_mean,
        "error_rate": error_rate,
    }


def daily_series(
    conn: sqlite3.Connection,
    skill_key: str,
    *,
    window_end: str,
    days: int = 28,
    agent: str = ANY,
) -> list[dict[str, object]]:
    """One entry per day of the `days`-day window ending on `window_end`, oldest day first.

    Each entry is `{day, invocations, cost_mean_micros, error_rate}`: the mean cost is the stored
    cost sum over the stored cost count and the error rate is the stored error invocations over
    the invocations; either is None when its denominator is 0. A day without a stored row has 0
    invocations and None for both. The per-day user count is never read.
    """
    window_days = _check_days(days)
    agent_name = _require_text("agent", agent)
    key = _require_text("skill_key", skill_key)
    window = make_window(window_end, window_days)
    stored = {
        str(row[0]): row
        for row in conn.execute(_DAILY_SQL, (key, agent_name, window.start_day, window.end_day))
    }
    first = date.fromisoformat(window.start_day)
    all_days = [(first + timedelta(days=offset)).isoformat() for offset in range(window_days)]
    return [_day_entry(day, stored.get(day)) for day in all_days]
