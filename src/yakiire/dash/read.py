"""The stored-window reader and the leaderboard ranking shared by `leaders` and the dashboard (S05).

PROPOSAL: this module lives in the `dash` package only because that is the one source folder this
milestone owns; a later wave may move it next to `telemetry.measures`.

`rollup.refresh_measures` stores the team `'*'` only, recomputes every skill at ONE `window_end`
(the date of its `now`) for the agent `'*'` plus the agents seen, and does so for each of the
window lengths `WINDOW_DAYS`. So there is no team parameter here and no stale-skill concept: the
newest `window_end` of a window length is the newest run.

Reading is `SELECT` only, with bound parameters; nothing here begins a transaction or writes.

* `newest_window_end`, `read_windows`, `read_window`: a stored row is decoded exactly as
  `measures.get_measures` does (the identity comes from the row columns, the measure keys from
  `measures_json` minus the six identity names). A row whose `measures_json` is not valid JSON or
  not a JSON object is skipped, never an error. A window length outside `WINDOW_DAYS` is a
  `ValueError`.
* `leader_rows` ranks decoded measures for one of the five `LEADER_KEYS`. Ties are ALWAYS broken
  by `skill_key` in code-point order, never by insertion order, so the result does not depend on
  the order of the input. A measure with no data (None, a missing key, a non-number) ranks last.
  On the `'public'` surface the values come from `measure_display.present`, so a user count below
  the floor of `measures.MIN_GROUP` is the string `'<3'`; such a hidden value ranks below every
  visible number and above no data, and all hidden values tie, so the order can never reveal
  which hidden count is the larger one.

The rows hold database-sourced text (`skill_key`, `quality`) as it is stored: a caller that
prints or renders them applies `printable` and `html.escape` itself.
"""

from __future__ import annotations

import json
import math
import sqlite3
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Final

from yakiire.telemetry.measure_display import HIDDEN, Surface, present
from yakiire.telemetry.measures import ANY, SkillMeasures
from yakiire.telemetry.rollup import WINDOW_LENGTHS

#: The window lengths in days that the rollup stores.
WINDOW_DAYS: Final[tuple[int, ...]] = WINDOW_LENGTHS

#: The five rankings, in the order the dashboard shows them.
LEADER_KEYS: Final[tuple[str, ...]] = ("users", "usage", "cost", "errors", "retention")

# The keys `SkillMeasures.as_dict` adds to the measure keys; a decoded row takes them from its
# columns, so they never come from `measures_json`. Copied from `measures.get_measures` (its own
# set is private); `test_dash_read` pins the two to the same result.
_IDENTITY_NAMES: Final[frozenset[str]] = frozenset(
    {"skill_key", "window_end", "window_days", "agent", "team", "quality"}
)

_NEWEST_END_SQL: Final[str] = "SELECT MAX(window_end) FROM tel_measure_window WHERE window_days = ?"
_WINDOWS_SQL: Final[str] = (
    "SELECT window_end, window_days, skill_key, agent, team, measures_json, quality"
    " FROM tel_measure_window WHERE window_days = ? AND agent = ? AND team = ?"
    " AND window_end = ? ORDER BY skill_key"
)
_ONE_WINDOW_SQL: Final[str] = (
    "SELECT window_end, window_days, skill_key, agent, team, measures_json, quality"
    " FROM tel_measure_window WHERE skill_key = ? AND window_days = ? AND agent = ? AND team = ?"
    " ORDER BY window_end DESC LIMIT 1"
)

# the measure keys each ranking sorts by (the first one is the value shown), largest first
_SORT_FIELDS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "users": ("users",),
        "usage": ("invocations",),
        "cost": ("cost_mean_micros",),
        "errors": ("error_rate", "errors_total"),
        "retention": ("retention_rate",),
    }
)

# the three classes of a cell, in rank order: a visible number, a hidden count, no data
_VISIBLE: Final[int] = 0
_HIDDEN_CLASS: Final[int] = 1
_NO_DATA: Final[int] = 2

_Cell = int | float | str | None
_OrderKey = tuple[int, int | float]
_SortKey = tuple[tuple[_OrderKey, ...], str]


def _check_window_days(window_days: int) -> None:
    if window_days not in WINDOW_DAYS:
        raise ValueError(f"window_days must be one of {WINDOW_DAYS}")


def _decode(row: Sequence[object]) -> SkillMeasures | None:
    """One `tel_measure_window` row as `get_measures` decodes it; a bad row is None."""
    try:
        payload = json.loads(str(row[5]))
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    return SkillMeasures(
        skill_key=str(row[2]),
        window_end=str(row[0]),
        window_days=int(str(row[1])),
        agent=str(row[3]),
        team=str(row[4]),
        quality=str(row[6]),
        data={key: value for key, value in payload.items() if key not in _IDENTITY_NAMES},
    )


def newest_window_end(conn: sqlite3.Connection, window_days: int) -> str | None:
    """The newest `window_end` stored for `window_days` over all rows, or None when none exists."""
    _check_window_days(window_days)
    row = conn.execute(_NEWEST_END_SQL, (window_days,)).fetchone()
    return None if row is None or row[0] is None else str(row[0])


def read_windows(
    conn: sqlite3.Connection, *, window_days: int, agent: str = ANY
) -> list[SkillMeasures]:
    """Every skill of the newest stored window of `window_days` for `agent`, by `skill_key`.

    Only the team `'*'` is stored. Rows of an older `window_end` are not returned, and a row that
    cannot be decoded is skipped.
    """
    newest = newest_window_end(conn, window_days)
    if newest is None:
        return []
    rows = conn.execute(_WINDOWS_SQL, (window_days, agent, ANY, newest)).fetchall()
    decoded = (_decode(row) for row in rows)
    return sorted((m for m in decoded if m is not None), key=lambda m: m.skill_key)


def read_window(
    conn: sqlite3.Connection, skill_key: str, *, window_days: int, agent: str = ANY
) -> SkillMeasures | None:
    """The newest stored window of one skill for `agent` (team `'*'`), or None.

    One query, so a page build never decodes every row once per page. The newest row of the skill
    that cannot be decoded gives None, as in `measures.get_measures`.
    """
    _check_window_days(window_days)
    row = conn.execute(_ONE_WINDOW_SQL, (skill_key, window_days, agent, ANY)).fetchone()
    return None if row is None else _decode(row)


def _cell(value: object) -> _Cell:
    """A stored value as a ranking cell: a finite number, the hidden marker or None (no data)."""
    if isinstance(value, str):
        return HIDDEN if value == HIDDEN else None
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _order_key(cell: _Cell) -> _OrderKey:
    """Sorts a visible number by value (largest first), then all hidden cells, then no data."""
    if cell is None:
        return (_NO_DATA, 0)
    if isinstance(cell, str):
        return (_HIDDEN_CLASS, 0)
    return (_VISIBLE, -cell)


def _sort_key(shown: Mapping[str, object], fields: tuple[str, ...], skill_key: str) -> _SortKey:
    return (tuple(_order_key(_cell(shown.get(field))) for field in fields), skill_key)


def leader_rows(
    windows: Sequence[SkillMeasures], *, by: str, surface: Surface, limit: int
) -> list[dict[str, object]]:
    """The top `limit` skills of `windows` ranked by `by` (one of `LEADER_KEYS`) for `surface`.

    Each row is `{rank, skill_key, quality, value, invocations, users}` with `rank` counting from
    1; `value` is the measure of `by` (the invocations for `usage`). The sort keys, largest first:
    users; invocations; `cost_mean_micros`; `error_rate` then `errors_total`; `retention_rate`.
    Ties go by `skill_key` ascending. The input is not changed. An unknown `by` or `surface` and a
    `limit` below 1 are a `ValueError`.
    """
    fields = _SORT_FIELDS.get(by)
    if fields is None:
        raise ValueError(f"by must be one of {LEADER_KEYS}")
    if surface not in ("owner", "public"):
        raise ValueError("surface must be 'owner' or 'public'")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    entries = [(m, present(m, surface)) for m in windows]
    entries.sort(key=lambda entry: _sort_key(entry[1], fields, entry[0].skill_key))
    return [
        {
            "rank": rank,
            "skill_key": m.skill_key,
            "quality": m.quality,
            "value": _cell(shown.get(fields[0])),
            "invocations": _cell(shown.get("invocations")),
            "users": _cell(shown.get("users")),
        }
        for rank, (m, shown) in enumerate(entries[:limit], start=1)
    ]
