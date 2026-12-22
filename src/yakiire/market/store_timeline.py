"""The timeline of a plugin read back from the module's own tables (S02 5.7, OD-W2-32 A).

Four of the signals a gate reads are owned by this section: when a plugin was first released, when
its content hash was first seen, when it entered its tier and its last weekly quality composites.
`read_timeline` fills them from `mk_plugin_versions`, `mk_tier_transitions` and
`mk_quality_scores`; `apply_timeline` lays them over the `GateEvidence` a signal source returned,
which leaves the other signals exactly as the source gave them.

Plain SQL over an open `sqlite3.Connection`. Nothing here writes, commits, reads the clock or makes
an id. A stamp stored in a table is `YYYY-MM-DDTHH:MM:SSZ` and is returned as an aware UTC
datetime; a stored value that is not of that form raises `StoreError` (exit 2) and names the key.

- `first_released_at` is the earliest `first_released_at` of any version of the plugin.
- `hash_first_seen_at` is the earliest `first_released_at` of a version of the plugin that has the
  given content hash (bare or `sha256:` form), so a re-release of the same tree does not restart
  the soak clock (gate C2).
- `tier_entered_at` is the `decided_at` of the newest transition of the plugin that is not
  lateral: an `initial`, a `graduation` or a `demotion` changes the tier, a lateral move (area
  only) does not. "Newest" is ingest order (the order of `release_id`), the one rule every reader of
  the stored releases uses (`sync_rows.newest_release_id`); a plugin has at most one transition per
  release, so the order is complete.
- `weekly_quality` is the last `weeks` stored weekly scores of the plugin, ASCENDING by week.
- A plugin with no stored version gives an all-None timeline with no weeks, not an error: the
  gates then see no evidence, which they already treat as not met.
- `current_plugins` lists the plugins of the newest stored release of a marketplace, by plugin
  name; it is what `score` and `gates --all` walk.
"""

import sqlite3
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from typing import Any, Final

from yakiire.market.gate_models import GateEvidence, WeeklyQuality
from yakiire.market.index import TIMESTAMP_FORMAT
from yakiire.market.index_read import bare_hash
from yakiire.market.store import StoreError
from yakiire.market.sync_rows import newest_release_id

__all__ = ["CurrentPlugin", "Timeline", "apply_timeline", "current_plugins", "read_timeline"]

DEFAULT_WEEKS: Final = 8
_LATERAL: Final = "lateral"
_STAMP_FIELDS: Final = ("first_released_at", "hash_first_seen_at", "tier_entered_at")

_FIRST_RELEASED: Final = "SELECT MIN(first_released_at) FROM mk_plugin_versions WHERE plugin = ?"
_HASH_FIRST_SEEN: Final = (
    "SELECT MIN(first_released_at) FROM mk_plugin_versions WHERE plugin = ? AND content_hash = ?"
)
_TIER_ENTERED: Final = (
    "SELECT decided_at FROM mk_tier_transitions WHERE plugin = ? AND kind <> ?"
    " ORDER BY release_id DESC LIMIT 1"
)
_LAST_WEEKS: Final = (
    "SELECT week_start, composite, provisional FROM ("
    " SELECT week_start, composite, provisional FROM mk_quality_scores WHERE plugin = ?"
    " ORDER BY week_start DESC LIMIT ?) ORDER BY week_start ASC"
)
_CURRENT: Final = (
    "SELECT e.plugin, e.version, v.content_hash, e.tier, e.area FROM mk_release_entries AS e"
    " JOIN mk_plugin_versions AS v ON v.plugin = e.plugin AND v.version = e.version"
    " WHERE e.release_id = ? ORDER BY e.plugin"
)


@dataclass(frozen=True, slots=True)
class Timeline:
    """What this section's tables say about one plugin; a missing stamp is None."""

    first_released_at: datetime | None
    hash_first_seen_at: datetime | None
    tier_entered_at: datetime | None
    weekly_quality: tuple[WeeklyQuality, ...]


@dataclass(frozen=True, slots=True)
class CurrentPlugin:
    """One plugin of the newest stored release; the hash is bare hex, the area may be None."""

    plugin: str
    version: str
    content_hash: str
    tier: str
    area: str | None


def _stamp(key: str, text: object) -> datetime | None:
    if text is None:
        return None
    try:
        return datetime.strptime(str(text), TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise StoreError(f"{key} holds a value that is not a UTC timestamp") from None


def _week(row: sqlite3.Row | tuple[Any, ...]) -> WeeklyQuality:
    try:
        week_start = date.fromisoformat(str(row[0]))
    except ValueError:
        raise StoreError("week_start holds a value that is not a date") from None
    composite = None if row[1] is None else float(row[1])
    return WeeklyQuality(week_start=week_start, composite=composite, provisional=bool(row[2]))


def current_plugins(conn: sqlite3.Connection, marketplace: str) -> tuple[CurrentPlugin, ...]:
    """The plugins of the newest stored release of `marketplace`, by name; `()` if none yet."""
    release_id = newest_release_id(conn, marketplace)
    if release_id is None:
        return ()
    return tuple(
        CurrentPlugin(
            plugin=str(row[0]),
            version=str(row[1]),
            content_hash=bare_hash(str(row[2])),
            tier=str(row[3]),
            area=None if row[4] is None else str(row[4]),
        )
        for row in conn.execute(_CURRENT, (release_id,))
    )


def read_timeline(
    conn: sqlite3.Connection, plugin: str, content_hash: str, *, weeks: int = DEFAULT_WEEKS
) -> Timeline:
    """The timeline of `plugin` for the tree `content_hash`; reads only, never commits."""
    if isinstance(weeks, bool) or not isinstance(weeks, int) or weeks < 1:
        raise StoreError("weeks is not a whole number from 1")
    bare = bare_hash(content_hash)
    first = conn.execute(_FIRST_RELEASED, (plugin,)).fetchone()
    seen = conn.execute(_HASH_FIRST_SEEN, (plugin, bare)).fetchone()
    entered = conn.execute(_TIER_ENTERED, (plugin, _LATERAL)).fetchone()
    return Timeline(
        first_released_at=_stamp("first_released_at", first[0]),
        hash_first_seen_at=_stamp("hash_first_seen_at", seen[0]),
        tier_entered_at=None if entered is None else _stamp("tier_entered_at", entered[0]),
        weekly_quality=tuple(_week(row) for row in conn.execute(_LAST_WEEKS, (plugin, weeks))),
    )


def apply_timeline(ev: GateEvidence, tl: Timeline) -> GateEvidence:
    """`ev` with the timeline fields of `tl` laid over it; a None field of `tl` changes nothing.

    The weeks are replaced only when `tl` holds some. Every other field of `ev` is kept, and `ev`
    itself is not changed.
    """
    changes: dict[str, Any] = {
        name: value for name in _STAMP_FIELDS if (value := getattr(tl, name)) is not None
    }
    if tl.weekly_quality:
        changes["weekly_quality"] = tl.weekly_quality
    return replace(ev, **changes)
