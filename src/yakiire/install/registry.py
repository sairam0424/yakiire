"""`InstallRegistry.hash_at` (S03 step 9, AT-S03-33): the source hash in force at a time.

Both sides are parsed with `core.clock.parse_utc` and compared as milliseconds: rows written in
the seconds format and rows written in the millisecond format do not sort the same as text
(`...00Z` sorts after `...00.500Z`), so a text comparison would answer wrongly around the second.
"""

import calendar
import sqlite3
from datetime import UTC, datetime

from yakiire.core.clock import parse_utc

_MS = 1000


def _split(skill_key: str) -> tuple[str | None, str]:
    parts = skill_key.split(":")
    if len(parts) == 1 and parts[0]:
        return None, parts[0]
    if len(parts) == 2 and all(parts):
        return parts[0], parts[1]
    raise ValueError(f"skill_key must be '<skill>' or '<plugin>:<skill>', got {skill_key!r}")


def _epoch_ms(moment: datetime) -> int:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("ts must carry a timezone")
    utc = moment.astimezone(UTC)
    return calendar.timegm(utc.timetuple()) * _MS + utc.microsecond // _MS


class InstallRegistry:
    """Read-only view of the `ins_event` rows that say what was installed when."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def hash_at(self, skill_key: str, ts: datetime) -> str | None:
        """`source_sha256` of the install in force at `ts`; None for a removal, or no row at all.

        The newest `item_installed` or `item_removed` row of the pair at or before `ts` decides,
        by `(ts, id)`, whichever agent wrote it. A row whose `ts` is not a UTC `Z` timestamp is
        ignored (it cannot be placed in time).
        """
        plugin, skill = _split(skill_key)
        limit = _epoch_ms(ts)
        newest: tuple[tuple[int, str], str, str | None] | None = None
        cursor = self._conn.execute(
            "SELECT id, ts, kind, source_sha256 FROM ins_event"
            " WHERE kind IN ('item_installed','item_removed') AND skill = ? AND plugin IS ?",
            (skill, plugin),
        )
        for event_id, stamp, kind, sha in cursor.fetchall():
            try:
                moment = parse_utc(stamp)
            except ValueError:
                continue
            if moment <= limit and (newest is None or (moment, event_id) > newest[0]):
                newest = ((moment, event_id), kind, sha)
        if newest is None or newest[1] != "item_installed":
            return None
        return newest[2]
