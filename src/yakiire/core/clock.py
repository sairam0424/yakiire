"""Time source and the UTC timestamp format (D-GLOBAL-state: ISO-8601, UTC, ending in Z)."""

import calendar
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

_UTC_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$",
)


class Clock(Protocol):
    """Anything that can say how many milliseconds have passed since the Unix epoch."""

    def now_ms(self) -> int: ...


class SystemClock:
    """The wall clock."""

    def now_ms(self) -> int:
        return time.time_ns() // 1_000_000


@dataclass(frozen=True)
class FixedClock:
    """A clock that always returns the same instant; for tests."""

    ms: int

    def now_ms(self) -> int:
        return self.ms


def format_utc_ms(ms: int) -> str:
    """Render epoch milliseconds as `2026-11-26T10:00:03.600Z`."""
    if ms < 0:
        raise ValueError(f"negative timestamp: {ms}")
    seconds, millis = divmod(ms, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=UTC)
    return f"{stamp:%Y-%m-%dT%H:%M:%S}.{millis:03d}Z"


def format_utc_seconds(ms: int) -> str:
    """Render epoch milliseconds as `2026-11-26T10:00:03Z`: the fraction is cut off, not rounded."""
    if ms < 0:
        raise ValueError(f"negative timestamp: {ms}")
    stamp = datetime.fromtimestamp(ms // 1000, tz=UTC)
    return f"{stamp:%Y-%m-%dT%H:%M:%S}Z"


def parse_utc(text: str) -> int:
    """Parse a `...Z` timestamp, with or without a fraction, to epoch milliseconds.

    Fractions longer than three digits are truncated, never rounded.
    """
    match = _UTC_RE.match(text)
    if match is None:
        raise ValueError(f"not a UTC ISO-8601 timestamp ending in Z: {text!r}")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    fraction = (match.group(7) or "").ljust(3, "0")[:3]
    try:
        seconds = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
        datetime(year, month, day, hour, minute, second)  # rejects 31 February and the like
    except ValueError as exc:
        raise ValueError(f"impossible date or time: {text!r}") from exc
    return seconds * 1000 + int(fraction)
