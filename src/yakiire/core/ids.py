"""ULID primary keys (D-GLOBAL-state), monotonic within a process.

A ULID is 26 Crockford base32 characters: a 48-bit millisecond timestamp then 80 random bits.
Rows keyed by ULID sort by creation time, and the outbox cursors of S02 rely on that order, so
two ids made in the same millisecond must still sort in creation order. The generator therefore
increments the random part instead of drawing a new one while the clock has not moved on.
"""

import re
import secrets
import threading
from collections.abc import Callable

from yakiire.core.clock import Clock, SystemClock

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_DECODE = {char: index for index, char in enumerate(_ALPHABET)}
_MAX_RANDOM = (1 << 80) - 1
_MAX_MS = (1 << 48) - 1
_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def _encode(value: int) -> str:
    chars = []
    for _ in range(26):
        chars.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))


class UlidGenerator:
    """Makes ULIDs that never repeat and never sort backwards, even if the clock does."""

    def __init__(
        self,
        clock: Clock | None = None,
        randbits: Callable[[int], int] = secrets.randbits,
    ) -> None:
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._randbits = randbits
        self._lock = threading.Lock()
        self._last_ms = -1
        self._last_random = 0

    def new(self) -> str:
        with self._lock:
            ms = self._clock.now_ms()
            if ms > self._last_ms:
                random_part = self._randbits(80)
            else:
                # Same millisecond, or the clock went backwards: keep the order by counting up.
                ms = self._last_ms
                random_part = self._last_random + 1
                if random_part > _MAX_RANDOM:
                    ms += 1
                    random_part = self._randbits(80)
            if ms > _MAX_MS:
                raise OverflowError("timestamp does not fit in 48 bits")
            self._last_ms, self._last_random = ms, random_part
            return _encode((ms << 80) | random_part)


_DEFAULT = UlidGenerator()


def new_ulid() -> str:
    """A fresh ULID from the process-wide generator."""
    return _DEFAULT.new()


def is_ulid(value: str) -> bool:
    return _ULID_RE.fullmatch(value) is not None


def ulid_timestamp_ms(value: str) -> int:
    """The creation time, in epoch milliseconds, encoded in a ULID."""
    if not is_ulid(value):
        raise ValueError(f"not a ULID: {value!r}")
    result = 0
    for char in value[:10]:
        result = (result << 5) | _DECODE[char]
    return result
