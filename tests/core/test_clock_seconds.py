"""`format_utc_seconds`: the second-precision stamp that goldens without a fraction show.

New file: tests/core/test_clock.py is not edited.
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from yakiire.core.clock import format_utc_ms, format_utc_seconds, parse_utc

# 2026-11-26T10:00:00.000Z, the instant used by the S05 and S01 oracles.
T0_MS = 1_795_687_200_000
MAX_MS = 4_102_444_800_000  # 2100-01-01


def test_the_epoch() -> None:
    assert format_utc_seconds(0) == "1970-01-01T00:00:00Z"


def test_the_golden_instant_has_no_fraction() -> None:
    assert format_utc_seconds(T0_MS) == "2026-11-26T10:00:00Z"


def test_milliseconds_are_truncated_never_rounded() -> None:
    assert format_utc_seconds(T0_MS + 999) == "2026-11-26T10:00:00Z"
    assert format_utc_seconds(T0_MS + 1000) == "2026-11-26T10:00:01Z"
    assert format_utc_seconds(T0_MS - 1) == "2026-11-26T09:59:59Z"


def test_a_negative_stamp_is_refused() -> None:
    with pytest.raises(ValueError, match="negative"):
        format_utc_seconds(-1)


@given(st.integers(min_value=0, max_value=MAX_MS))
def test_it_is_the_millisecond_stamp_without_its_fraction(ms: int) -> None:
    assert format_utc_seconds(ms) == format_utc_ms(ms)[:-5] + "Z"


@given(st.integers(min_value=0, max_value=MAX_MS))
def test_it_round_trips_to_the_whole_second(ms: int) -> None:
    assert parse_utc(format_utc_seconds(ms)) == ms - ms % 1000
