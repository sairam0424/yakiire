"""UTC timestamp format and the clocks."""

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from yakiire.core.clock import FixedClock, SystemClock, format_utc_ms, parse_utc

# 2026-11-26T10:00:00.000Z, the instant used by the S05 oracles (T1, T2).
T0_MS = 1_795_687_200_000


def test_format_matches_the_spec_oracle_instants() -> None:
    assert format_utc_ms(T0_MS) == "2026-11-26T10:00:00.000Z"
    assert format_utc_ms(T0_MS + 3_600) == "2026-11-26T10:00:03.600Z"


def test_format_epoch_and_millisecond_padding() -> None:
    assert format_utc_ms(0) == "1970-01-01T00:00:00.000Z"
    assert format_utc_ms(7) == "1970-01-01T00:00:00.007Z"


def test_format_rejects_negative() -> None:
    with pytest.raises(ValueError, match="negative"):
        format_utc_ms(-1)


@given(st.integers(min_value=0, max_value=4_102_444_800_000))
def test_round_trip(ms: int) -> None:
    assert parse_utc(format_utc_ms(ms)) == ms


def test_parse_without_fraction() -> None:
    assert parse_utc("2026-11-26T10:00:00Z") == T0_MS


def test_parse_truncates_long_fractions_never_rounds() -> None:
    assert parse_utc("2026-11-26T10:00:00.1239999Z") == T0_MS + 123
    assert parse_utc("2026-11-26T10:00:00.5Z") == T0_MS + 500


@pytest.mark.parametrize(
    "text",
    [
        "2026-11-26T10:00:00",  # no Z
        "2026-11-26 10:00:00Z",  # space instead of T
        "2026-11-26T10:00:00+00:00",  # an offset, not Z
        "2026-11-26T10:00Z",  # no seconds
        "2026-02-31T10:00:00Z",  # impossible date
        "2026-11-26T25:00:00Z",  # impossible hour
        "",
    ],
)
def test_parse_rejects_malformed(text: str) -> None:
    with pytest.raises(ValueError):
        parse_utc(text)


def test_system_clock_tracks_wall_time() -> None:
    assert abs(SystemClock().now_ms() - int(time.time() * 1000)) < 1000


def test_fixed_clock_never_moves() -> None:
    clock = FixedClock(T0_MS)
    assert clock.now_ms() == clock.now_ms() == T0_MS
