"""ULIDs: format, ordering and the cases the S02 outbox cursors depend on."""

import threading
from collections.abc import Iterator

import pytest
from hypothesis import given
from hypothesis import strategies as st

from yakiire.core.clock import FixedClock
from yakiire.core.ids import (
    UlidGenerator,
    _encode,
    is_ulid,
    new_ulid,
    ulid_timestamp_ms,
)

T0_MS = 1_795_687_200_000
MAX_RANDOM = (1 << 80) - 1
MAX_MS = (1 << 48) - 1


class SequenceClock:
    """Replays a list of readings, repeating the last one; the readings may go backwards."""

    def __init__(self, readings: list[int]) -> None:
        self._readings: Iterator[int] = iter(readings)
        self._last = readings[-1]

    def now_ms(self) -> int:
        self._last = next(self._readings, self._last)
        return self._last


def test_boundary_encodings_match_the_ulid_spec() -> None:
    assert _encode(0) == "0" * 26
    assert _encode((MAX_MS << 80) | MAX_RANDOM) == "7" + "Z" * 25


def test_format_and_timestamp_round_trip() -> None:
    value = UlidGenerator(clock=FixedClock(T0_MS)).new()
    assert is_ulid(value)
    assert ulid_timestamp_ms(value) == T0_MS


def test_same_millisecond_ids_still_sort_in_creation_order() -> None:
    generator = UlidGenerator(clock=FixedClock(T0_MS))
    made = [generator.new() for _ in range(10_000)]
    assert made == sorted(made)
    assert len(set(made)) == len(made)


def test_a_clock_that_goes_backwards_never_makes_ids_go_backwards() -> None:
    generator = UlidGenerator(clock=SequenceClock([T0_MS + 5, T0_MS, T0_MS + 2, T0_MS + 9]))
    made = [generator.new() for _ in range(4)]
    assert made == sorted(made)
    assert [ulid_timestamp_ms(v) for v in made] == [T0_MS + 5, T0_MS + 5, T0_MS + 5, T0_MS + 9]


@given(st.lists(st.integers(min_value=0, max_value=MAX_MS - 10), min_size=1, max_size=60))
def test_ids_strictly_increase_for_any_clock_readings(readings: list[int]) -> None:
    generator = UlidGenerator(clock=SequenceClock(readings))
    made = [generator.new() for _ in range(len(readings) * 2)]
    assert all(a < b for a, b in zip(made, made[1:], strict=False))


def test_random_part_overflow_moves_to_the_next_millisecond() -> None:
    generator = UlidGenerator(clock=FixedClock(T0_MS), randbits=lambda bits: MAX_RANDOM)
    first, second = generator.new(), generator.new()
    assert first < second
    assert ulid_timestamp_ms(first) == T0_MS
    assert ulid_timestamp_ms(second) == T0_MS + 1


def test_timestamp_beyond_48_bits_is_refused() -> None:
    generator = UlidGenerator(clock=FixedClock(MAX_MS + 1))
    with pytest.raises(OverflowError):
        generator.new()


def test_ids_from_many_threads_are_unique() -> None:
    generator = UlidGenerator()
    made: list[str] = []
    lock = threading.Lock()

    def work() -> None:
        local = [generator.new() for _ in range(2_000)]
        with lock:
            made.extend(local)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(made) == 16_000
    assert len(set(made)) == len(made)


def test_process_wide_generator_is_monotonic() -> None:
    made = [new_ulid() for _ in range(500)]
    assert made == sorted(made)
    assert all(is_ulid(v) for v in made)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "0" * 25,  # too short
        "0" * 27,  # too long
        "8" + "0" * 25,  # first character above 7 overflows 128 bits
        "0" * 25 + "I",  # I, L, O and U are not in the Crockford alphabet
        "0" * 25 + "L",
        "0" * 25 + "O",
        "0" * 25 + "U",
        "0" * 25 + "a",  # lowercase
    ],
)
def test_is_ulid_rejects(value: str) -> None:
    assert not is_ulid(value)
    with pytest.raises(ValueError):
        ulid_timestamp_ms(value)


def test_a_trailing_newline_is_not_a_ulid() -> None:
    assert is_ulid("01ARZ3NDEKTSV4RRFFQ69G5FAV")
    assert not is_ulid("01ARZ3NDEKTSV4RRFFQ69G5FAV\n")
