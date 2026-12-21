"""W5 (D-6, S12G-5): the age of the feeds is taken from the OLDEST source, not the newest.

`sec_feed_state` holds one row per feed source. Taking the newest `generated_at` let a fresh
source hide a stale one, and the view could not say that a configured feed had never been fetched.
`feed_age_hours(conn, now_ms=..., configured=...)` now reads the oldest stored `generated_at`
(`configured` limits the rows to those state keys and makes a key with no row stale at once), any
considered stamp beyond the clock skew is stale, and `StoreRevocations(..., configured_feeds=...)`
passes the list through. Every feed is seeded here through `import_feed(authentic=True)` (the
`apply_feed` builder); the only direct SQL corrupts a stored stamp to prove how a bad one is read.
"""

import math
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.supplychain.store_support import HOUR, T0, apply_feed, feed_text, open_home
from yakiire.core.clock import FixedClock, format_utc_ms
from yakiire.supplychain.views import RevocationSource

_STALE_HOURS = 200
_FRESH_HOURS = 1


def _import_aged(conn: sqlite3.Connection, source: RevocationSource, hours_old: int) -> None:
    text = feed_text(serial=1, generated_at=format_utc_ms(T0 - hours_old * HOUR))
    apply_feed(conn, text, source=source)


def _pair(tmp_path: Path, stale_source: RevocationSource) -> sqlite3.Connection:
    """A store with a stale feed from `stale_source` and a fresh one from the other source."""
    fresh_source: RevocationSource = "import" if stale_source == "marketplace" else "marketplace"
    conn = open_home(tmp_path)
    _import_aged(conn, stale_source, _STALE_HOURS)
    _import_aged(conn, fresh_source, _FRESH_HOURS)
    return conn


@pytest.fixture
def one_feed(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    conn = open_home(tmp_path)
    _import_aged(conn, "marketplace", _FRESH_HOURS)
    yield conn
    conn.close()


@pytest.mark.parametrize("stale_source", ["marketplace", "import"])
def test_a_fresh_source_does_not_hide_a_stale_one(
    tmp_path: Path, stale_source: RevocationSource
) -> None:
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    conn = _pair(tmp_path, stale_source)

    assert feed_age_hours(conn, now_ms=T0) == pytest.approx(float(_STALE_HOURS))
    assert StoreRevocations(conn, FixedClock(T0)).feed_age_hours == pytest.approx(
        float(_STALE_HOURS)
    )


def test_one_future_stamp_makes_the_age_stale_beside_an_older_one(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import feed_age_hours

    conn = open_home(tmp_path)
    _import_aged(conn, "marketplace", _STALE_HOURS)
    # the import is accepted at a clock two hours ahead, and read back at T0: its stamp is an hour
    # in the future, beyond the five minutes of skew, while the other row is the older one
    future = feed_text(serial=1, generated_at=format_utc_ms(T0 + HOUR))
    apply_feed(conn, future, source="import", now=format_utc_ms(T0 + 2 * HOUR))

    assert feed_age_hours(conn, now_ms=T0) == math.inf
    assert feed_age_hours(conn, now_ms=T0, configured=("marketplace",)) == pytest.approx(
        float(_STALE_HOURS)
    )
    assert feed_age_hours(conn, now_ms=T0, configured=("import",)) == math.inf


def test_a_configured_key_without_a_row_is_stale_at_once(
    one_feed: sqlite3.Connection,
) -> None:
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    assert feed_age_hours(one_feed, now_ms=T0, configured={"marketplace", "local"}) == math.inf
    assert feed_age_hours(one_feed, now_ms=T0, configured={"marketplace"}) == pytest.approx(
        float(_FRESH_HOURS)
    )
    adapter = StoreRevocations(one_feed, FixedClock(T0), configured_feeds=("marketplace", "local"))
    assert adapter.feed_age_hours == math.inf


def test_a_configured_key_with_nothing_stored_is_stale_and_none_configured_is_none(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    conn = open_home(tmp_path)

    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace"}) == math.inf
    assert feed_age_hours(conn, now_ms=T0) is None
    assert feed_age_hours(conn, now_ms=T0, configured=None) is None
    assert feed_age_hours(conn, now_ms=T0, configured=()) is None
    assert StoreRevocations(conn, FixedClock(T0)).feed_age_hours is None
    assert StoreRevocations(conn, FixedClock(T0), configured_feeds=()).feed_age_hours is None
    adapter = StoreRevocations(conn, FixedClock(T0), configured_feeds=["marketplace"])
    assert adapter.feed_age_hours == math.inf


def test_rows_outside_the_configured_list_are_ignored(tmp_path: Path) -> None:
    """A stale one-off `import` beside a fresh `marketplace` row: the unfiltered age is the stale
    one (the caller must pass `configured_feeds`), the configured age is the fresh one."""
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    conn = _pair(tmp_path, "import")
    clock = FixedClock(T0)

    assert feed_age_hours(conn, now_ms=T0) == pytest.approx(float(_STALE_HOURS))
    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace"}) == pytest.approx(
        float(_FRESH_HOURS)
    )
    assert feed_age_hours(conn, now_ms=T0, configured={"import"}) == pytest.approx(
        float(_STALE_HOURS)
    )
    assert StoreRevocations(conn, clock).feed_age_hours == pytest.approx(float(_STALE_HOURS))
    configured = StoreRevocations(conn, clock, configured_feeds=("marketplace",))
    assert configured.feed_age_hours == pytest.approx(float(_FRESH_HOURS))


def test_the_oldest_configured_feed_sets_the_age(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import feed_age_hours

    conn = _pair(tmp_path, "marketplace")

    both = feed_age_hours(conn, now_ms=T0, configured={"marketplace", "import"})

    assert both == pytest.approx(float(_STALE_HOURS))


def test_a_bare_text_is_one_configured_key_and_not_its_letters(
    one_feed: sqlite3.Connection,
) -> None:
    from yakiire.supplychain.revocation import feed_age_hours

    assert feed_age_hours(one_feed, now_ms=T0, configured="marketplace") == pytest.approx(
        float(_FRESH_HOURS)
    )
    assert feed_age_hours(one_feed, now_ms=T0, configured="import") == math.inf


def test_a_stored_stamp_that_is_not_a_time_is_an_error_only_when_it_is_considered(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.revocation import feed_age_hours

    conn = _pair(tmp_path, "import")
    conn.execute("UPDATE sec_feed_state SET generated_at = 'garbage' WHERE source = 'import'")
    conn.commit()

    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace"}) == pytest.approx(
        float(_FRESH_HOURS)
    )
    with pytest.raises(StoreError):
        feed_age_hours(conn, now_ms=T0)
    with pytest.raises(StoreError):
        feed_age_hours(conn, now_ms=T0, configured={"import"})
