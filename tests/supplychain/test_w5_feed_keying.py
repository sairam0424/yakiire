"""W5 (D-6, S12G-5): the feed state is kept per feed, not per source class.

`sec_feed_state` held one row per source CLASS (`marketplace`, `local`, `import`), so two
marketplaces shared one serial counter: the second one, whose serial was lower, was refused as a
rollback. `import_feed(..., feed_id=...)` now keys the serial, rollback and reuse checks and the
state row on `source` when `feed_id` is empty (every existing call and stored row is unchanged) and
on `source:feed_id` otherwise. A `feed_id` is 1 to 64 characters of `A-Za-z0-9._-`, so it holds no
`:` and cannot take the place of a class name; anything else is a `FeedError` that never repeats
the value, and is raised before anything is read or written. `sec_revocation.source` keeps the
plain class (the column has a CHECK): the entries of two feeds of one class still share a row.
`feed_age_hours(configured=...)` takes the per-feed keys such as `marketplace:eu` as they are.
"""

import math
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.supplychain.store_support import (
    HOUR,
    T0,
    feed_text,
    open_home,
    skill_entry,
    table,
)
from yakiire.core.clock import FixedClock, format_utc_ms
from yakiire.supplychain.views import RevocationSource

if TYPE_CHECKING:
    from yakiire.supplychain.revocation import FeedImport

_MAX_FEED_ID = 64
_INVALID_FEED_IDS = [
    pytest.param("x" * (_MAX_FEED_ID + 1), id="65-characters"),
    pytest.param("eu:west", id="colon"),
    pytest.param("eu/west", id="slash"),
    pytest.param("eu west", id="space"),
    pytest.param("eu\n", id="trailing-newline"),
    pytest.param("\u00fcber", id="non-ascii"),
    pytest.param("..%2f", id="percent"),
]


def _import(
    conn: sqlite3.Connection,
    *,
    serial: int,
    feed_id: str | None = None,
    source: RevocationSource = "marketplace",
    text: str | None = None,
    authentic: bool = True,
    now_ms: int = T0,
) -> "FeedImport":
    from yakiire.supplychain.revocation import import_feed, parse_feed

    feed = parse_feed(text if text is not None else feed_text(serial=serial))
    if feed_id is None:
        return import_feed(conn, feed, source, now_ms, authentic=authentic)
    return import_feed(conn, feed, source, now_ms, authentic=authentic, feed_id=feed_id)


def _states(conn: sqlite3.Connection) -> dict[str, int]:
    return {str(row["source"]): int(row["serial"]) for row in table(conn, "sec_feed_state")}


def test_two_feeds_of_one_source_class_keep_separate_serials(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    first = _import(conn, serial=5, feed_id="eu")
    second = _import(conn, serial=2, feed_id="us")

    assert (first.status, second.status, second.reason) == ("applied", "applied", None)
    assert _states(conn) == {"marketplace:eu": 5, "marketplace:us": 2}


def test_a_lower_serial_of_the_same_feed_is_a_rollback_with_its_own_subject(
    tmp_path: Path,
) -> None:
    conn = open_home(tmp_path)
    _import(conn, serial=5, feed_id="eu")
    _import(conn, serial=2, feed_id="us")

    older = _import(conn, serial=1, feed_id="us")

    assert (older.status, older.reason) == ("rejected", "feed_serial_rollback")
    assert older.ledger_request is not None
    assert older.ledger_request.event == "fail"
    assert older.ledger_request.subject_key == "feed:marketplace:us"
    assert older.ledger_request.detail["stored_serial"] == 2
    assert _states(conn) == {"marketplace:eu": 5, "marketplace:us": 2}


def test_the_same_text_twice_is_a_noop_and_a_reused_serial_is_refused_per_feed(
    tmp_path: Path,
) -> None:
    conn = open_home(tmp_path)
    once = feed_text(serial=3, entries=[skill_entry(summary="one")])
    other = feed_text(serial=3, entries=[skill_entry(summary="other")])

    _import(conn, serial=3, feed_id="eu", text=once)
    again = _import(conn, serial=3, feed_id="eu", text=once)
    clash = _import(conn, serial=3, feed_id="eu", text=other)
    elsewhere = _import(conn, serial=3, feed_id="us", text=other)

    assert again.status == "noop"
    assert (clash.status, clash.reason) == ("rejected", "feed_serial_reused")
    assert elsewhere.status == "applied"


def test_an_empty_feed_id_keeps_the_source_class_key(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    first = _import(conn, serial=4, feed_id="")
    older = _import(conn, serial=3)

    assert first.status == "applied"
    assert (older.status, older.reason) == ("rejected", "feed_serial_rollback")
    assert older.ledger_request is not None
    assert older.ledger_request.subject_key == "feed:marketplace"
    assert _states(conn) == {"marketplace": 4}


def test_the_class_key_and_a_feed_key_do_not_share_a_counter(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    _import(conn, serial=9)

    named = _import(conn, serial=1, feed_id="eu")
    plain = _import(conn, serial=9)

    assert named.status == "applied"
    assert plain.status == "noop"
    assert _states(conn) == {"marketplace": 9, "marketplace:eu": 1}


def test_a_feed_id_is_valid_up_to_sixty_four_characters_of_the_name_set(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    longest = "a" * _MAX_FEED_ID
    mixed = "Eu-West_1.prod"

    results = (
        _import(conn, serial=1, feed_id=longest),
        _import(conn, serial=1, feed_id=mixed),
    )

    assert [each.status for each in results] == ["applied", "applied"]
    assert set(_states(conn)) == {f"marketplace:{longest}", f"marketplace:{mixed}"}


@pytest.mark.parametrize("bad", _INVALID_FEED_IDS)
def test_an_invalid_feed_id_is_a_feed_error_that_does_not_echo_it(tmp_path: Path, bad: str) -> None:
    from yakiire.supplychain.revocation import FeedError

    conn = open_home(tmp_path)

    with pytest.raises(FeedError) as caught:
        _import(conn, serial=1, feed_id=bad)

    assert "feed_id" in str(caught.value)
    assert bad not in str(caught.value)
    assert _states(conn) == {}
    assert table(conn, "sec_revocation") == []


@pytest.mark.parametrize("authentic", [True, False])
def test_an_invalid_feed_id_is_refused_before_authenticity_and_the_clock(
    tmp_path: Path, authentic: bool
) -> None:
    from yakiire.supplychain.revocation import FeedError

    conn = open_home(tmp_path)
    future = feed_text(serial=1, generated_at=format_utc_ms(T0 + HOUR))

    with pytest.raises(FeedError):
        _import(conn, serial=1, feed_id="eu:west", authentic=authentic, text=future)

    assert _states(conn) == {}


def test_a_refusal_before_the_serial_names_the_feed_subject(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    future = feed_text(serial=1, generated_at=format_utc_ms(T0 + HOUR))

    unproven = _import(conn, serial=1, feed_id="eu", authentic=False)
    early = _import(conn, serial=1, feed_id="eu", text=future)

    assert (unproven.reason, early.reason) == ("feed_not_authentic", "feed_from_future")
    assert unproven.ledger_request is not None
    assert early.ledger_request is not None
    assert unproven.ledger_request.subject_key == "feed:marketplace:eu"
    assert early.ledger_request.subject_key == "feed:marketplace:eu"
    assert _states(conn) == {}
    assert table(conn, "sec_revocation") == []


def test_the_entries_of_a_feed_are_stored_under_the_plain_source_class(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    _import(conn, serial=1, feed_id="eu", text=feed_text(serial=1, entries=[skill_entry()]))

    assert [row["source"] for row in table(conn, "sec_revocation")] == ["marketplace"]
    assert _states(conn) == {"marketplace:eu": 1}


def _aged(hours_old: int, serial: int = 1) -> str:
    return feed_text(serial=serial, generated_at=format_utc_ms(T0 - hours_old * HOUR))


def test_the_age_covers_per_feed_keys_given_as_configured(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    conn = open_home(tmp_path)
    _import(conn, serial=1, feed_id="eu", text=_aged(1))
    _import(conn, serial=1, feed_id="us", text=_aged(200))
    clock = FixedClock(T0)

    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace:eu"}) == pytest.approx(1.0)
    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace:us"}) == pytest.approx(200.0)
    both = {"marketplace:eu", "marketplace:us"}
    assert feed_age_hours(conn, now_ms=T0, configured=both) == pytest.approx(200.0)
    assert feed_age_hours(conn, now_ms=T0, configured={*both, "marketplace:ap"}) == math.inf
    assert feed_age_hours(conn, now_ms=T0, configured={"marketplace"}) == math.inf
    adapter = StoreRevocations(conn, clock, configured_feeds=tuple(sorted(both)))
    assert adapter.feed_age_hours == pytest.approx(200.0)
    only_eu = StoreRevocations(conn, clock, configured_feeds=("marketplace:eu",))
    assert only_eu.feed_age_hours == pytest.approx(1.0)
