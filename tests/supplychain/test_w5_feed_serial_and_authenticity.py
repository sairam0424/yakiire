"""W5 (D-6, S12G-5): the largest serial is refused and an import needs an authentic feed.

A feed whose serial is `MAX_SERIAL` (2**63-1) can never be followed: every later feed has a lower
serial and hits `feed_serial_rollback`, so one accepted line freezes the channel for good. The
serial is therefore `0 <= serial < MAX_SERIAL`, and `MAX_SERIAL - 1` is the last one accepted.
`import_feed` also takes a required keyword `authentic`: only a verified fetcher may pass True (none
exists in segment 2, so nothing reaches this from the command line). Anything but True is a
`rejected` import with the reason `feed_not_authentic`, a ledger request, and not one row written.
"""

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from tests.supplychain.store_support import (
    T0,
    feed_text,
    open_home,
    skill_entry,
    table,
)

_MAX_SERIAL = 2**63 - 1


def _import(
    conn: sqlite3.Connection,
    text: str,
    *,
    authentic: Any,
    source: Any = "marketplace",
) -> Any:
    from yakiire.supplychain.revocation import import_feed, parse_feed

    return import_feed(conn, parse_feed(text), source, T0, authentic=authentic)


def _stored(conn: sqlite3.Connection) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return table(conn, "sec_revocation"), table(conn, "sec_feed_state")


def test_the_largest_serial_is_refused_by_the_parser() -> None:
    from yakiire.supplychain.revocation import FeedError, parse_feed

    with pytest.raises(FeedError) as caught:
        parse_feed(feed_text(serial=_MAX_SERIAL))

    assert "serial" in str(caught.value)


def test_the_serial_just_below_the_largest_is_accepted() -> None:
    from yakiire.supplychain.revocation import parse_feed

    assert parse_feed(feed_text(serial=_MAX_SERIAL - 1)).serial == _MAX_SERIAL - 1


def test_the_largest_serial_stores_nothing_and_leaves_the_channel_open(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import FeedError, parse_feed

    conn = open_home(tmp_path)
    with pytest.raises(FeedError):
        parse_feed(feed_text(serial=_MAX_SERIAL, entries=[skill_entry(summary="freeze")]))

    assert _stored(conn) == ([], [])
    later = _import(conn, feed_text(serial=5), authentic=True)

    assert (later.status, later.serial) == ("applied", 5)


def test_the_serial_below_the_largest_is_stored_and_an_older_one_is_a_rollback(
    tmp_path: Path,
) -> None:
    conn = open_home(tmp_path)

    last = _import(conn, feed_text(serial=_MAX_SERIAL - 1), authentic=True)
    older = _import(conn, feed_text(serial=_MAX_SERIAL - 2), authentic=True)

    assert (last.status, older.status, older.reason) == (
        "applied",
        "rejected",
        "feed_serial_rollback",
    )
    assert table(conn, "sec_feed_state")[0]["serial"] == _MAX_SERIAL - 1


def test_authentic_has_no_default() -> None:
    import inspect

    from yakiire.supplychain.revocation import import_feed

    parameter = inspect.signature(import_feed).parameters["authentic"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_an_import_without_authentic_is_a_type_error_and_writes_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain import revocation

    conn = open_home(tmp_path)
    feed = revocation.parse_feed(feed_text(entries=[skill_entry()]))
    without_authentic: Any = revocation.import_feed

    with pytest.raises(TypeError, match="authentic"):
        without_authentic(conn, feed, "marketplace", T0)

    assert _stored(conn) == ([], [])


@pytest.mark.parametrize("claimed", [False, None, 1, "yes", "True"])
def test_anything_but_true_is_rejected_as_not_authentic_and_writes_nothing(
    tmp_path: Path, claimed: object
) -> None:
    conn = open_home(tmp_path)

    outcome = _import(conn, feed_text(entries=[skill_entry()]), authentic=claimed)

    assert (outcome.status, outcome.reason) == ("rejected", "feed_not_authentic")
    assert outcome.accepted is False
    assert (outcome.serial, outcome.entries) == (7, 0)
    assert _stored(conn) == ([], [])


def test_a_not_authentic_import_asks_for_a_fail_event_that_names_the_source(
    tmp_path: Path,
) -> None:
    conn = open_home(tmp_path)

    outcome = _import(conn, feed_text(), authentic=False, source="import")

    request = outcome.ledger_request
    assert request is not None
    assert (request.event, request.subject_key) == ("fail", "feed:import")
    assert request.detail["reason"] == "feed_not_authentic"
    assert request.detail["serial"] == 7


def test_a_not_authentic_import_leaves_an_earlier_feed_state_untouched(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    _import(conn, feed_text(serial=7, entries=[skill_entry(summary="kept")]), authentic=True)
    before = _stored(conn)

    refused = _import(
        conn, feed_text(serial=9, entries=[skill_entry(summary="forged")]), authentic=False
    )

    assert refused.reason == "feed_not_authentic"
    assert _stored(conn) == before


def test_authenticity_is_judged_before_the_serial_and_the_clock(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    _import(conn, feed_text(serial=9), authentic=True)
    future = "2999-01-01T00:00:00Z"

    rolled_back = _import(conn, feed_text(serial=3), authentic=False)
    from_future = _import(conn, feed_text(serial=12, generated_at=future), authentic=False)

    assert rolled_back.reason == "feed_not_authentic"
    assert from_future.reason == "feed_not_authentic"


def test_an_authentic_import_is_applied_as_before(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    outcome = _import(conn, feed_text(entries=[skill_entry()]), authentic=True)

    revocations, states = _stored(conn)
    assert (outcome.status, outcome.reason, outcome.entries) == ("applied", None, 1)
    assert (len(revocations), len(states)) == (1, 1)
