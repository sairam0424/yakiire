"""`import_feed(..., tighten_only=True)`: a feed adds revocations and never lifts an active one.

S12 stream-close read finding D-2. By default the feed semantics of before hold: a `withdrawn`
entry stops the match. With `tighten_only` an ACTIVE row of the same kind, value, asset kind and
source is left as it is and counted in `FeedImport.kept`; everything else is applied as before.
"""

import dataclasses
import sqlite3
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.store_support import (
    BASIC,
    FILE_SHA,
    NOW_TEXT,
    entry_dict,
    feed_text,
    open_home,
    probe,
    skill_entry,
    table,
)
from yakiire.core.clock import parse_utc
from yakiire.supplychain.revocation import (
    Feed,
    FeedError,
    FeedImport,
    add_local_revocation,
    import_feed,
    parse_feed,
)

NOW: Final = parse_utc(NOW_TEXT)
NAMED: Final = {"asset_kind": "skill", "name": "free-money"}


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_home(tmp_path)
    yield connection
    connection.close()


def _feed(serial: int, *entries: Mapping[str, object]) -> Feed:
    return parse_feed(feed_text(serial=serial, entries=entries))


def _tighten(conn: sqlite3.Connection, feed: Feed) -> FeedImport:
    return import_feed(conn, feed, "import", NOW, authentic=True, tighten_only=True)


def _withdrawn(sha: str = BASIC) -> dict[str, object]:
    return skill_entry(sha, status="withdrawn", summary="lifted", id="lift-1")


def _rows(conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
    return [
        (str(row["source"]), str(row["status"]), str(row["reason"]))
        for row in table(conn, "sec_revocation")
    ]


def _serials(conn: sqlite3.Connection) -> list[tuple[str, int]]:
    return [(str(row["source"]), int(row["serial"])) for row in table(conn, "sec_feed_state")]


def test_a_withdrawal_leaves_an_active_revocation_in_place(conn: sqlite3.Connection) -> None:
    _tighten(conn, _feed(1, skill_entry()))
    before = table(conn, "sec_revocation")

    outcome = _tighten(conn, _feed(2, _withdrawn()))

    assert (outcome.status, outcome.serial, outcome.entries, outcome.kept) == ("applied", 2, 1, 1)
    assert table(conn, "sec_revocation") == before
    assert probe(conn, skill=BASIC) is not None
    assert _serials(conn) == [("import", 2)]


def test_by_default_a_withdrawal_still_lifts_the_revocation(conn: sqlite3.Connection) -> None:
    import_feed(conn, _feed(1, skill_entry()), "import", NOW, authentic=True)

    outcome = import_feed(conn, _feed(2, _withdrawn()), "import", NOW, authentic=True)

    assert (outcome.status, outcome.kept) == ("applied", 0)
    assert _rows(conn) == [("import", "withdrawn", "lifted")]
    assert probe(conn, skill=BASIC) is None


def test_a_withdrawal_with_no_active_row_is_applied(conn: sqlite3.Connection) -> None:
    first = _tighten(conn, _feed(1, _withdrawn()))
    assert first.kept == 0
    assert _rows(conn) == [("import", "withdrawn", "lifted")]

    again = _tighten(conn, _feed(2, skill_entry(status="withdrawn", summary="still lifted")))

    assert again.kept == 0
    assert _rows(conn) == [("import", "withdrawn", "still lifted")]


def test_an_active_entry_always_applies(conn: sqlite3.Connection) -> None:
    _tighten(conn, _feed(1, _withdrawn()))

    revived = _tighten(conn, _feed(2, skill_entry(summary="bad again")))
    refreshed = _tighten(conn, _feed(3, skill_entry(summary="worse")))

    assert (revived.kept, refreshed.kept) == (0, 0)
    assert _rows(conn) == [("import", "active", "worse")]
    assert probe(conn, skill=BASIC) is not None


def test_an_active_local_row_is_not_the_row_of_the_feed(conn: sqlite3.Connection) -> None:
    add_local_revocation(
        conn,
        kind="skill_sha256",
        value=BASIC,
        asset_kind=None,
        reason="mine",
        reference=None,
        now_ms=NOW,
    )

    outcome = _tighten(conn, _feed(1, _withdrawn()))

    assert outcome.kept == 0
    assert _rows(conn) == [("local", "active", "mine"), ("import", "withdrawn", "lifted")]
    hit = probe(conn, skill=BASIC)
    assert hit is not None
    assert hit.source == "local"


def test_another_kind_or_asset_kind_is_another_row(conn: sqlite3.Connection) -> None:
    as_file = entry_dict("file_sha256", {"sha256": BASIC}, id="file-1")
    _tighten(conn, _feed(1, entry_dict("name", NAMED, id="name-1"), as_file))
    as_plugin = entry_dict(
        "name", {**NAMED, "asset_kind": "plugin"}, id="name-2", status="withdrawn"
    )

    outcome = _tighten(conn, _feed(2, as_plugin, _withdrawn()))

    assert outcome.kept == 0
    assert [status for _, status, _ in _rows(conn)] == [
        "active",
        "active",
        "withdrawn",
        "withdrawn",
    ]


def test_every_kept_withdrawal_is_counted(conn: sqlite3.Connection) -> None:
    _tighten(conn, _feed(1, skill_entry(), entry_dict("name", NAMED, id="name-1")))
    named = entry_dict("name", NAMED, id="name-1", status="withdrawn")

    outcome = _tighten(conn, _feed(2, _withdrawn(), named, _withdrawn(FILE_SHA)))

    assert (outcome.entries, outcome.kept) == (3, 2)
    assert probe(conn, skill=BASIC) is not None
    assert probe(conn, name=NAMED["name"], asset_kind="skill") is not None


def test_the_same_feed_again_is_a_noop(conn: sqlite3.Connection) -> None:
    _tighten(conn, _feed(1, skill_entry()))
    lifting = _feed(2, _withdrawn())
    _tighten(conn, lifting)
    before = table(conn, "sec_revocation")

    outcome = _tighten(conn, lifting)

    assert (outcome.status, outcome.kept) == ("noop", 0)
    assert table(conn, "sec_revocation") == before


def test_a_withdrawal_cannot_lift_an_entry_of_the_same_feed(conn: sqlite3.Connection) -> None:
    # parse_feed refuses a repeated target, so only a feed built by hand can hold both entries
    with pytest.raises(FeedError):
        _feed(1, skill_entry(), _withdrawn())
    active = _feed(1, skill_entry())
    both = dataclasses.replace(active, entries=active.entries + _feed(1, _withdrawn()).entries)

    outcome = _tighten(conn, both)

    assert (outcome.entries, outcome.kept) == (2, 1)
    assert _rows(conn) == [("import", "active", "bad")]


def test_a_rejected_import_counts_nothing(conn: sqlite3.Connection) -> None:
    _tighten(conn, _feed(5, skill_entry()))

    outcome = _tighten(conn, _feed(4, _withdrawn()))

    assert (outcome.status, outcome.reason, outcome.kept) == ("rejected", "feed_serial_rollback", 0)
    assert _rows(conn) == [("import", "active", "bad")]
    assert _serials(conn) == [("import", 5)]


def test_a_named_feed_keeps_its_active_revocation_too(conn: sqlite3.Connection) -> None:
    """The row is found by its source; the feed id only keys the serial of the feed."""

    def named(serial: int, entry: Mapping[str, object]) -> FeedImport:
        return import_feed(
            conn,
            _feed(serial, entry),
            "import",
            NOW,
            authentic=True,
            tighten_only=True,
            feed_id="team",
        )

    named(1, skill_entry())
    outcome = named(2, _withdrawn())

    assert (outcome.status, outcome.kept) == ("applied", 1)
    assert probe(conn, skill=BASIC) is not None
