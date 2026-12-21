"""W5-U3 (R-8): `scan_status_for` follows the order the results were recorded in, not the clock.

`sec_scan_result.id` is a ULID from one `UlidGenerator`, which never sorts backwards inside a
process even when the clock does. A clock stepped back must therefore not let an older result win
over a newer one. These tests call `record_scan` directly with ONE shared generator and ONE
settable clock: the `store_support.record` helper builds a fresh generator per call, so its ids
follow the clock and it cannot express a stepped-back clock.
"""

import sqlite3
from pathlib import Path

import pytest

from tests.supplychain.store_support import (
    HOUR,
    T0,
    Verdict,
    apply_feed,
    feed_text,
    hash_of,
    make_result,
    open_home,
    skill_entry,
)
from yakiire.core.ids import UlidGenerator
from yakiire.security.models import ScanStatus
from yakiire.supplychain.store import record_scan, scan_status_for


class _SettableClock:
    """A clock a test sets to any instant, forward or back."""

    def __init__(self, ms: int) -> None:
        self._ms = ms

    def set(self, ms: int) -> None:
        self._ms = ms

    def now_ms(self) -> int:
        return self._ms


def _record_at(
    conn: sqlite3.Connection,
    clock: _SettableClock,
    ids: UlidGenerator,
    *,
    at_ms: int,
    sha: str,
    verdict: Verdict,
) -> None:
    clock.set(at_ms)
    record_scan(
        conn,
        [make_result(folder_hash=sha, verdict=verdict)],
        clock=clock,
        ids=ids,
        exit_code=0,
        target_kind="skill",
    )


def _ids_and_stamps(conn: sqlite3.Connection, sha: str) -> list[tuple[str, str]]:
    rows = conn.execute(
        "SELECT id, created_at FROM sec_scan_result WHERE skill_sha256 = ? ORDER BY id",
        (sha,),
    ).fetchall()
    return [(str(each[0]), str(each[1])) for each in rows]


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("SAFE", "DO_NOT_INSTALL", "fail"),
        ("DO_NOT_INSTALL", "SAFE", "pass"),
    ],
)
def test_the_later_recorded_result_wins_when_the_clock_stepped_back(
    tmp_path: Path, first: Verdict, second: Verdict, expected: ScanStatus
) -> None:
    conn = open_home(tmp_path)
    sha = hash_of("a")
    clock = _SettableClock(T0 + HOUR)
    ids = UlidGenerator(clock)
    _record_at(conn, clock, ids, at_ms=T0 + HOUR, sha=sha, verdict=first)
    _record_at(conn, clock, ids, at_ms=T0, sha=sha, verdict=second)

    recorded = _ids_and_stamps(conn, sha)
    assert len(recorded) == 2
    # The setup really is a stepped-back clock: the second record has the earlier stamp.
    assert recorded[1][1] < recorded[0][1]

    assert scan_status_for(conn, sha) == expected


def test_the_status_follows_a_forward_clock_too(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    sha = hash_of("a")
    clock = _SettableClock(T0)
    ids = UlidGenerator(clock)
    _record_at(conn, clock, ids, at_ms=T0, sha=sha, verdict="DO_NOT_INSTALL")
    _record_at(conn, clock, ids, at_ms=T0 + HOUR, sha=sha, verdict="CAUTION")
    _record_at(conn, clock, ids, at_ms=T0 + 2 * HOUR, sha=sha, verdict="SAFE")

    assert scan_status_for(conn, sha) == "pass"


def test_a_revoked_hash_is_fail_whatever_the_recorded_order_says(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    sha = hash_of("a")
    clock = _SettableClock(T0 + HOUR)
    ids = UlidGenerator(clock)
    _record_at(conn, clock, ids, at_ms=T0 + HOUR, sha=sha, verdict="DO_NOT_INSTALL")
    _record_at(conn, clock, ids, at_ms=T0, sha=sha, verdict="SAFE")
    assert scan_status_for(conn, sha) == "pass"

    apply_feed(conn, feed_text(serial=1, entries=[skill_entry(sha)]))

    assert scan_status_for(conn, sha) == "fail"


def test_an_unknown_hash_is_none_with_a_stepped_back_clock(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    clock = _SettableClock(T0 + HOUR)
    ids = UlidGenerator(clock)
    _record_at(conn, clock, ids, at_ms=T0 + HOUR, sha=hash_of("a"), verdict="SAFE")
    _record_at(conn, clock, ids, at_ms=T0, sha=hash_of("a"), verdict="CAUTION")

    assert scan_status_for(conn, hash_of("never scanned")) is None
