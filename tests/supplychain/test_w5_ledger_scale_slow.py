"""W5-U1b, D-9 (slow): what a chain of 10,000 events costs to append to, to ask and to verify.

A chain of 10,000 events is seeded in bulk (direct INSERT with the tests' own hash, plus a
matching mirror, as `test_ledger_concurrency.py` does), then one `append`, one `approvals_for` and
one `verify_chain` are timed against generous limits. The three measured numbers are printed
(run once with `-s`) and travel to the documented limit of W12; no cache is built on them.
"""

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    COLUMNS,
    GENESIS,
    SUBJECT,
    Store,
    expected_line,
    make_store,
    open_ledger,
    sealed,
    ulid_of_value,
)

pytestmark = pytest.mark.slow

EVENT_COUNT: Final = 10_000
APPROVE_EVERY: Final = 1_000
APPROVE_AT: Final = 500
SEED_ID_BASE: Final = 1_795_000_000_000 << 80
APPEND_LIMIT_SECONDS: Final = 2.0
APPROVALS_LIMIT_SECONDS: Final = 5.0
VERIFY_LIMIT_SECONDS: Final = 5.0
MIRROR_MODE: Final = 0o600


@dataclass(frozen=True)
class Seeded:
    store: Store
    approve_count: int
    head_hash: str


def timed[T](action: Callable[[], T]) -> tuple[float, T]:
    started = time.perf_counter()
    value = action()
    return time.perf_counter() - started, value


def seed_chain(tmp_path: Path) -> Seeded:
    """10,000 chained events inserted in bulk with their mirror; every 1,000th is an approve."""
    store = make_store(tmp_path)
    previous = GENESIS
    rows = []
    for index in range(EVENT_COUNT):
        is_approve = index % APPROVE_EVERY == APPROVE_AT
        row = sealed(
            {
                "id": ulid_of_value(SEED_ID_BASE + index),
                "ts": "2026-11-26T10:00:00Z",
                "event": "approve" if is_approve else "scan",
                "subject_key": f"skill:s{index}@local",
                "folder_hash": BASIC,
                "tier": "external",
                "actor": "local",
                "detail_json": f'{{"n":{index}}}',
                "prev_hash": previous,
            }
        )
        rows.append(row)
        previous = row["hash"]
    store.conn.executemany(
        f"INSERT INTO sec_ledger ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
        [tuple(row[column] for column in COLUMNS) for row in rows],
    )
    store.conn.commit()
    store.mirror.parent.mkdir(parents=True, exist_ok=True)
    store.mirror.write_bytes(b"".join(expected_line(row) + b"\n" for row in rows))
    os.chmod(store.mirror, MIRROR_MODE)
    approves = sum(1 for row in rows if row["event"] == "approve")
    return Seeded(store, approves, previous)


def test_d9_append_approvals_for_and_verify_chain_stay_within_their_limits_on_ten_thousand_events(
    tmp_path: Path,
) -> None:
    seeded = seed_chain(tmp_path)
    ledger = open_ledger(seeded.store)
    append_s, appended = timed(
        lambda: ledger.append(
            "scan", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={"n": -1}
        )
    )
    approvals_s, approvals = timed(lambda: ledger.approvals_for(BASIC, "external"))
    verify_s, report = timed(ledger.verify_chain)
    print(
        f"D-9 measured over {EVENT_COUNT} events: append={append_s:.3f}s "
        f"approvals_for={approvals_s:.3f}s verify_chain={verify_s:.3f}s"
    )
    assert appended.prev_hash == seeded.head_hash
    assert len(approvals) == seeded.approve_count
    assert report.ok
    assert (report.rows, report.warnings) == (EVENT_COUNT + 1, ())
    assert append_s < APPEND_LIMIT_SECONDS
    assert approvals_s < APPROVALS_LIMIT_SECONDS
    assert verify_s < VERIFY_LIMIT_SECONDS
