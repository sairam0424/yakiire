"""S12 step 5 (slow): four processes append at once, and a long chain verifies in time.

Four child interpreters append 50 events each to one database and one mirror: nothing may be lost
or duplicated, every link must hold, the chain must verify and the mirror must equal the rows (the
append is one `BEGIN IMMEDIATE` transaction under a file lock, and the id rule keeps every new id
after the head even when two processes draw in one millisecond). The 10,000-event chain is built
with the tests' own hash and inserted in bulk, then `verify_chain` is timed (limit 5 s).
"""

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    COLUMNS,
    GENESIS,
    expected_line,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    stored_rows,
    ulid_of_value,
)

pytestmark = pytest.mark.slow

CHILD: Final = """
import sys
from pathlib import Path

from yakiire.core.clock import SystemClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.supplychain.ledger import Ledger

db, mirror, tag, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
ledger = Ledger(open_db(db), Path(mirror), SystemClock(), UlidGenerator())
for index in range(count):
    ledger.append(
        "scan", f"skill:{tag}-{index}@local", folder_hash=None, tier=None, actor=tag,
        detail={"i": index},
    )
"""
PROCESSES: Final = ("a", "b", "c", "d")
EVENTS_EACH: Final = 50
LONG_CHAIN: Final = 10_000
VERIFY_LIMIT_SECONDS: Final = 5.0


def test_four_processes_append_fifty_events_each_without_a_lost_or_duplicated_link(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    children = [
        subprocess.Popen(
            [sys.executable, "-c", CHILD, str(store.db_path), str(store.mirror), tag, "50"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for tag in PROCESSES
    ]
    outputs = [child.communicate(timeout=300) for child in children]
    assert [child.returncode for child in children] == [0, 0, 0, 0], outputs
    rows = stored_rows(store.conn)
    assert len(rows) == len(PROCESSES) * EVENTS_EACH
    assert len({row["id"] for row in rows}) == len(rows)
    assert len({row["hash"] for row in rows}) == len(rows)
    seen = {(row["actor"], json.loads(row["detail_json"])["i"]) for row in rows}
    assert seen == {(tag, index) for tag in PROCESSES for index in range(EVENTS_EACH)}
    assert rows[0]["prev_hash"] == GENESIS
    assert all(rows[i]["prev_hash"] == rows[i - 1]["hash"] for i in range(1, len(rows)))
    assert mirror_lines(store.mirror) == [expected_line(row) for row in rows]
    report = open_ledger(store).verify_chain()
    assert report.ok
    assert (report.rows, report.warnings) == (len(rows), ())


def test_a_chain_of_ten_thousand_events_verifies_in_under_five_seconds(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    base = 1_795_000_000_000 << 80
    previous = GENESIS
    rows = []
    for index in range(LONG_CHAIN):
        row = sealed(
            {
                "id": ulid_of_value(base + index),
                "ts": "2026-11-26T10:00:00Z",
                "event": "scan",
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
    ledger = open_ledger(store)
    started = time.perf_counter()
    report = ledger.verify_chain()
    elapsed = time.perf_counter() - started
    assert report.ok
    assert (report.rows, report.head_hash, report.warnings) == (LONG_CHAIN, previous, ())
    assert elapsed < VERIFY_LIMIT_SECONDS
