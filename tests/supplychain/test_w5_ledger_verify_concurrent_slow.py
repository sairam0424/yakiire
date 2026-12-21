"""W5-U1b, R-8 (slow): a verifier beside four appending processes never sees `mirror_truncated`.

One `approve` row is seeded with its mirror line. Four child processes then append 50 `scan`
events each to the same database and mirror, while the parent, on its own connection, loops
`verify_chain` and `approvals_for` until the children exit. `Ledger._verify` reads the mirror
before the rows (rows only ever lead it), so a reader may meet the warning `mirror_behind` but
never `mirror_truncated`, and never a `LedgerTampered`. The newest approve row keeps its own
line the whole time, so the answer of `approvals_for` is the seed on every read.

A mutant that reads the rows before the mirror must turn this red within the loop (several runs
may be needed); the main loop decides from the base runs whether the read lock (W5-U5) is built.
"""

import subprocess
import sys
import time
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    SUBJECT,
    Store,
    make_store,
    mirror_lines,
    open_ledger,
    stored_rows,
)
from yakiire.core.db import open_db
from yakiire.supplychain.errors import LedgerTampered
from yakiire.supplychain.ledger import MIRROR_TRUNCATED

pytestmark = pytest.mark.slow

PROCESSES: Final = ("a", "b", "c", "d")
EVENTS_EACH: Final = 50
CHILD_DEADLINE_SECONDS: Final = 300.0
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


def start_children(store: Store) -> list[subprocess.Popen[str]]:
    return [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                CHILD,
                str(store.db_path),
                str(store.mirror),
                tag,
                str(EVENTS_EACH),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for tag in PROCESSES
    ]


def test_r8_a_verifier_beside_four_appending_processes_never_sees_a_truncated_mirror(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    seed = open_ledger(store).append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={"n": 0}
    )
    reader = open_ledger(store, conn=open_db(store.db_path))
    children = start_children(store)
    reports = []
    raised: list[str] = []
    approvals_seen = []
    deadline = time.monotonic() + CHILD_DEADLINE_SECONDS
    while True:
        reports.append(reader.verify_chain())
        try:
            approvals_seen.append(reader.approvals_for(BASIC, "external"))
        except LedgerTampered as exc:
            raised.append(str(exc))
        if all(child.poll() is not None for child in children):
            break
        if time.monotonic() > deadline:
            for child in children:
                child.kill()
            pytest.fail("the appending children did not finish in time")
    outputs = [child.communicate(timeout=CHILD_DEADLINE_SECONDS) for child in children]
    assert [child.returncode for child in children] == [0, 0, 0, 0], outputs
    print(f"R-8 pin: {len(reports)} verify_chain and {len(approvals_seen)} approvals_for reads")
    assert raised == []
    assert [report.reason for report in reports if report.reason == MIRROR_TRUNCATED] == []
    assert [report.reason for report in reports if report.tampered] == []
    assert all(approvals == (seed,) for approvals in approvals_seen)
    final = open_ledger(store).verify_chain()
    total = 1 + len(PROCESSES) * EVENTS_EACH
    assert final.ok
    assert (final.rows, final.warnings) == (total, ())
    assert len(stored_rows(store.conn)) == total
    assert len(mirror_lines(store.mirror)) == total
