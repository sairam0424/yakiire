"""S12 step 6 (slow): six processes update one `skills.lock` at once.

Each child adds eight entries with `update_lock`, pausing inside the change so that the
read-modify-write of two processes would overlap without the `flock` on `skills.lock.lck`. With the
lock every one of the 48 entries must be in the file, and nothing else must be in the folder.
"""

import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

pytestmark = pytest.mark.slow

CHILD: Final = """
import sys
import time

from yakiire.supplychain.lockfile import (
    LockEntry, LockProvenance, LockScan, LockSource, update_lock, with_entry,
)

path, tag, count = sys.argv[1], sys.argv[2], int(sys.argv[3])


def entry(name):
    return LockEntry(
        kind="skill", name=name, origin="local", tier="external", approved_at_tier="external",
        folder_hash="a" * 64, file_count=1, total_bytes=1, has_scripts=False, external_urls=(),
        risk_class="R1",
        scan=LockScan(tool="t", version="1", ruleset_version="1.0.0", mode="static",
                      recommendation="SAFE", complete=True),
        provenance=LockProvenance(level=0, basis="tofu"),
        source=LockSource(type="path", path="skills/x"),
    )


for index in range(count):
    new = entry(f"{tag}-{index}")

    def change(lock, new=new):
        time.sleep(0.004)
        return with_entry(lock, new.key, new)

    update_lock(path, change, wait_seconds=120.0)
"""

PROCESSES: Final = 6
PER_PROCESS: Final = 8


def test_concurrent_updates_lose_no_entry(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import load_lock

    path = tmp_path / "skills.lock"
    children = [
        subprocess.Popen(
            [sys.executable, "-c", CHILD, str(path), f"p{n}", str(PER_PROCESS)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for n in range(PROCESSES)
    ]
    outputs = [child.communicate(timeout=180) for child in children]
    assert [child.returncode for child in children] == [0] * PROCESSES, outputs
    lock = load_lock(path)
    expected = {f"skill:p{n}-{i}@local" for n in range(PROCESSES) for i in range(PER_PROCESS)}
    assert set(lock.entries) == expected
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skills.lock", "skills.lock.lck"]
