"""The append-only spool: private files, one atomic write per line, a cap that drops and counts."""

import json
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from yakiire.telemetry import spool

T0_MS = 1_795_687_200_000  # 2026-11-26T10:00:00Z


def test_the_file_is_named_after_the_utc_day() -> None:
    assert spool.day_file_name(T0_MS) == "20261126.jsonl"
    assert spool.day_file_name(T0_MS + 14 * 3_600_000) == "20261127.jsonl"  # 10:00Z + 14 h
    assert spool.day_file_name(0) == "19700101.jsonl"


def test_lines_are_appended_in_order_to_a_private_file(tmp_path: Path) -> None:
    dropped = str(tmp_path / "dropped.count")
    for index in range(3):
        assert spool.append_line(str(tmp_path), T0_MS, f'{{"n":{index}}}\n'.encode(), dropped)
    path = tmp_path / "20261126.jsonl"
    assert path.read_text().splitlines() == ['{"n":0}', '{"n":1}', '{"n":2}']
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_at_the_cap_a_line_is_dropped_and_counted(tmp_path: Path) -> None:
    dropped = tmp_path / "dropped.count"
    line = b"0123456789\n"  # 11 bytes
    results = [
        spool.append_line(str(tmp_path), T0_MS, line, str(dropped), cap=25) for _ in range(5)
    ]
    assert results == [True, True, False, False, False]  # 22 bytes fit, the third would reach 33
    assert (tmp_path / "20261126.jsonl").read_bytes() == line * 2
    assert dropped.stat().st_size == 3  # one byte per dropped line
    assert stat.S_IMODE(dropped.stat().st_mode) == 0o600


def test_a_line_that_exactly_fits_is_kept(tmp_path: Path) -> None:
    dropped = str(tmp_path / "dropped.count")
    assert spool.append_line(str(tmp_path), T0_MS, b"x" * 9 + b"\n", dropped, cap=10)
    assert not spool.append_line(str(tmp_path), T0_MS, b"\n", dropped, cap=10)


def test_concurrent_hooks_never_interleave_lines(tmp_path: Path) -> None:
    """Several hooks of one session run in parallel; every line must arrive whole."""
    dropped = str(tmp_path / "dropped.count")

    def worker(worker_id: int) -> None:
        for sequence in range(300):
            line = json.dumps({"worker": worker_id, "seq": sequence, "pad": "p" * 500}) + "\n"
            spool.append_line(str(tmp_path), T0_MS, line.encode(), dropped)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(8)))
    rows = [json.loads(line) for line in (tmp_path / "20261126.jsonl").read_text().splitlines()]
    assert len(rows) == 8 * 300
    assert {(row["worker"], row["seq"]) for row in rows} == {
        (w, s) for w in range(8) for s in range(300)
    }
