"""The append-only spool: private files, one atomic write per line, a cap that drops and counts."""

import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.telemetry.hang_guard import within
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


# --- a hostile file where the spool expects a plain one ------------------------------------------


def test_a_named_pipe_at_the_day_file_is_refused_not_waited_on(tmp_path: Path) -> None:
    """Opening a FIFO for writing blocks until a reader shows up: the hook must never wait."""
    os.mkfifo(tmp_path / "20261126.jsonl")
    with within(5), pytest.raises(OSError):
        spool.append_line(str(tmp_path), T0_MS, b'{"n":1}\n', str(tmp_path / "dropped.count"))


def test_a_named_pipe_with_a_reader_still_receives_nothing(tmp_path: Path) -> None:
    pipe = tmp_path / "20261126.jsonl"
    os.mkfifo(pipe)
    reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with within(5), pytest.raises(OSError):
            spool.append_line(str(tmp_path), T0_MS, b'{"n":1}\n', str(tmp_path / "dropped.count"))
        assert os.read(reader, 100) == b""
    finally:
        os.close(reader)


def test_a_symlink_at_the_day_file_is_not_followed(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    (tmp_path / "20261126.jsonl").symlink_to(victim)
    with pytest.raises(OSError):
        spool.append_line(str(tmp_path), T0_MS, b'{"n":1}\n', str(tmp_path / "dropped.count"))
    assert victim.read_text() == "keep\n"


def test_a_dangling_symlink_is_not_created_through(tmp_path: Path) -> None:
    target = tmp_path / "not-there.txt"
    (tmp_path / "20261126.jsonl").symlink_to(target)
    with pytest.raises(OSError):
        spool.append_line(str(tmp_path), T0_MS, b'{"n":1}\n', str(tmp_path / "dropped.count"))
    assert not target.exists()


def test_append_bytes_refuses_a_named_pipe_and_a_symlink(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "errors.jsonl")
    with within(5), pytest.raises(OSError):
        spool.append_bytes(str(tmp_path / "errors.jsonl"), b"x")
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    (tmp_path / "linked.jsonl").symlink_to(victim)
    with pytest.raises(OSError):
        spool.append_bytes(str(tmp_path / "linked.jsonl"), b"x")
    assert victim.read_text() == "keep\n"


def test_a_plain_file_still_works_after_the_new_checks(tmp_path: Path) -> None:
    spool.append_bytes(str(tmp_path / "errors.jsonl"), b"a\n")
    spool.append_bytes(str(tmp_path / "errors.jsonl"), b"b\n")
    assert (tmp_path / "errors.jsonl").read_bytes() == b"a\nb\n"


def test_append_bytes_with_a_cap_stops_at_the_cap_without_failing(tmp_path: Path) -> None:
    path = tmp_path / "errors.jsonl"
    for _ in range(5):
        spool.append_bytes(str(path), b"12345\n", cap=14)
    assert path.read_bytes() == b"12345\n" * 2  # a third line would reach 18 bytes


def test_a_line_that_brings_the_log_exactly_to_its_cap_is_written(tmp_path: Path) -> None:
    path = tmp_path / "errors.jsonl"
    spool.append_bytes(str(path), b"12345\n", cap=12)
    spool.append_bytes(str(path), b"12345\n", cap=12)  # 12 bytes: exactly the cap
    spool.append_bytes(str(path), b"x", cap=12)  # one more would pass it
    assert path.read_bytes() == b"12345\n" * 2


# --- links above the file: a symlinked directory, a hard link ------------------------------------


def test_a_symlinked_directory_below_the_base_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    base = tmp_path / "home"
    base.mkdir()
    (base / "telemetry").symlink_to(outside)
    with pytest.raises(OSError):
        spool.append_bytes(str(base / "telemetry" / "errors.jsonl"), b"x", links_below=1)
    assert list(outside.iterdir()) == []


def test_a_symlinked_spool_directory_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    telemetry = tmp_path / "home" / "telemetry"
    telemetry.mkdir(parents=True)
    (telemetry / "spool").symlink_to(outside)
    with pytest.raises(OSError):
        spool.append_line(
            str(telemetry / "spool"),
            T0_MS,
            b'{"n":1}\n',
            str(telemetry / "dropped.count"),
            links_below=2,
        )
    assert list(outside.iterdir()) == []


def test_the_base_itself_may_be_a_link_because_the_owner_chose_it(tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "telemetry" / "spool").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(real)
    spool_dir = link / "telemetry" / "spool"
    assert spool.append_line(
        str(spool_dir),
        T0_MS,
        b'{"n":1}\n',
        str(link / "telemetry" / "dropped.count"),
        links_below=2,
    )
    assert (real / "telemetry" / "spool" / "20261126.jsonl").read_bytes() == b'{"n":1}\n'


def test_a_file_with_a_second_name_is_refused_and_left_alone(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    os.link(victim, tmp_path / "20261126.jsonl")
    with pytest.raises(OSError):
        spool.append_line(str(tmp_path), T0_MS, b'{"n":1}\n', str(tmp_path / "dropped.count"))
    os.link(victim, tmp_path / "errors.jsonl")
    with pytest.raises(OSError):
        spool.append_bytes(str(tmp_path / "errors.jsonl"), b"x")
    assert victim.read_text() == "keep\n"


def test_the_drop_counter_follows_the_same_rules_as_the_spool(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    home = tmp_path / "home"
    (home / "spool").mkdir(parents=True)
    (home / "telemetry").symlink_to(outside)
    spool.append_line(str(home / "spool"), T0_MS, b"0123456789\n", str(home / "d"), cap=15)
    with pytest.raises(OSError):  # the second line hits the cap and the counter is under a link
        spool.append_line(
            str(home / "spool"),
            T0_MS,
            b"0123456789\n",
            str(home / "telemetry" / "dropped.count"),
            cap=15,
            links_below=1,
            dropped_links_below=1,
        )
    assert list(outside.iterdir()) == []
