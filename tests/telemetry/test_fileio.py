"""The small-file reader shared by the hook and the inventory: regular, capped, never blocking."""

import os
from pathlib import Path

import pytest

from tests.telemetry.hang_guard import within
from yakiire.telemetry import fileio


def test_a_regular_file_is_read(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    path.write_bytes(b'{"a": 1}')
    assert fileio.read_small_regular_file(path, 100) == b'{"a": 1}'


def test_a_missing_file_is_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        fileio.read_small_regular_file(tmp_path / "nope", 100)


def test_a_named_pipe_is_refused_without_blocking(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe.json"
    os.mkfifo(pipe)
    with within(10), pytest.raises(OSError, match="regular"):
        fileio.read_small_regular_file(pipe, 100)


def test_a_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        fileio.read_small_regular_file(tmp_path, 100)


def test_a_file_exactly_at_the_cap_is_read_and_one_byte_over_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"x" * 10)
    assert fileio.read_small_regular_file(path, 10) == b"x" * 10
    with pytest.raises(OSError, match="over"):
        fileio.read_small_regular_file(path, 9)


def test_a_symlink_to_a_regular_file_is_followed(tmp_path: Path) -> None:
    """Dotfile managers link config files into place."""
    real = tmp_path / "real.json"
    real.write_bytes(b"{}")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert fileio.read_small_regular_file(link, 100) == b"{}"


# --- reading a log or spool file line by line, with nothing to stall or exhaust it ------


def lines_of(path: Path, cap: int) -> list[bytes | None]:
    with fileio.open_regular_file(path) as handle:
        return list(fileio.capped_lines(handle, cap))


def test_a_regular_file_opens_and_reads(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"one\ntwo\n")
    assert lines_of(path, 100) == [b"one\n", b"two\n"]


def test_a_missing_file_is_file_not_found_for_the_line_reader_too(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        fileio.open_regular_file(tmp_path / "nope")


def test_a_named_pipe_is_refused_by_the_line_reader_without_blocking(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe.jsonl"
    os.mkfifo(pipe)
    with within(5), pytest.raises(OSError, match="regular"):
        fileio.open_regular_file(pipe)


def test_a_symlink_is_refused_by_the_line_reader(tmp_path: Path) -> None:
    real = tmp_path / "real.jsonl"
    real.write_bytes(b"one\n")
    (tmp_path / "link.jsonl").symlink_to(real)
    with pytest.raises(OSError):
        fileio.open_regular_file(tmp_path / "link.jsonl")


def test_a_directory_is_refused_by_the_line_reader(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        fileio.open_regular_file(tmp_path)


def test_a_line_over_the_cap_is_reported_as_none_and_the_next_line_still_reads(
    tmp_path: Path,
) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"ok\n" + b"x" * 50 + b"\nafter\n")
    assert lines_of(path, 10) == [b"ok\n", None, b"after\n"]


def test_a_line_exactly_at_the_cap_is_kept_and_one_byte_over_is_not(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"x" * 10 + b"\n" + b"y" * 11 + b"\n")
    assert lines_of(path, 10) == [b"x" * 10 + b"\n", None]


def test_an_unterminated_last_line_is_read_and_an_unterminated_long_one_is_reported(
    tmp_path: Path,
) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"short\nlast")
    assert lines_of(path, 10) == [b"short\n", b"last"]
    path.write_bytes(b"short\n" + b"z" * 500)
    assert lines_of(path, 10) == [b"short\n", None]


def test_a_huge_single_line_is_reported_once_and_not_returned(tmp_path: Path) -> None:
    """3 MiB with no newline at a 1000-byte cap: one None, nothing else, nothing kept."""
    path = tmp_path / "big.jsonl"
    with path.open("wb") as handle:
        handle.write(b"a" * (3 * 1024 * 1024))
    with fileio.open_regular_file(path) as handle:
        result = list(fileio.capped_lines(handle, 1000))
    assert result == [None]


def test_a_file_over_the_size_cap_is_refused_and_one_at_the_cap_is_opened(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"x" * 10)
    with fileio.open_regular_file(path, 10) as handle:
        assert handle.read() == b"x" * 10
    with pytest.raises(OSError, match="over"):
        fileio.open_regular_file(path, 9)


def test_a_sparse_file_is_refused_by_its_size_before_a_byte_is_read(tmp_path: Path) -> None:
    """A file that claims terabytes would take hours to read to the end."""
    path = tmp_path / "sparse.jsonl"
    with path.open("wb") as handle:
        handle.truncate(5 * 1024 * 1024 * 1024 * 1024)  # 5 TiB, sparse: no space on disk
    with within(5), pytest.raises(OSError, match="over"):
        fileio.open_regular_file(path, 128 * 1024 * 1024)
