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
