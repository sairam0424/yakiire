"""safeio: the only reader of untrusted files and the only writer of report files.

The reads must fail fast on a FIFO, a symlink or a sparse multi-gigabyte file, never read past
the cap, and notice a file that changes underneath them. The write is atomic and private.
"""

import errno
import os
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.support.adversarial import fake_os
from tests.support.paths import SRC
from yakiire.core import safeio
from yakiire.core.errors import YakiireError
from yakiire.core.safeio import (
    UnsafeFile,
    read_untrusted_bytes,
    read_untrusted_prefix,
    read_untrusted_text,
    write_private_file,
)

KIB = 1024
SPARSE_BYTES = 20 * 1024**3
FIFO_TIMEOUT_S = 20

# Run in a child process with a time limit: a reader that blocks on a FIFO must fail this test,
# not hang the whole suite.
FIFO_PROBE = """
import sys
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes, read_untrusted_prefix

reads = (
    lambda p: read_untrusted_bytes(p, max_bytes=10),
    lambda p: read_untrusted_prefix(p, n=10),
)
for read in reads:
    try:
        read(sys.argv[1])
    except UnsafeFile as exc:
        print(exc.reason)
"""


@contextmanager
def umask(value: int) -> Iterator[None]:
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def reason_of(
    path: Path | str,
    *,
    max_bytes: int = KIB,
    expect_size: int | None = None,
    expect_ino: int | None = None,
) -> str:
    """The reason `read_untrusted_bytes` refuses `path` with (fails the test if it does not)."""
    with pytest.raises(UnsafeFile) as caught:
        read_untrusted_bytes(
            path, max_bytes=max_bytes, expect_size=expect_size, expect_ino=expect_ino
        )
    return caught.value.reason


def sparse_file(path: Path, size: int) -> Path:
    try:
        with path.open("wb") as handle:
            handle.truncate(size)
    except OSError as exc:
        pytest.skip(f"this filesystem cannot make a {size}-byte sparse file: {exc}")
    return path


# --- reading ----------------------------------------------------------------------------------


def test_a_regular_file_is_read_whole(tmp_path: Path) -> None:
    target = tmp_path / "SKILL.md"
    target.write_bytes(b"---\nname: x\n---\n")
    assert read_untrusted_bytes(target, max_bytes=KIB) == b"---\nname: x\n---\n"
    assert read_untrusted_bytes(str(target), max_bytes=KIB) == b"---\nname: x\n---\n"


def test_an_empty_file_reads_as_nothing(tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.write_bytes(b"")
    assert read_untrusted_bytes(target, max_bytes=0) == b""


def test_the_cap_is_inclusive(tmp_path: Path) -> None:
    target = tmp_path / "ten"
    target.write_bytes(b"0123456789")
    assert read_untrusted_bytes(target, max_bytes=10) == b"0123456789"
    assert reason_of(target, max_bytes=9) == "too_large"


def test_a_file_over_the_cap_is_refused_before_it_is_read(tmp_path: Path) -> None:
    big = sparse_file(tmp_path / "big", SPARSE_BYTES)
    assert reason_of(big, max_bytes=KIB * KIB) == "too_large"


def test_a_missing_file_is_unreadable(tmp_path: Path) -> None:
    assert reason_of(tmp_path / "missing") == "unreadable"


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read a mode 000 file"
)
def test_a_file_without_read_permission_is_unreadable(tmp_path: Path) -> None:
    target = tmp_path / "locked"
    target.write_bytes(b"secret")
    target.chmod(0o000)
    try:
        assert reason_of(target) == "unreadable"
    finally:
        target.chmod(0o600)


def test_a_directory_is_not_a_regular_file(tmp_path: Path) -> None:
    assert reason_of(tmp_path) == "not_regular"


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="no /dev/zero on this system")
def test_a_device_is_not_a_regular_file() -> None:
    assert reason_of("/dev/zero") == "not_regular"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
def test_a_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "SKILL.md"
    os.mkfifo(fifo)
    done = subprocess.run(
        [sys.executable, "-S", "-c", FIFO_PROBE, str(fifo)],
        capture_output=True,
        text=True,
        cwd=SRC,
        timeout=FIFO_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["not_regular", "not_regular"]


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW on this system")
class TestSymlinks:
    def test_a_symlink_to_a_regular_file_is_refused(self, tmp_path: Path) -> None:
        real = tmp_path / "real.md"
        real.write_bytes(b"x")
        link = tmp_path / "SKILL.md"
        link.symlink_to(real)
        assert reason_of(link) == "symlink"

    def test_a_symlink_to_dev_zero_is_refused_not_read(self, tmp_path: Path) -> None:
        if not Path("/dev/zero").exists():
            pytest.skip("no /dev/zero on this system")
        link = tmp_path / "SKILL.md"
        link.symlink_to("/dev/zero")
        assert reason_of(link, max_bytes=KIB * KIB * KIB) == "symlink"

    def test_a_dangling_symlink_is_refused(self, tmp_path: Path) -> None:
        link = tmp_path / "SKILL.md"
        link.symlink_to(tmp_path / "nowhere")
        assert reason_of(link) == "symlink"

    def test_a_symlinked_directory_in_the_path_is_followed(self, tmp_path: Path) -> None:
        """Only the final component is checked, as O_NOFOLLOW does; callers check containment."""
        real = tmp_path / "real"
        real.mkdir()
        (real / "SKILL.md").write_bytes(b"x")
        (tmp_path / "linkdir").symlink_to(real)
        assert read_untrusted_bytes(tmp_path / "linkdir" / "SKILL.md", max_bytes=KIB) == b"x"

    def test_the_prefix_reader_refuses_a_symlink_too(self, tmp_path: Path) -> None:
        real = tmp_path / "real.md"
        real.write_bytes(b"x")
        link = tmp_path / "SKILL.md"
        link.symlink_to(real)
        with pytest.raises(UnsafeFile) as caught:
            read_untrusted_prefix(link, n=10)
        assert caught.value.reason == "symlink"


# --- a file that changes while it is read -----------------------------------------------------


def racing_os(target: Path, new_content: bytes) -> object:
    """An `os` whose fstat rewrites `target` right after measuring it."""
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        target.write_bytes(new_content)
        return info

    return fake_os(fstat=fstat)


def test_a_file_that_shrinks_after_the_size_check_is_reported_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"x" * 100)
    monkeypatch.setattr(safeio, "os", racing_os(target, b"x" * 10))
    assert reason_of(target) == "changed"


def test_a_file_that_grows_after_the_size_check_is_reported_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"x" * 100)
    monkeypatch.setattr(safeio, "os", racing_os(target, b"x" * 200))
    assert reason_of(target) == "changed"


def test_a_file_that_grows_past_the_cap_is_never_read_past_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"x" * 10)
    monkeypatch.setattr(safeio, "os", racing_os(target, b"x" * 5000))
    assert reason_of(target, max_bytes=10) == "changed"


def test_the_expected_size_and_inode_make_the_read_descriptor_verified(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"hello")
    info = target.stat()
    ok = read_untrusted_bytes(
        target, max_bytes=KIB, expect_size=info.st_size, expect_ino=info.st_ino
    )
    assert ok == b"hello"


def test_a_different_size_than_listed_is_reported_changed(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"hello")
    assert reason_of(target, expect_size=4) == "changed"


def test_a_different_inode_than_listed_is_reported_changed(tmp_path: Path) -> None:
    """The file was swapped for another of the same size between the listing and the open."""
    target = tmp_path / "f"
    target.write_bytes(b"hello")
    listed_ino = target.stat().st_ino
    swap = tmp_path / "swap"
    swap.write_bytes(b"HELLO")
    os.replace(swap, target)
    assert target.stat().st_ino != listed_ino
    assert reason_of(target, expect_size=5, expect_ino=listed_ino) == "changed"


# --- the prefix reader ------------------------------------------------------------------------


def test_the_prefix_is_at_most_n_bytes(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"0123456789")
    assert read_untrusted_prefix(target, n=4) == b"0123"
    assert read_untrusted_prefix(target, n=10) == b"0123456789"
    assert read_untrusted_prefix(target, n=100) == b"0123456789"
    assert read_untrusted_prefix(target, n=0) == b""


def test_the_prefix_of_a_huge_sparse_file_is_cheap(tmp_path: Path) -> None:
    big = sparse_file(tmp_path / "big", SPARSE_BYTES)
    assert read_untrusted_prefix(big, n=65_600) == bytes(65_600)


def test_the_prefix_reader_refuses_a_directory_and_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(UnsafeFile) as directory:
        read_untrusted_prefix(tmp_path, n=10)
    assert directory.value.reason == "not_regular"
    with pytest.raises(UnsafeFile) as missing:
        read_untrusted_prefix(tmp_path / "missing", n=10)
    assert missing.value.reason == "unreadable"


def test_a_negative_size_is_a_bug_in_the_caller(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"x")
    with pytest.raises(ValueError):
        read_untrusted_prefix(target, n=-1)
    with pytest.raises(ValueError):
        read_untrusted_bytes(target, max_bytes=-1)


# --- text -------------------------------------------------------------------------------------


def test_text_is_decoded_as_strict_utf8(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes("café \U0001f600\n".encode())
    assert read_untrusted_text(target, max_bytes=KIB) == "café \U0001f600\n"


def test_a_byte_order_mark_and_crlf_are_kept_for_the_parser_to_judge(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"\xef\xbb\xbf---\r\nname: x\r\n---\r\n")
    expected = "\ufeff---\r\nname: x\r\n---\r\n"
    assert read_untrusted_text(target, max_bytes=KIB) == expected


def test_an_empty_file_is_empty_text(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"")
    assert read_untrusted_text(target, max_bytes=KIB) == ""


@pytest.mark.parametrize(
    "content",
    [b"abc\x00def", b"\x00", b"\xff\xfe", b"caf\xe9", b"\xed\xa0\x80"],
    ids=["nul-inside", "nul-only", "bad-start-byte", "latin-1", "lone-surrogate"],
)
def test_nul_and_invalid_utf8_are_not_text(tmp_path: Path, content: bytes) -> None:
    target = tmp_path / "f"
    target.write_bytes(content)
    with pytest.raises(UnsafeFile) as caught:
        read_untrusted_text(target, max_bytes=KIB)
    assert caught.value.reason == "not_text"


def test_text_over_the_cap_is_too_large_not_not_text(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"a" * 11)
    with pytest.raises(UnsafeFile) as caught:
        read_untrusted_text(target, max_bytes=10)
    assert caught.value.reason == "too_large"


# --- the error --------------------------------------------------------------------------------


def test_the_error_is_a_yakiire_error_with_exit_code_2() -> None:
    error = UnsafeFile("symlink", "SKILL.md")
    assert isinstance(error, YakiireError)
    assert error.exit_code == 2
    assert error.reason == "symlink"
    assert error.label == "SKILL.md"
    assert "SKILL.md" in str(error)


def test_the_label_is_escaped_so_the_message_cannot_drive_a_terminal(tmp_path: Path) -> None:
    hostile = str(tmp_path / "bad\x1b[2J\nname")
    error = UnsafeFile("unreadable", hostile)
    assert "\x1b" not in error.label and "\n" not in error.label
    assert "\\x1b" in error.label and "\\n" in error.label
    assert "\x1b" not in str(error) and "\n" not in str(error)


def test_a_failure_to_read_names_the_file_with_the_escaped_path(tmp_path: Path) -> None:
    hostile = tmp_path / "no\x1b[2Jfile"
    with pytest.raises(UnsafeFile) as caught:
        read_untrusted_bytes(hostile, max_bytes=KIB)
    assert "\\x1b" in str(caught.value) and "\x1b" not in str(caught.value)


# --- the private write ------------------------------------------------------------------------


# 0o277 takes the owner's write bit off a new file: only the explicit fchmod puts it back.
@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077, 0o277])
def test_a_new_file_is_private_whatever_the_umask(tmp_path: Path, mask: int) -> None:
    target = tmp_path / f"report{mask}.json"
    with umask(mask):
        write_private_file(target, b'{"ok":true}')
    assert target.read_bytes() == b'{"ok":true}'
    assert mode_of(target) == 0o600


def test_an_existing_file_is_replaced_and_ends_up_private(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    target.write_bytes(b"old")
    target.chmod(0o644)
    write_private_file(str(target), b"new")
    assert target.read_bytes() == b"new"
    assert mode_of(target) == 0o600


def test_no_temporary_file_is_left_behind(tmp_path: Path) -> None:
    write_private_file(tmp_path / "a.json", b"1")
    write_private_file(tmp_path / "a.json", b"2")
    assert [p.name for p in tmp_path.iterdir()] == ["a.json"]


def test_the_temporary_file_is_private_and_next_to_the_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}
    real_replace = os.replace

    def spy(source: str | Path, destination: str | Path) -> None:
        seen["parent"] = Path(source).parent
        seen["mode"] = mode_of(Path(source))
        real_replace(source, destination)

    target = tmp_path / "report.json"
    with umask(0o000):
        monkeypatch.setattr(safeio, "os", fake_os(replace=spy))
        write_private_file(target, b"x")
    assert seen == {"parent": tmp_path, "mode": 0o600}


def test_a_failed_write_leaves_the_old_file_and_no_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "report.json"
    target.write_bytes(b"old")

    def full_disk(fd: int) -> None:
        raise OSError(errno.ENOSPC, "no space left on device")

    monkeypatch.setattr(safeio, "os", fake_os(fsync=full_disk))
    with pytest.raises(OSError, match="no space"):
        write_private_file(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"old"
    assert [p.name for p in tmp_path.iterdir()] == ["report.json"]


def test_a_missing_folder_is_an_os_error_not_a_refusal(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        write_private_file(tmp_path / "no" / "such" / "dir" / "r.json", b"x")


class TestRefusedDestinations:
    def test_a_symlink_destination_is_refused_and_its_target_untouched(
        self, tmp_path: Path
    ) -> None:
        victim = tmp_path / "victim.txt"
        victim.write_bytes(b"precious")
        link = tmp_path / "report.json"
        link.symlink_to(victim)
        with pytest.raises(UnsafeFile) as caught:
            write_private_file(link, b"overwritten")
        assert caught.value.reason == "symlink"
        assert victim.read_bytes() == b"precious"
        assert link.is_symlink()

    def test_a_dangling_symlink_destination_is_refused(self, tmp_path: Path) -> None:
        link = tmp_path / "report.json"
        link.symlink_to(tmp_path / "nowhere")
        with pytest.raises(UnsafeFile) as caught:
            write_private_file(link, b"x")
        assert caught.value.reason == "symlink"
        assert not (tmp_path / "nowhere").exists()

    def test_a_directory_destination_is_refused(self, tmp_path: Path) -> None:
        folder = tmp_path / "report.json"
        folder.mkdir()
        with pytest.raises(UnsafeFile) as caught:
            write_private_file(folder, b"x")
        assert caught.value.reason == "not_regular"
        assert folder.is_dir()

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
    def test_a_fifo_destination_is_refused(self, tmp_path: Path) -> None:
        fifo = tmp_path / "report.json"
        os.mkfifo(fifo)
        with pytest.raises(UnsafeFile) as caught:
            write_private_file(fifo, b"x")
        assert caught.value.reason == "not_regular"
        assert stat.S_ISFIFO(fifo.lstat().st_mode)
