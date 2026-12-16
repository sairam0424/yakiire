"""S12 step 6: `write_shared_file`, the writer of the lock whose mode the umask decides.

`safeio.write_private_file` is frozen and always writes 0600; the lock is a file a team may share,
so it is created 0666 and left to the umask (0644 under the usual 022). The write is atomic: a new
file in the same folder, fsync, `os.replace`, fsync of the folder; a symlink or a folder in the way
is refused, and a failure leaves the old file as it was and no temporary file behind.
"""

import errno
import os
import stat
from pathlib import Path

import pytest

from tests.supplychain.lock_support import umask


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.parametrize("mask", [0o022, 0o077, 0o002, 0o027, 0o000])
def test_mode_is_0666_minus_the_umask(tmp_path: Path, mask: int) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    target = tmp_path / "skills.lock"
    with umask(mask):
        write_shared_file(target, b"{}\n")
    assert _mode(target) == 0o666 & ~mask


def test_usual_umask_gives_0644_and_a_file_is_never_wider_than_the_umask_allows(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    target = tmp_path / "a"
    with umask(0o022):
        write_shared_file(target, b"x")
    assert _mode(target) == 0o644
    with umask(0o077):
        write_shared_file(target, b"y")
    assert _mode(target) == 0o600
    assert _mode(target) & 0o077 == 0


def test_an_existing_file_is_replaced_whole(tmp_path: Path) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    target = tmp_path / "f"
    target.write_bytes(b"old content that is longer than the new one")
    write_shared_file(target, b"new")
    assert target.read_bytes() == b"new"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f"]


def test_the_bytes_survive_short_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    real = os.write

    def short(fd: int, data: bytes | memoryview) -> int:
        return real(fd, bytes(data)[:7])

    monkeypatch.setattr(os, "write", short)
    payload = bytes(range(256)) * 40
    target = tmp_path / "f"
    write_shared_file(target, payload)
    monkeypatch.undo()
    assert target.read_bytes() == payload


def test_a_symlink_destination_is_refused_and_its_target_untouched(tmp_path: Path) -> None:
    from yakiire.core.safeio import UnsafeFile
    from yakiire.supplychain.atomicfile import write_shared_file

    victim = tmp_path / "victim"
    victim.write_bytes(b"precious")
    link = tmp_path / "skills.lock"
    link.symlink_to(victim)
    with pytest.raises(UnsafeFile) as caught:
        write_shared_file(link, b"overwritten")
    assert caught.value.reason == "symlink"
    assert victim.read_bytes() == b"precious"
    assert link.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skills.lock", "victim"]


def test_a_dangling_symlink_destination_is_refused(tmp_path: Path) -> None:
    from yakiire.core.safeio import UnsafeFile
    from yakiire.supplychain.atomicfile import write_shared_file

    link = tmp_path / "skills.lock"
    link.symlink_to(tmp_path / "nowhere")
    with pytest.raises(UnsafeFile):
        write_shared_file(link, b"x")
    assert not (tmp_path / "nowhere").exists()


def test_a_folder_destination_is_refused(tmp_path: Path) -> None:
    from yakiire.core.safeio import UnsafeFile
    from yakiire.supplychain.atomicfile import write_shared_file

    folder = tmp_path / "skills.lock"
    folder.mkdir()
    with pytest.raises(UnsafeFile) as caught:
        write_shared_file(folder, b"x")
    assert caught.value.reason == "not_regular"
    assert folder.is_dir()
    assert list(folder.iterdir()) == []


def _kind_of(fd: int) -> str:
    return "file" if stat.S_ISREG(os.fstat(fd).st_mode) else "dir"


def test_a_failing_fsync_of_the_file_leaves_the_old_file_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    target = tmp_path / "skills.lock"
    target.write_bytes(b"old")
    real = os.fsync

    def failing(fd: int) -> None:
        if _kind_of(fd) == "file":
            raise OSError(errno.EIO, "injected fsync failure")
        real(fd)

    monkeypatch.setattr(os, "fsync", failing)
    with pytest.raises(OSError, match="injected"):
        write_shared_file(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["skills.lock"]


def test_the_file_is_synced_before_the_replace_and_the_folder_after_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    steps: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        steps.append(_kind_of(fd))
        real_fsync(fd)

    def replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        steps.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    write_shared_file(tmp_path / "f", b"data")
    monkeypatch.undo()
    assert steps == ["file", "replace", "dir"]


def test_a_failing_fsync_of_the_folder_is_reported_not_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    real = os.fsync

    def failing(fd: int) -> None:
        if _kind_of(fd) == "dir":
            raise OSError(errno.EIO, "injected folder fsync failure")
        real(fd)

    monkeypatch.setattr(os, "fsync", failing)
    with pytest.raises(OSError, match="injected"):
        write_shared_file(tmp_path / "f", b"data")
    monkeypatch.undo()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f"]


def test_a_failing_replace_leaves_the_old_file_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    target = tmp_path / "f"
    target.write_bytes(b"old")

    def failing(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError(errno.EXDEV, "injected replace failure")

    monkeypatch.setattr(os, "replace", failing)
    with pytest.raises(OSError, match="injected"):
        write_shared_file(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f"]


def test_a_missing_folder_is_the_os_error(tmp_path: Path) -> None:
    from yakiire.supplychain.atomicfile import write_shared_file

    with pytest.raises(FileNotFoundError):
        write_shared_file(tmp_path / "no" / "such" / "f", b"x")
