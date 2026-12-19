"""R-7: the jail's file writer and the exclude block's writer never stop at a short write.

`os.write` may take fewer bytes than it is given. `FsJail.write_file` and the exclude block's
temporary-file writer used to call it once and ignore the count, so a short write left a cut file
that was then renamed over the user's file. Both now loop until every byte is written and sync the
file before the rename. The exclude writer also named its temporary file after the process id and
opened it exclusively, so a stale file under a reused id stopped it with an uncaught
FileExistsError; the name now carries a random token, a taken name is retried a bounded number of
times, and a name that stays taken is a typed refusal.
"""

import errno
import os
import secrets
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from tests.install.skillstore.write_helpers import deadline, make_scope, new_jail
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import (
    BEGIN_MARKER,
    END_MARKER,
    block_entries,
    write_exclude_block,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TMP_X = ".yakiire/tmp/x"
NAMES = ("slugify", "other")
PLANTED = b"planted by an earlier run"
# the exclude tests drive a real throwaway repository
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _is_file(fd: int) -> bool:
    return stat.S_ISREG(os.fstat(fd).st_mode)


def short_writes(patch: pytest.MonkeyPatch, limit: int) -> list[int]:
    """Every write to a regular file takes at most `limit` bytes; the list gets each count."""
    real = os.write
    taken: list[int] = []

    def write(fd: int, data: bytes | memoryview) -> int:
        if not _is_file(fd):
            return real(fd, data)
        count = real(fd, bytes(data)[:limit])
        taken.append(count)
        return count

    patch.setattr(os, "write", write)
    return taken


def stalled_writes(patch: pytest.MonkeyPatch) -> None:
    """A write to a regular file takes nothing and says so (a full device that does not fail)."""
    real = os.write

    def write(fd: int, data: bytes | memoryview) -> int:
        return 0 if _is_file(fd) else real(fd, data)

    patch.setattr(os, "write", write)


def assert_guard_error(error: OSError) -> None:
    """The zero-progress guard's own EIO, not the harness alarm (TimeoutError is an OSError too)."""
    assert not isinstance(error, TimeoutError)
    assert error.errno == errno.EIO


def interrupted_writes(patch: pytest.MonkeyPatch) -> None:
    """A write to a regular file is cut short by Ctrl-C (a BaseException, not an Exception)."""
    real = os.write

    def write(fd: int, data: bytes | memoryview) -> int:
        if not _is_file(fd):
            return real(fd, data)
        raise KeyboardInterrupt

    patch.setattr(os, "write", write)


def full_after_one_chunk(patch: pytest.MonkeyPatch, limit: int) -> None:
    """The first write to a regular file is short, the next one fails with ENOSPC."""
    real = os.write
    seen: list[int] = []

    def write(fd: int, data: bytes | memoryview) -> int:
        if not _is_file(fd):
            return real(fd, data)
        seen.append(fd)
        if len(seen) > 1:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return real(fd, bytes(data)[:limit])

    patch.setattr(os, "write", write)


# --- FsJail.write_file -----------------------------------------------------------------------


def test_write_file_keeps_every_byte_when_each_write_is_short(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    payload = bytes(range(256)) * 8
    with monkeypatch.context() as patch:
        taken = short_writes(patch, 7)
        jail.write_file(f"{TMP_X}/f", payload)
    assert (scope / TMP_X / "f").read_bytes() == payload
    assert sum(taken) == len(payload)
    assert len(taken) > 1


def test_write_file_still_sets_the_mode_after_a_looped_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    with monkeypatch.context() as patch:
        short_writes(patch, 3)
        jail.write_file(f"{TMP_X}/f", b"0123456789", 0o640)
    assert stat.S_IMODE(os.lstat(scope / TMP_X / "f").st_mode) == 0o640


def test_write_file_syncs_the_file_once_after_its_last_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    payload = b"x" * 5000
    sizes: list[int] = []
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        sizes.append(os.fstat(fd).st_size)
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fsync)
        jail.write_file(f"{TMP_X}/f", payload)
    assert sizes == [len(payload)]


def test_a_write_that_takes_nothing_is_an_error_not_a_hang(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    with monkeypatch.context() as patch:
        stalled_writes(patch)
        with deadline(10), pytest.raises(OSError) as info:
            jail.write_file(f"{TMP_X}/f", b"never written")
    assert_guard_error(info.value)


# --- the exclude block's temporary-file writer -----------------------------------------------


def make_repo(path: Path) -> Path:
    path.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=path, check=True, capture_output=True)
    return path.resolve()


def exclude_of(repo: Path) -> Path:
    return repo / ".git" / "info" / "exclude"


def text_of(repo: Path) -> bytes:
    path = exclude_of(repo)
    return path.read_bytes() if path.exists() else b""


def temporaries(repo: Path) -> list[str]:
    return sorted(
        entry.name
        for entry in exclude_of(repo).parent.iterdir()
        if entry.name.startswith(".yakiire-")
    )


def spy_replace(patch: pytest.MonkeyPatch, events: list[tuple[str, int]]) -> None:
    real = os.replace

    def replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        events.append(("replace:" + Path(src).name, 0))
        real(src, dst)

    patch.setattr(os, "replace", replace)


@pytest.mark.git
@needs_git
def test_the_exclude_block_survives_short_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    before = text_of(repo)
    with monkeypatch.context() as patch:
        taken = short_writes(patch, 5)
        result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    after = text_of(repo)
    block = [BEGIN_MARKER, *block_entries(NAMES), END_MARKER]
    assert after.startswith(before)
    assert after.decode().splitlines()[-len(block) :] == block
    assert sum(taken) == len(after)
    assert temporaries(repo) == []


@pytest.mark.git
@needs_git
def test_the_exclude_file_is_synced_before_it_replaces_the_old_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    events: list[tuple[str, int]] = []
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        events.append(("fsync", os.fstat(fd).st_size))
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fsync)
        spy_replace(patch, events)
        write_exclude_block(repo, NAMES, home=world.home)
    final_size = exclude_of(repo).stat().st_size
    assert [name.split(":")[0] for name, _ in events] == ["fsync", "replace"]
    assert events[0] == ("fsync", final_size)


@pytest.mark.git
@needs_git
def test_a_stale_temporary_named_for_a_reused_process_id_does_not_stop_the_write(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    stale = exclude_of(repo).parent / f".yakiire-{os.getpid()}.tmp"
    stale.write_bytes(PLANTED)
    result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    assert BEGIN_MARKER in text_of(repo).decode()
    assert stale.read_bytes() == PLANTED


@pytest.mark.git
@needs_git
def test_a_taken_temporary_name_is_skipped_and_the_next_token_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    tokens = iter(["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"])
    taken = exclude_of(repo).parent / ".yakiire-aaaaaaaaaaaaaaaa.tmp"
    taken.write_bytes(PLANTED)
    events: list[tuple[str, int]] = []
    with monkeypatch.context() as patch:
        patch.setattr(secrets, "token_hex", lambda _size=None: next(tokens))
        spy_replace(patch, events)
        result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    assert events == [("replace:.yakiire-bbbbbbbbbbbbbbbb.tmp", 0)]
    assert taken.read_bytes() == PLANTED
    assert temporaries(repo) == [taken.name]


@pytest.mark.git
@needs_git
def test_when_every_temporary_name_is_taken_the_refusal_is_typed_and_nothing_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    before = text_of(repo)
    asked: list[int | None] = []

    def token(size: int | None = None) -> str:
        asked.append(size)
        return "cccccccccccccccc"

    taken = exclude_of(repo).parent / ".yakiire-cccccccccccccccc.tmp"
    taken.write_bytes(PLANTED)
    with monkeypatch.context() as patch:
        patch.setattr(secrets, "token_hex", token)
        with pytest.raises(InstallError) as info:
            write_exclude_block(repo, NAMES, home=world.home)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "temp_exists"
    assert 2 <= len(asked) <= 32
    assert text_of(repo) == before
    assert taken.read_bytes() == PLANTED
    assert temporaries(repo) == [taken.name]


@pytest.mark.git
@needs_git
def test_a_write_that_takes_nothing_leaves_the_exclude_file_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    before = text_of(repo)
    with monkeypatch.context() as patch:
        stalled_writes(patch)
        with deadline(10), pytest.raises(OSError) as info:
            write_exclude_block(repo, NAMES, home=world.home)
    assert_guard_error(info.value)
    assert text_of(repo) == before
    assert temporaries(repo) == []


@pytest.mark.git
@needs_git
def test_a_write_that_fails_after_a_short_one_leaves_the_exclude_file_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    before = text_of(repo)
    with monkeypatch.context() as patch:
        full_after_one_chunk(patch, 3)
        with pytest.raises(OSError) as info:
            write_exclude_block(repo, NAMES, home=world.home)
    assert info.value.errno == errno.ENOSPC
    assert text_of(repo) == before
    assert temporaries(repo) == []


@pytest.mark.git
@needs_git
def test_an_interrupted_write_removes_the_temporary_file_and_leaves_the_exclude_file_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    before = text_of(repo)
    with monkeypatch.context() as patch:
        interrupted_writes(patch)
        with pytest.raises(KeyboardInterrupt):
            write_exclude_block(repo, NAMES, home=world.home)
    assert text_of(repo) == before
    assert temporaries(repo) == []
