"""R-11 part 2: the exclude read-modify-write runs under a flock on the `info` folder.

Before this fix `write_exclude_block` read the file, rebuilt the block and replaced the file with
no lock, so two installs on one repository (or on two worktrees that share a common dir) could
interleave the read and the replace. The lock is taken on a descriptor of `<common>/info` itself,
so no file is added to that folder (the trust tests compare its listing). `flock` contends between
two open descriptions even inside one process, so the tests hold the lock on a second descriptor
of the folder and need no second process. The mutual exclusion is observed through the module's
own public audit sink (`record` runs after the read and before the write) and through injected
clock and sleep, never by patching the module. Each test names the mutant it kills.
"""

import contextlib
import fcntl
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.install.skillstore.test_exclude_block import exclude_of, git, make_repo
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import BEGIN_MARKER, write_exclude_block

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [
    pytest.mark.usefixtures("world", "write_audit"),
    pytest.mark.git,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

NAMES = ("slugify", "other")
KEPT = ("kept",)
OVER_THE_CAP = b"x\n" * ((1 << 20) // 2 + 1)
BOTH_CASES = [NAMES, ()]
BOTH_IDS = ["write", "remove"]
SHORT_WAIT_S = 0.2


class Ticker:
    """An injected clock and sleep: a sleep moves the clock, so a deadline is reached at once."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.now += seconds


class HeldProbe:
    """An audit sink that asks, at the moment of the write, whether the folder lock is held."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.seen: list[bool] = []

    def record(self, path: str | os.PathLike[str]) -> None:
        self.seen.append(is_held(self.folder))


class Exploding:
    """An audit sink that stops the write by raising, to see the lock handed back."""

    def record(self, path: str | os.PathLike[str]) -> None:
        raise RuntimeError("the audit sink stopped the write")


def listing(folder: Path) -> list[str]:
    return sorted(entry.name for entry in folder.iterdir())


def open_folder(folder: Path) -> int:
    return os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


@contextlib.contextmanager
def held(folder: Path) -> Iterator[None]:
    """Another descriptor of `folder` that holds the exclusive lock for the length of the block."""
    fd = open_folder(folder)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def is_held(folder: Path) -> bool:
    fd = open_folder(folder)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def reason_of(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


@pytest.mark.parametrize("names", BOTH_CASES, ids=BOTH_IDS)
def test_a_lock_held_elsewhere_ends_in_lock_busy_and_the_exclude_file_is_untouched(
    tmp_path: Path, world: TempWorld, names: tuple[str, ...]
) -> None:
    """Kills: no lock at all, and a lock taken on a file in the scope root instead of `info`."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    write_exclude_block(repo, KEPT, home=world.home)
    before, listed = path.read_bytes(), listing(path.parent)
    ticker = Ticker()
    with held(path.parent), pytest.raises(InstallError) as info:
        write_exclude_block(
            repo,
            names,
            home=world.home,
            lock_timeout_s=SHORT_WAIT_S,
            clock=ticker.clock,
            sleep=ticker.sleep,
        )
    assert reason_of(info) == "lock_busy"
    assert dict(info.value.details) == {"reason": "lock_busy", "path": "info"}
    assert ticker.sleeps > 0
    assert path.read_bytes() == before
    assert listing(path.parent) == listed


def test_with_the_lock_free_the_block_is_written_and_no_file_is_added_to_info(
    tmp_path: Path, world: TempWorld
) -> None:
    """Kills: a lock file created beside the exclude file (the trust test compares listings)."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    listed = listing(path.parent)
    result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    assert BEGIN_MARKER in path.read_text()
    assert listing(path.parent) == listed


@pytest.mark.parametrize("names", BOTH_CASES, ids=BOTH_IDS)
def test_the_lock_is_held_when_the_audit_sink_sees_the_write(
    tmp_path: Path, world: TempWorld, names: tuple[str, ...]
) -> None:
    """Kills: a lock taken only around the temporary write and the replace."""
    repo = make_repo(tmp_path / "repo")
    folder = exclude_of(repo / ".git").parent
    if not names:
        write_exclude_block(repo, NAMES, home=world.home)
    probe = HeldProbe(folder)
    result = write_exclude_block(repo, names, home=world.home, audit=probe)
    assert result.action == ("written" if names else "removed")
    assert probe.seen == [True]


def test_the_lock_is_free_after_a_normal_call(tmp_path: Path, world: TempWorld) -> None:
    repo = make_repo(tmp_path / "repo")
    folder = exclude_of(repo / ".git").parent
    write_exclude_block(repo, NAMES, home=world.home)
    assert not is_held(folder)


def test_the_lock_is_free_after_an_error_inside_the_rewrite(
    tmp_path: Path, world: TempWorld
) -> None:
    """Kills: a lock that is handed back only on the happy path."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    before = path.read_bytes()
    with pytest.raises(RuntimeError):
        write_exclude_block(repo, NAMES, home=world.home, audit=Exploding())
    assert not is_held(path.parent)
    assert path.read_bytes() == before


def test_the_lock_is_free_after_a_refusal_and_the_folder_is_unchanged(
    tmp_path: Path, world: TempWorld
) -> None:
    """A file over the cap is refused under the lock: the lock goes back, nothing is added."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    path.write_bytes(OVER_THE_CAP)
    listed = listing(path.parent)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home)
    assert reason_of(info) == "exclude_too_large"
    assert not is_held(path.parent)
    assert path.read_bytes() == OVER_THE_CAP
    assert listing(path.parent) == listed


def test_a_second_call_with_no_wait_succeeds_because_the_first_gave_the_lock_back(
    tmp_path: Path, world: TempWorld
) -> None:
    """Kills: a lock that is never released (the second call would end in lock_busy)."""
    repo = make_repo(tmp_path / "repo")
    first = write_exclude_block(repo, NAMES, home=world.home, lock_timeout_s=0.0)
    second = write_exclude_block(repo, KEPT, home=world.home, lock_timeout_s=0.0)
    assert (first.action, second.action) == ("written", "written")


def test_a_call_waits_for_the_lock_and_writes_once_the_holder_lets_go(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    ticker = Ticker()
    holders = [open_folder(path.parent)]
    fcntl.flock(holders[0], fcntl.LOCK_EX | fcntl.LOCK_NB)

    def let_go(seconds: float) -> None:
        ticker.sleep(seconds)
        while holders:
            os.close(holders.pop())

    try:
        result = write_exclude_block(
            repo, NAMES, home=world.home, lock_timeout_s=1.0, clock=ticker.clock, sleep=let_go
        )
    finally:
        while holders:
            os.close(holders.pop())
    assert result.action == "written"
    assert ticker.sleeps == 1
    assert BEGIN_MARKER in path.read_text()


def test_a_linked_worktree_contends_on_the_lock_of_the_common_info_folder(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    linked = tmp_path / "linked"
    git(repo, "worktree", "add", "-q", str(linked), "-b", "side")
    folder = exclude_of(repo / ".git").parent
    ticker = Ticker()
    with held(folder), pytest.raises(InstallError) as info:
        write_exclude_block(
            linked.resolve(),
            NAMES,
            home=world.home,
            lock_timeout_s=SHORT_WAIT_S,
            clock=ticker.clock,
            sleep=ticker.sleep,
        )
    assert reason_of(info) == "lock_busy"


@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_an_info_folder_that_is_a_link_or_a_fifo_is_refused_without_waiting_or_hanging(
    tmp_path: Path, world: TempWorld, kind: str
) -> None:
    """Kills: a lock that opens the info path without the plain-folder check (a FIFO would hang)."""
    repo = make_repo(tmp_path / "repo")
    info = exclude_of(repo / ".git").parent
    moved = info.rename(info.with_name("info-moved"))
    before = (moved / "exclude").read_bytes()
    if kind == "symlink":
        os.symlink(moved, info)
    else:
        os.mkfifo(info)
    ticker = Ticker()
    with pytest.raises(InstallError) as caught:
        write_exclude_block(
            repo, NAMES, home=world.home, lock_timeout_s=0.0, clock=ticker.clock, sleep=ticker.sleep
        )
    assert reason_of(caught) == "info_not_a_folder"
    assert ticker.sleeps == 0
    assert (moved / "exclude").read_bytes() == before


def test_no_names_and_no_exclude_file_is_a_noop_that_adds_no_file(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    path.unlink()
    listed = listing(path.parent)
    result = write_exclude_block(repo, (), home=world.home)
    assert result.action == "noop"
    assert listing(path.parent) == listed
    assert not is_held(path.parent)
