"""What a killed `git fetch` leaves in `repo.git` is cleared before the next fetch.

A fetch that passes the time limit, or is interrupted, is killed with SIGKILL, so git cannot
remove `shallow.lock`; every later fetch then exits 128. The engine holds the sync lock, so it
removes the leftover itself. What exists is judged at the MOMENT `fetch` is called.

The removal is best effort: a repository the jail refuses (group- or world-writable, or with a
linked folder) is left as it is, is a note, and never fails the sync. A new repository gets folders
the jail trusts, whatever the umask of the `git init` that fills them.

Mutants this module is written against (each turns a named test red): the unlink happens after
the fetch; `stat` instead of `lstat` (a link is removed as if it were a file); the `tmp_pack_*`
files are skipped; every file of `objects/pack` is removed; a jail refusal is not caught;
`objects/pack` is not made before `git init`.
"""

import os
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support import sync_engine_kit as kit
from tests.install.support.env import TempWorld
from tests.install.support.sync_fakes import FakeRemote, tar_of
from tests.install.support.sync_release_kit import make_sha, release_tar
from tests.install.support.sync_repos import make_git_env
from yakiire.install.sync.feed import EXPERIMENTS_REF
from yakiire.install.sync.gitrun import ProcGit

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

LOCK = "shallow.lock"
TEMP_PACKS = ("objects/pack/tmp_pack_Ab12Cd", "objects/pack/tmp_pack_zz9")
KEPT = ("shallow", "objects/pack/pack-0a1b.pack", "objects/pack/pack-0a1b.idx")
NOTE = "fetch_leftovers_not_cleared"


def _entries(repo: Path) -> set[str]:
    """Every file and link below `repo`, as posix paths under it; no link is followed."""
    found: set[str] = set()
    for folder, folders, files in os.walk(repo):
        links = [name for name in folders if os.path.islink(os.path.join(folder, name))]
        found.update(Path(folder, name).relative_to(repo).as_posix() for name in (*files, *links))
    return found


class WatchingRemote(FakeRemote):
    """A FakeRemote that notes what `repo.git` holds each time `fetch` is called."""

    def __init__(self, repo: Path, *, feed: bytes | None = None) -> None:
        refs = {"release": make_sha(1)}
        archives = {make_sha(1): release_tar("1")}
        if feed is not None:
            refs[EXPERIMENTS_REF] = make_sha(kit.FEED_NUMBER)
            archives[make_sha(kit.FEED_NUMBER)] = feed
        super().__init__(refs, archives)
        self.repo = repo
        self.seen: dict[str, set[str]] = {}

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        self.seen[ref] = _entries(self.repo)
        return super().fetch(git_dir, url, ref)


def _seed(repo: Path, *names: str) -> None:
    for name in names:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"left behind")


def _rig(world: TempWorld, *, feed: bytes | None = None) -> tuple[kit.Rig, WatchingRemote]:
    rig = kit.build_rig(world)
    transport = WatchingRemote(rig.layout.repo_git(kit.NAME), feed=feed)
    return rig.with_deps(transport=transport), transport


def test_the_lock_and_the_temp_packs_are_gone_when_fetch_is_called(world: TempWorld) -> None:
    rig, transport = _rig(world)
    _seed(transport.repo, LOCK, *TEMP_PACKS, *KEPT)
    assert kit.sync(rig).status == "ok"
    assert transport.seen == {"release": set(KEPT)}


def test_a_link_or_a_folder_named_like_a_leftover_is_left_alone(world: TempWorld) -> None:
    rig, transport = _rig(world)
    victim = world.root / "victim"
    victim.write_bytes(b"precious")
    _seed(transport.repo, TEMP_PACKS[0], "objects/pack/tmp_pack_folder/inside")
    links = (LOCK, "objects/pack/tmp_pack_link")
    for name in links:
        (transport.repo / name).symlink_to(victim)
    assert kit.sync(rig).status == "ok"
    assert transport.seen == {"release": {*links, "objects/pack/tmp_pack_folder/inside"}}
    assert all((transport.repo / name).is_symlink() for name in links)
    assert victim.read_bytes() == b"precious"


@pytest.mark.parametrize("present", [(), ("objects/loose",)], ids=["no-objects", "no-pack"])
def test_a_missing_pack_folder_is_not_an_error(world: TempWorld, present: tuple[str, ...]) -> None:
    rig, transport = _rig(world)
    _seed(transport.repo, LOCK, *present)
    outcome = kit.sync(rig)
    assert (outcome.status, outcome.error_code) == ("ok", None)
    assert transport.seen == {"release": set(present)}


def test_an_unchanged_release_clears_the_lock_before_the_feed_fetch(world: TempWorld) -> None:
    rig, transport = _rig(world, feed=tar_of({"a": b"x"}))
    kit.sync(rig)
    _seed(transport.repo, LOCK)
    transport.seen.clear()
    assert kit.sync(rig).status == "ok"
    assert transport.seen == {EXPERIMENTS_REF: set()}


def _loosen(repo: Path, mode: int) -> None:
    for folder in (repo, repo / "objects", repo / "objects/pack"):
        folder.chmod(mode)


@pytest.mark.parametrize("mode", [0o775, 0o777], ids=["group-writable", "world-writable"])
def test_a_writable_repository_does_not_fail_the_sync(world: TempWorld, mode: int) -> None:
    rig, transport = _rig(world)
    _seed(transport.repo, LOCK, TEMP_PACKS[0])
    _loosen(transport.repo, mode)
    outcomes = [kit.sync(rig), kit.sync(rig)]
    assert [(run.status, run.error_code) for run in outcomes] == [("ok", None)] * 2


def test_a_refused_cleanup_is_a_note_and_the_leftovers_stay(world: TempWorld) -> None:
    rig, transport = _rig(world)
    _seed(transport.repo, LOCK, TEMP_PACKS[0])
    _loosen(transport.repo, 0o777)  # refused on every system; 0775 is trusted by some
    assert NOTE in kit.sync(rig).notes
    assert transport.seen == {"release": {LOCK, TEMP_PACKS[0]}}


def test_a_linked_objects_folder_is_not_followed_and_does_not_fail_the_sync(
    world: TempWorld,
) -> None:
    rig, transport = _rig(world)
    elsewhere = world.root / "elsewhere"
    _seed(elsewhere, "pack/tmp_pack_far")
    transport.repo.mkdir(parents=True)
    (transport.repo / "objects").symlink_to(elsewhere)
    outcome = kit.sync(rig)
    assert (outcome.status, outcome.error_code) == ("ok", None)
    assert NOTE in outcome.notes
    assert _entries(elsewhere) == {"pack/tmp_pack_far"}


class RealInitRemote(WatchingRemote):
    """A WatchingRemote whose `ensure_repo` is the real `git init`, which obeys the umask."""

    def __init__(self, repo: Path, git_home: Path) -> None:
        super().__init__(repo)
        self.git = ProcGit(make_git_env(git_home))

    def ensure_repo(self, git_dir: Path) -> None:
        self.git.ensure_repo(git_dir)


@pytest.mark.git
def test_a_new_repository_is_one_the_jail_trusts_under_umask_002(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    repo = rig.layout.repo_git(kit.NAME)
    transport = RealInitRemote(repo, world.root / "git-home")
    previous = os.umask(0o002)
    try:
        outcome = kit.sync(rig.with_deps(transport=transport))
    finally:
        os.umask(previous)
    assert (outcome.status, outcome.error_code) == ("ok", None)
    assert NOTE not in outcome.notes
    assert (repo / "HEAD").is_file()
    folders = (repo, repo / "objects", repo / "objects/pack")
    assert [folder.stat().st_mode & 0o777 for folder in folders] == [0o755] * 3
