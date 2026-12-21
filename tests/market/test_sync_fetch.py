"""The sync source: a bounded first-parent release walk, commit verification, fetch (OD-W2-30).

What is pinned here, against this file's own copy of the unit text:

- `release_chain` on an in-memory log of commits (no process): 500 releases pass and 501 are
  refused (`SyncWindowError`, a `SyncError`, exit 2) before the walk reads further; the commits of
  `main` below release 1 are not counted; `since` is exclusive and never read; a tip equal to
  `since` is an empty chain; a tip that is not a release, a `since` that is not reached and, on a
  first sync, an oldest release that is not the child of its source commit (a foreign commit in the
  middle of the branch) are `SyncError`s.
- `sync_releases` on real temporary repositories (three commits of `main` before release 1): a
  first sync from an empty database applies exactly the releases, oldest first, one transaction
  each, with the release commit and the areas of `AREA.yaml`; a later sync applies only the new
  releases (the `since` commit is exclusive) and a repeated one does nothing and consumes no id.
- A tampered `index.json`, a wrong last parent, a digest that differs from the message, a tip that
  is not a release message, a history that does not hold the last synced release, a foreign commit
  in the middle and a release of another marketplace are refused; the releases before a bad one
  stay stored.
- `sync_from_remote` with a fake remote whose `on_fetch` fills the temporary repository: exactly
  one fetch, one temporary folder, and the folder is gone afterwards, also after a failing sync and
  after a refused ref.

Mutation check, each turns the named tests red: the chain not reversed (first-sync order), the
message digest not compared (digest test), no stop at `since` (later-sync test), no stop at a
non-release commit (first-sync count), main commits counted toward the cap (500 test), only the
first parent verified (the three-release sync).
"""

import json
import sqlite3
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, gitrepo, m3db, m3env, m3world
from tests.market.support.fakeremote import FakeRemote
from yakiire.market.errors import exit_code_of
from yakiire.market.git_port import GitRefusal, GitRunner
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index import IndexPlugin, index_sha256, index_to_bytes
from yakiire.market.index_read import IndexReadError, release_message
from yakiire.market.remote_port import RELEASE_REF, GitRun, RemoteGit
from yakiire.market.sync import SyncError, SyncResult
from yakiire.market.sync_source import (
    MAX_RELEASES_PER_SYNC,
    SyncWindowError,
    last_synced_commit,
    read_release_commit,
    release_chain,
    sync_from_remote,
    sync_releases,
)

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = [pytest.mark.usefixtures("no_network", "clean_git_env"), pytest.mark.git]

URL: Final = "https://example.invalid/acme/skills.git"
BASE_TIME: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
INDEX_FILE: Final = ".yakiire/index.json"
AREA_FILE: Final = "plugins/domain/data/AREA.yaml"
AREA_YAML: Final = (
    b"schema: yakiire.market.area/1\nname: data\ntitle: Data\n"
    b'reviewers: ["@acme/data-team", "@alice"]\n'
)
DIGEST: Final = "ab" * 32
NOW: Final = m3world.FIXED_NOW


# --- an in-memory log of commits, for the walk ------------------------------------------------


class FakeLog:
    """A `GitRun` that answers `cat-file -p -- <sha>` from a dict and records every read."""

    def __init__(self, commits: Mapping[str, str]) -> None:
        self._commits = dict(commits)
        self.reads: list[str] = []

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        assert list(args[:3]) == ["cat-file", "-p", "--"]
        self.reads.append(args[3])
        return self._commits[args[3]].encode()


@dataclass(frozen=True, slots=True)
class Synthetic:
    log: FakeLog
    tip: str
    releases: tuple[str, ...]
    mains: tuple[str, ...]


def sha(number: int) -> str:
    return f"{number:040x}"


def commit_text(parents: Sequence[str], message: str) -> str:
    person = "A <a@example.invalid> 1 +0000"
    lines = [f"tree {sha(0)}", *(f"parent {parent}" for parent in parents)]
    lines += [f"author {person}", f"committer {person}", "", message]
    return "\n".join(lines) + "\n"


def synthetic(count: int, *, mains: int = 3, foreign_before: int | None = None) -> Synthetic:
    """`mains` commits of `main`, then `count` releases; the first has its source as only parent.

    With `foreign_before=k` a commit that is not a release sits between release k-1 and release k.
    """
    commits: dict[str, str] = {}
    main_ids = tuple(sha(number) for number in range(1, mains + 1))
    for position, main in enumerate(main_ids):
        commits[main] = commit_text(main_ids[position - 1 : position], f"main {position + 1}")
    below = main_ids[-1]
    releases: list[str] = []
    for number in range(1, count + 1):
        release = sha(1000 + number)
        source = main_ids[-1] if number == 1 else sha(5000 + number)
        first = below
        if number == foreign_before:
            first = sha(9000)
            commits[first] = commit_text([below], "foreign")
        parents = [source] if number == 1 else [first, source]
        commits[release] = commit_text(parents, release_message(source, DIGEST))
        releases.append(release)
        below = release
    return Synthetic(FakeLog(commits), below, tuple(releases), main_ids)


def test_the_cap_counts_releases_and_not_the_commits_of_main() -> None:
    world = synthetic(MAX_RELEASES_PER_SYNC)
    chain = release_chain(world.log, world.tip, None)
    assert chain == world.releases
    assert len(world.log.reads) == MAX_RELEASES_PER_SYNC + 1


def test_one_release_over_the_cap_is_refused_before_the_walk_reads_further() -> None:
    world = synthetic(MAX_RELEASES_PER_SYNC + 1)
    with pytest.raises(SyncWindowError) as caught:
        release_chain(world.log, world.tip, None)
    assert isinstance(caught.value, SyncError)
    assert exit_code_of(caught.value) == 2
    assert len(world.log.reads) == MAX_RELEASES_PER_SYNC + 1


def test_the_limit_is_a_parameter() -> None:
    world = synthetic(4)
    assert release_chain(world.log, world.tip, None, limit=4) == world.releases
    with pytest.raises(SyncWindowError):
        release_chain(world.log, world.tip, None, limit=3)


def test_since_is_exclusive_and_never_read() -> None:
    world = synthetic(4)
    chain = release_chain(world.log, world.tip, world.releases[1])
    assert chain == world.releases[2:]
    assert world.log.reads == [world.releases[3], world.releases[2]]


def test_a_tip_equal_to_since_is_an_empty_chain() -> None:
    world = synthetic(2)
    assert release_chain(world.log, world.tip, world.tip) == ()
    assert world.log.reads == []


@pytest.mark.parametrize("since", [sha(777), None])
def test_a_tip_that_is_not_a_release_is_refused(since: str | None) -> None:
    world = synthetic(2)
    with pytest.raises(SyncError, match="not a release commit"):
        release_chain(world.log, world.mains[-1], since)


def test_a_since_that_is_not_in_the_history_is_refused() -> None:
    world = synthetic(3)
    with pytest.raises(SyncError, match="does not contain the last synced release"):
        release_chain(world.log, world.tip, sha(777))


@pytest.mark.parametrize(("since", "problem"), [(None, "not contiguous"), (sha(1002), "does not")])
def test_a_foreign_commit_in_the_middle_is_refused(since: str | None, problem: str) -> None:
    world = synthetic(3, foreign_before=3)
    with pytest.raises(SyncError, match=problem):
        release_chain(world.log, world.tip, since)


# --- real repositories ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class History:
    mains: tuple[str, ...]
    releases: tuple[str, ...]

    @property
    def tip(self) -> str:
        return self.releases[-1]


def moment(step: int) -> datetime:
    return BASE_TIME + timedelta(minutes=step)


def main_commit(repo: gitrepo.Repo, mains: tuple[str, ...], salt: str) -> tuple[str, ...]:
    number = len(mains) + 1
    message = f"main {number} {salt}"
    commit = gitrepo.commit_files(
        repo, {"README.md": message.encode()}, message, moment(number), mains[-1:]
    )
    return (*mains, commit)


def start(repo: gitrepo.Repo, salt: str = "") -> History:
    """Three commits of `main`, as the first release finds them."""
    mains: tuple[str, ...] = ()
    for _ in range(3):
        mains = main_commit(repo, mains, salt)
    return History(mains, ())


def release_plugins(number: int) -> list[IndexPlugin]:
    return [m3world.make_plugin("alpha", version=f"1.{number}.0"), m3world.data_analyst()]


def add_release(
    repo: gitrepo.Repo,
    history: History,
    *,
    salt: str = "",
    marketplace: str = m3world.MARKETPLACE_NAME,
    rewrite: Callable[[bytes], bytes] | None = None,
    digest: str | None = None,
    message: str | None = None,
    first_parent: str | None = None,
    last_parent: str | None = None,
) -> History:
    """The next release on the branch `release`; the keywords break one thing of it."""
    number = len(history.releases) + 1
    mains = history.mains if number == 1 else main_commit(repo, history.mains, salt)
    source = mains[-1]
    index = m3world.make_index(
        plugins=release_plugins(number),
        source_commit=source,
        generated_at=f"2026-12-{number:02d}T00:00:00Z",
        marketplace=marketplace,
    )
    data = index_to_bytes(index)
    held = data if rewrite is None else rewrite(data)
    text = message or release_message(source, digest or index_sha256(index))
    parents = (source,) if number == 1 else (history.releases[-1], source)
    if first_parent is not None:
        parents = (first_parent, *parents[1:])
    if last_parent is not None:
        parents = (*parents[:-1], last_parent)
    files = {INDEX_FILE: held, AREA_FILE: AREA_YAML}
    commit = gitrepo.commit_files(
        repo, files, text, moment(100 + number), parents, branch="release"
    )
    return History(mains, (*history.releases, commit))


def build_history(repo: gitrepo.Repo, releases: int, salt: str = "") -> History:
    history = start(repo, salt)
    for _ in range(releases):
        history = add_release(repo, history, salt=salt)
    return history


def ports(repo: gitrepo.Repo) -> tuple[SubprocessGit, GitExec]:
    return SubprocessGit(repo.git_dir, env=repo.env), GitExec(repo.git_dir, env=repo.env)


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = m3db.open_memory_db()
    yield db
    db.close()


@pytest.fixture
def repo(tmp_path: Path) -> gitrepo.Repo:
    return gitrepo.make_repo(tmp_path)


def stored_commits(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute("SELECT release_commit FROM mk_releases ORDER BY release_id").fetchall()
    return [str(row[0]) for row in rows]


def sync(
    conn: sqlite3.Connection, repo: gitrepo.Repo, ids: m3world.FakeIds
) -> tuple[SyncResult, ...]:
    git, run = ports(repo)
    return sync_releases(conn, git, run, now=NOW, new_id=ids)


def test_a_first_sync_applies_exactly_the_releases_oldest_first(
    conn: sqlite3.Connection, repo: gitrepo.Repo
) -> None:
    history = build_history(repo, 3)
    results = sync(conn, repo, m3world.FakeIds())
    assert len(results) == 3
    assert not any(result.skipped for result in results)
    assert stored_commits(conn) == list(history.releases)
    sources = conn.execute("SELECT source_commit FROM mk_releases ORDER BY release_id").fetchall()
    assert [row[0] for row in sources] == list(history.mains[2:])
    areas = conn.execute("SELECT name, title, reviewers_json FROM mk_areas").fetchall()
    assert [(row[0], row[1], json.loads(row[2])) for row in areas] == [
        ("data", "Data", ["@acme/data-team", "@alice"])
    ]
    assert last_synced_commit(conn, m3world.MARKETPLACE_NAME) == history.tip


def test_a_repeated_sync_is_a_no_op(conn: sqlite3.Connection, repo: gitrepo.Repo) -> None:
    build_history(repo, 2)
    ids = m3world.FakeIds()
    sync(conn, repo, ids)
    before = (m3db.table_rows(conn), ids.calls)
    assert sync(conn, repo, ids) == ()
    assert (m3db.table_rows(conn), ids.calls) == before


def test_a_later_sync_applies_only_the_new_releases_oldest_first(
    conn: sqlite3.Connection, repo: gitrepo.Repo
) -> None:
    history = build_history(repo, 1)
    ids = m3world.FakeIds()
    assert len(sync(conn, repo, ids)) == 1
    for _ in range(2):
        history = add_release(repo, history)
    results = sync(conn, repo, ids)
    assert len(results) == 2
    assert not any(result.skipped for result in results)
    assert stored_commits(conn) == list(history.releases)
    assert sync(conn, repo, ids) == ()


def test_a_release_is_verified_and_read_with_its_areas(repo: gitrepo.Repo) -> None:
    history = build_history(repo, 2)
    git, run = ports(repo)
    release = read_release_commit(git, run, history.tip)
    assert release.commit == history.tip
    assert release.index.source_commit == history.mains[-1]
    assert release.index_sha256 == index_sha256(release.index)
    assert [(area.name, area.title) for area in release.areas] == [("data", "Data")]


@pytest.mark.parametrize(("bad_release", "kept"), [(2, 1), (3, 0)])
def test_a_tampered_index_is_refused_and_earlier_releases_stay(
    conn: sqlite3.Connection, repo: gitrepo.Repo, bad_release: int, kept: int
) -> None:
    history = start(repo)
    for number in (1, 2, 3):
        rewrite = (lambda data: data + b"\n") if number == bad_release else None
        history = add_release(repo, history, rewrite=rewrite)
    with pytest.raises(IndexReadError):
        sync(conn, repo, m3world.FakeIds())
    assert len(stored_commits(conn)) == kept


@pytest.mark.parametrize("flaw", ["digest", "last-parent"])
def test_a_release_that_does_not_match_its_index_is_refused(
    conn: sqlite3.Connection, repo: gitrepo.Repo, flaw: str
) -> None:
    history = add_release(repo, build_history(repo, 0))
    if flaw == "digest":
        add_release(repo, history, digest="0" * 64)
    else:
        add_release(repo, history, last_parent=history.mains[0])
    with pytest.raises(SyncError, match="does not match its index"):
        sync(conn, repo, m3world.FakeIds())
    assert stored_commits(conn) == []


def test_a_tip_that_is_not_a_release_message_is_refused(
    conn: sqlite3.Connection, repo: gitrepo.Repo
) -> None:
    add_release(repo, build_history(repo, 1), message="not a release\n")
    with pytest.raises(SyncError, match="not a release commit"):
        sync(conn, repo, m3world.FakeIds())
    assert stored_commits(conn) == []


def test_a_history_without_the_last_synced_release_is_refused(
    conn: sqlite3.Connection, repo: gitrepo.Repo, tmp_path: Path
) -> None:
    build_history(repo, 1)
    sync(conn, repo, m3world.FakeIds())
    other = gitrepo.make_repo(tmp_path, "other")
    build_history(other, 2, salt="rewritten")
    before = m3db.table_rows(conn)
    with pytest.raises(SyncError, match="does not contain the last synced release"):
        sync(conn, other, m3world.FakeIds())
    assert m3db.table_rows(conn) == before


def test_a_foreign_commit_in_the_middle_of_a_first_sync_is_refused(
    conn: sqlite3.Connection, repo: gitrepo.Repo
) -> None:
    history = build_history(repo, 2)
    foreign = gitrepo.commit_files(
        repo, {"x.txt": b"x\n"}, "foreign", moment(50), [history.tip], branch="release"
    )
    add_release(repo, history, first_parent=foreign)
    with pytest.raises(SyncError, match="not contiguous"):
        sync(conn, repo, m3world.FakeIds())
    assert stored_commits(conn) == []


def test_a_release_of_another_marketplace_in_the_history_is_refused(
    conn: sqlite3.Connection, repo: gitrepo.Repo
) -> None:
    history = add_release(repo, start(repo))
    history = add_release(repo, history, marketplace="other-skills")
    add_release(repo, history)
    with pytest.raises(SyncError, match="another marketplace"):
        sync(conn, repo, m3world.FakeIds())
    assert len(stored_commits(conn)) == 1


# --- fetch into a temporary repository --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Rig:
    remote: FakeRemote
    tip: str
    folders: list[Path]
    fetches: list[tuple[str, str]]
    make_repo: Callable[[Path], tuple[GitRunner, GitRun]]
    remote_factory: Callable[[GitRun], RemoteGit]


def bound_repo(tmp_path: Path, git_dir: Path) -> gitrepo.Repo:
    """A `Repo` over an existing folder, with a private home like `gitrepo.make_repo` makes."""
    home = tmp_path / "temp-home"
    scratch = tmp_path / "temp-scratch"
    home.mkdir()
    scratch.mkdir()
    config = home / "gitconfig"
    config.write_text(gitrepo.PRIVATE_CONFIG, encoding="utf-8")
    env = {
        "HOME": str(home),
        "PATH": gitrepo.absolute_path_variable(),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    return gitrepo.Repo(git_dir=git_dir, home=home, config=config, scratch=scratch, env=env)


def make_rig(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: Callable[[gitrepo.Repo], History]
) -> Rig:
    """A fake remote that holds the history `build` makes and, on a fetch, builds the same
    history (ids are deterministic) in the temporary repository the sync created."""
    system_tmp = tmp_path / "system-tmp"
    system_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(system_tmp))
    tip = build(gitrepo.make_repo(tmp_path, "origin")).tip
    folders: list[Path] = []
    fetches: list[tuple[str, str]] = []
    bound: list[gitrepo.Repo] = []

    def make_repo(path: Path) -> tuple[GitRunner, GitRun]:
        folders.append(path)
        bound.append(bound_repo(tmp_path, path))
        return SubprocessGit(path, env=bound[0].env), GitExec(path, env=bound[0].env)

    def on_fetch(local_ref: str, fetched: str) -> None:
        fetches.append((local_ref, fetched))
        assert build(bound[0]).tip == fetched
        gitrepo.write_ref(bound[0], local_ref, fetched)

    remote = FakeRemote({RELEASE_REF: tip}, on_fetch=on_fetch)
    return Rig(remote, tip, folders, fetches, make_repo, lambda run: remote)


def test_sync_from_remote_fetches_once_and_removes_the_folder(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch, lambda repo: build_history(repo, 2))
    results = sync_from_remote(
        conn,
        URL,
        make_repo=rig.make_repo,
        remote_factory=rig.remote_factory,
        now=NOW,
        new_id=m3world.FakeIds(),
    )
    assert len(results) == 2
    assert rig.fetches == [(RELEASE_REF, rig.tip)]
    assert len(rig.folders) == 1
    assert not rig.folders[0].exists()
    assert len(stored_commits(conn)) == 2


def test_the_folder_is_removed_after_a_failing_sync(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def tampered(repo: gitrepo.Repo) -> History:
        return add_release(repo, start(repo), rewrite=lambda data: data + b"\n")

    rig = make_rig(tmp_path, monkeypatch, tampered)
    with pytest.raises(IndexReadError):
        sync_from_remote(
            conn,
            URL,
            make_repo=rig.make_repo,
            remote_factory=rig.remote_factory,
            now=NOW,
            new_id=m3world.FakeIds(),
        )
    assert len(rig.fetches) == 1
    assert not rig.folders[0].exists()
    assert stored_commits(conn) == []


def test_a_ref_that_is_not_a_branch_is_refused_and_the_folder_is_removed(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch, lambda repo: build_history(repo, 1))
    with pytest.raises(GitRefusal):
        sync_from_remote(
            conn,
            URL,
            make_repo=rig.make_repo,
            remote_factory=rig.remote_factory,
            ref="refs/tags/release",
            now=NOW,
            new_id=m3world.FakeIds(),
        )
    assert rig.fetches == []
    assert not rig.folders[0].exists()
