"""A real repository, a chain of main commits, foreign releases and a bound `FakeRemote` (M3-U09B).

The tests of `publish_release` and of the publish-to-sync round trip need real commits: a re-plan
reads the index of a fetched release, checks that its source is an ancestor of the plan's source
and gives the new commit the fetched tip as first parent. `make_rig` builds a bare repository under
a private HOME (`gitrepo`) with `mains` commits of `main`, each the child of the one before, and
returns a `Rig` with the two ports of one repository: `SubprocessGit` (`GitRunner`) and `GitExec`
(`GitRun`).

- `Rig.foreign_release(source, index, parent)` is a release another pusher published: a commit of
  the source tree plus the two generated files, parents `[parent, source]`, and the message of
  `index_read.release_message`. It is built with `write_tree` and `commit_tree` directly, so it
  creates no tag in the repository and does not go through the code under test.
- `Rig.chain(count)` is `count` foreign releases, release k built from `mains[k-1]` with the
  index `Rig.theirs(k)` (the plugin `pr-tools` at version `1.k.0`) and release k-1 as parent.
- `Rig.remote(refs, plan, ...)` is a `FakeRemote` whose ancestry is the real one of the repository,
  that holds the tags of the plan as local tags and that writes a fetched ref into the repository.
- `ours_index(source)` is the index the tests publish: `pr-tools` at `9.0.0`, tag `OUR_TAG`.

Nothing here starts a process but `core.proc` (through the runners and `gitrepo`); a test module
that uses this support binds the network guard and `clean_git_env` itself.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from tests.market.support import gitrepo, m3world
from tests.market.support.fakeremote import FakeRemote, ancestry_of
from yakiire.market.git_port import Identity, TreeFile
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index import MarketIndex, index_sha256, index_to_bytes
from yakiire.market.index_read import INDEX_PATH, MARKETPLACE_PATH, release_message
from yakiire.market.release import ReleasePlan
from yakiire.market.remote_port import TAG_PREFIX

__all__ = [
    "AREA_YAML",
    "BASE_TIME",
    "IDENTITY",
    "MARKET",
    "OUR_TAG",
    "Rig",
    "make_rig",
    "ours_index",
]

BASE_TIME: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
FOREIGN_TIME: Final = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
MARKET: Final = b'{"name": "acme-skills", "plugins": []}\n'
IDENTITY: Final = Identity(gitrepo.AUTHOR_NAME, gitrepo.AUTHOR_EMAIL)
AREA_YAML: Final = (
    b"schema: yakiire.market.area/1\nname: data\ntitle: Data\n"
    b'reviewers: ["@acme/data-team", "@alice"]\n'
)
BASE_FILES: Final = {"README.md": b"readme\n", "plugins/domain/data/AREA.yaml": AREA_YAML}
OUR_VERSION: Final = "9.0.0"
OUR_TAG: Final = f"pr-tools--v{OUR_VERSION}"


def ours_index(source: str, *, generated_at: str = m3world.DEFAULT_GENERATED_AT) -> MarketIndex:
    """The index of the release under test: one plugin, `pr-tools` at 9.0.0, built from `source`."""
    plugin = m3world.make_plugin("pr-tools", version=OUR_VERSION)
    return m3world.make_index(plugins=[plugin], source_commit=source, generated_at=generated_at)


@dataclass(frozen=True, slots=True)
class Rig:
    """A bare repository with its two ports and the commits of `main` (oldest first)."""

    repo: gitrepo.Repo
    git: SubprocessGit
    run: GitExec
    mains: tuple[str, ...]

    def theirs(self, number: int) -> MarketIndex:
        """The index of foreign release `number`: `pr-tools` at `1.<number>.0`, source `mains`."""
        plugin = m3world.make_plugin("pr-tools", version=f"1.{number}.0")
        return m3world.make_index(plugins=[plugin], source_commit=self.mains[number - 1])

    def foreign_release(self, source: str, index: MarketIndex, parent: str | None) -> str:
        """A release commit of `index` built from `source`, on top of `parent` when given."""
        files = {
            INDEX_PATH: TreeFile(index_to_bytes(index)),
            MARKETPLACE_PATH: TreeFile(MARKET),
        }
        tree = self.git.write_tree(files, base_tree=source)
        parents = [source] if parent is None else [parent, source]
        message = release_message(source, index_sha256(index))
        return self.git.commit_tree(tree, parents, message, identity=IDENTITY, when=FOREIGN_TIME)

    def chain(self, count: int) -> tuple[str, ...]:
        """Foreign releases 1..count, each the child of the one before; release k is `theirs(k)`."""
        commits: tuple[str, ...] = ()
        for number in range(1, count + 1):
            parent = commits[-1] if commits else None
            release = self.foreign_release(self.mains[number - 1], self.theirs(number), parent)
            commits = (*commits, release)
        return commits

    def side_commit(self) -> str:
        """A commit on a side branch off the first main commit, so it is not in `main` history."""
        files = {**BASE_FILES, "SIDE.md": b"side\n"}
        return gitrepo.commit_files(
            self.repo, files, "side", BASE_TIME + timedelta(days=1), [self.mains[0]], branch=None
        )

    def remote(
        self,
        refs: Mapping[str, str],
        plan: ReleasePlan,
        *,
        before_push: Callable[[FakeRemote], None] | None = None,
    ) -> FakeRemote:
        """A `FakeRemote` over `refs`, with the real ancestry and a fetch that writes the ref."""
        tags = {f"{TAG_PREFIX}{plugin.tag}": plan.source_commit for plugin in plan.head.plugins}
        return FakeRemote(
            refs,
            local_tags=tags,
            is_ancestor=ancestry_of(self.run),
            before_push=before_push,
            on_fetch=self._write_fetched_ref,
        )

    def _write_fetched_ref(self, local_ref: str, tip: str) -> None:
        gitrepo.write_ref(self.repo, local_ref, tip)

    def commit_text(self, commit: str) -> str:
        """`git cat-file -p -- <commit>` as text."""
        return gitrepo.git_ok(self.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")

    def parents(self, commit: str) -> list[str]:
        """The parent ids of a commit, in order."""
        header = self.commit_text(commit).partition("\n\n")[0]
        return [
            line.removeprefix("parent ")
            for line in header.splitlines()
            if line.startswith("parent ")
        ]


def make_rig(tmp_path: Path, mains: int) -> Rig:
    """A new repository under `tmp_path` with `mains` linear commits of `main` (no branch ref)."""
    repo = gitrepo.make_repo(tmp_path)
    commits: tuple[str, ...] = ()
    for number in range(1, mains + 1):
        files = {**BASE_FILES, "CHANGELOG.md": f"change {number}\n".encode()}
        commit = gitrepo.commit_files(
            repo,
            files,
            f"main {number}",
            BASE_TIME + timedelta(hours=number),
            commits[-1:],
            branch=None,
        )
        commits = (*commits, commit)
    return Rig(
        repo,
        SubprocessGit(repo.git_dir, env=repo.env),
        GitExec(repo.git_dir, env=repo.env),
        commits,
    )
