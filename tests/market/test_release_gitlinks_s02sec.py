"""Release planning refuses a submodule entry (gitlink) under `plugins/` at the source commit.

CI checks out without submodules, so nothing in a gitlink is read, hashed or scanned, while the
release tree is built on `head.source_commit` and would carry the entry. MK-002 refuses it on the
pull request; `plan_release` refuses it again, whatever produced the index it is given.

Mutants this module is written to catch: the refusal removed from `plan_release`, and
`previous_release_commit` listed instead of `head.source_commit`.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, cast

import pytest

from tests.market.support import fixtures, gitrepo, m3env, m3world
from tests.market.support.fakegit import FakeGit
from yakiire.market.errors import GitError
from yakiire.market.git_port import GitRunner, TreeEntry
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.release import ReleasePlan, ReleasePlanError, plan_release

# conftest.py is a judge file the guards refuse, so the guards are bound here, not collected.
no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network")

MARKET: Final = b'{"name": "acme-skills"}\n'
PREVIOUS_RELEASE: Final = "cd" * 20
OID: Final = "a" * 40
VENDOR: Final = "plugins/core/demo/vendor"
REFUSAL: Final = (
    "source_commit holds a submodule (gitlink) under plugins/; remove it and release again"
)


def _entry(path: str, kind: Literal["blob", "commit"] = "commit") -> TreeEntry:
    mode = {"blob": "100644", "commit": "160000"}[kind]
    return TreeEntry(mode, kind, OID, 1 if kind == "blob" else None, path)


class _ListingGit:
    """The in-memory git with a listing of its own: every ref holds one plugin file, and `ref`
    holds the extra entries too. It records what it was asked to list."""

    def __init__(self, ref: str, inner: FakeGit, *extra: TreeEntry) -> None:
        self._ref = ref
        self._inner = inner
        self._extra = extra
        self.listed: list[tuple[str, str | None]] = []

    def rev_parse(self, ref: str) -> str:
        return self._inner.rev_parse(ref)

    def tag_commit(self, name: str) -> str | None:
        return self._inner.tag_commit(name)

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        self.listed.append((ref, subpath))
        files = (_entry("plugins/core/demo/a.md", "blob"),)
        return files + self._extra if ref == self._ref else files


class _UnlistableGit(_ListingGit):
    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        raise GitError("ls-tree", 128)


def _listing_git(*extra: TreeEntry) -> tuple[_ListingGit, str]:
    inner = FakeGit.from_files({"README.md": b"readme\n"})
    source = inner.rev_parse("main")
    return _ListingGit(source, inner, *extra), source


def _first_release(git: GitRunner, source: str) -> ReleasePlan:
    head = m3world.make_index(source_commit=source)
    return plan_release(None, head, git, marketplace_bytes=MARKET)


@pytest.mark.parametrize("path", [VENDOR, "Plugins/core/demo/vendor", "plugins"])
def test_a_gitlink_under_plugins_at_the_source_commit_is_refused(path: str) -> None:
    git, source = _listing_git(_entry(path))
    with pytest.raises(ReleasePlanError) as refused:
        _first_release(cast(GitRunner, git), source)
    assert str(refused.value) == REFUSAL
    assert git.listed == [(source, None)]


def test_the_same_release_without_a_gitlink_is_planned() -> None:
    git, source = _listing_git()
    plan = _first_release(cast(GitRunner, git), source)
    assert plan.source_commit == source
    assert plan.new_versions == (("data-analyst", "0.3.0"), ("pr-tools", "1.0.0"))
    assert git.listed == [(source, None)]


def test_a_gitlink_outside_plugins_does_not_stop_the_plan() -> None:
    git, source = _listing_git(_entry("vendor/lib"), _entry("plugins-extra/lib"))
    assert _first_release(cast(GitRunner, git), source).source_commit == source


def test_a_later_release_lists_the_source_commit_and_not_the_previous_release() -> None:
    git, source = _listing_git(_entry(VENDOR))
    prev = m3world.make_index(source_commit=PREVIOUS_RELEASE)
    head = m3world.make_index(source_commit=source)
    with pytest.raises(ReleasePlanError) as refused:
        plan_release(
            prev,
            head,
            cast(GitRunner, git),
            marketplace_bytes=MARKET,
            previous_release_commit=PREVIOUS_RELEASE,
        )
    assert str(refused.value) == REFUSAL
    assert git.listed == [(source, None)]


def test_a_tree_git_cannot_list_stops_the_plan() -> None:
    inner = FakeGit.from_files({"README.md": b"readme\n"})
    source = inner.rev_parse("main")
    with pytest.raises(GitError):
        _first_release(cast(GitRunner, _UnlistableGit(source, inner)), source)


@pytest.mark.git
@pytest.mark.usefixtures("clean_git_env")
def test_a_gitlink_of_a_real_repository_is_refused(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    index_env = {"GIT_INDEX_FILE": str(repo.scratch / "gitlink-index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index_env)
    cacheinfo = ["update-index", "--add", "--cacheinfo", f"160000,{OID},{VENDOR}"]
    gitrepo.git_ok(repo, cacheinfo, env_extra=index_env)
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index_env).decode("ascii").strip()
    when = gitrepo.timestamp_text(datetime(2026, 12, 20, tzinfo=UTC))
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": when,
    }
    args = ["commit-tree", "-m", "gitlink", "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    with pytest.raises(ReleasePlanError) as refused:
        _first_release(SubprocessGit(repo.git_dir, env=repo.env), commit)
    assert str(refused.value) == REFUSAL
