"""A submodule entry (gitlink) under `plugins/` is an MK-002 error at the judged head.

A gitlink is a tree entry of kind 'commit': CI checks out without submodules, so its folder is
empty and nothing in it is read, hashed or scanned, while the release tree would carry the entry.
MK-002 therefore lists the tree of the judged head and refuses every such entry under `plugins/`,
whatever plugins the run selected.

Mutants this module is written to catch: `plugin_gitlinks` filtering on 'blob', MK-002 not adding
the gitlink findings, listing `head_sha` instead of `head`, and reporting only the gitlinks inside
the selected plugins.
"""

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, cast

import pytest

from tests.market.support import fixtures, gitrepo
from tests.market.support.fakechecks import make_context
from tests.market.support.records import make_record
from yakiire.market.checks.layout import SymlinkCheck
from yakiire.market.ci_model import CheckContext
from yakiire.market.errors import GitError
from yakiire.market.git_port import GitRunner, TreeEntry
from yakiire.market.gitlinks import plugin_gitlinks
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.report import CheckFinding, Severity, finding

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

HEAD: Final = "feature-head"
OID: Final = "a" * 40
VENDOR: Final = "plugins/core/demo/vendor"
MESSAGE: Final = (
    "a submodule (gitlink) under plugins/: its content is never read, hashed or scanned"
)
FIX: Final = "Remove the submodule and commit the files as regular files."


def _entry(path: str, kind: Literal["blob", "tree", "commit"] = "commit") -> TreeEntry:
    mode = {"blob": "100644", "tree": "040000", "commit": "160000"}[kind]
    return TreeEntry(mode, kind, OID, 1 if kind == "blob" else None, path)


class _TreeStub:
    """Only `ls_tree`: it records what it was asked and answers the same entries each time."""

    def __init__(self, *entries: TreeEntry, error: GitError | None = None) -> None:
        self._entries = entries
        self._error = error
        self.asked: list[tuple[str, str | None]] = []

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        self.asked.append((ref, subpath))
        if self._error is not None:
            raise self._error
        return self._entries


def _context(git: GitRunner, **changes: object) -> CheckContext:
    ports = replace(make_context().ports, git=git)
    return make_context(ports=ports, head=HEAD, **changes)


def _check(stub: _TreeStub, **changes: object) -> list[CheckFinding]:
    return list(SymlinkCheck().run(_context(cast(GitRunner, stub), **changes)))


def _gitlink_error(path: str) -> CheckFinding:
    return finding("MK-002", Severity.ERROR, MESSAGE, plugin=None, path=path, fix=FIX)


# --- plugin_gitlinks ----------------------------------------------------------------------------


def test_plugin_gitlinks_keeps_the_commit_entries_at_or_below_plugins_sorted() -> None:
    entries = (
        _entry("plugins/domain/data/demo/vendor"),
        _entry("Plugins/core/demo/vendor"),
        _entry(VENDOR),
        _entry("plugins"),
        _entry("plugins/core/demo/hooks.json", "blob"),
        _entry("plugins/core/demo", "tree"),
        _entry("vendor/lib"),
        _entry("plugins-extra/lib"),
        _entry("docs/plugins/lib"),
        _entry(".gitmodules", "blob"),
    )
    assert plugin_gitlinks(iter(entries)) == (
        "Plugins/core/demo/vendor",
        "plugins",
        VENDOR,
        "plugins/domain/data/demo/vendor",
    )


def test_plugin_gitlinks_of_a_tree_without_submodules_is_empty() -> None:
    assert plugin_gitlinks((_entry("plugins/core/demo/hooks.json", "blob"),)) == ()
    assert plugin_gitlinks(()) == ()


# --- MK-002 -------------------------------------------------------------------------------------


def test_mk_002_refuses_a_gitlink_of_the_judged_head_with_nothing_selected() -> None:
    stub = _TreeStub(_entry(VENDOR), _entry("plugins/core/demo/a.md", "blob"))
    ctx = _context(cast(GitRunner, stub))
    assert ctx.selected == ()
    assert ctx.head != ctx.head_sha
    assert list(SymlinkCheck().run(ctx)) == [_gitlink_error(VENDOR)]
    assert stub.asked == [(HEAD, None)]


def test_mk_002_refuses_a_gitlink_outside_the_selected_plugins(tmp_path: Path) -> None:
    other = "plugins/domain/data/other/vendor"
    record = make_record()
    found = _check(_TreeStub(_entry(other)), root=tmp_path, plugins=(record,), selected=(record,))
    assert found == [_gitlink_error(other)]


def test_mk_002_reports_the_gitlinks_beside_the_links_of_a_record(tmp_path: Path) -> None:
    record = make_record(symlinks=("skills/demo-skill/link",))
    found = _check(_TreeStub(_entry(VENDOR)), root=tmp_path, selected=(record,))
    assert [(item.id, item.path, item.plugin) for item in found] == [
        ("MK-002", f"{record.path}/skills/demo-skill/link", "demo"),
        ("MK-002", VENDOR, None),
    ]


def test_mk_002_leaves_a_gitlink_outside_plugins_alone() -> None:
    stub = _TreeStub(_entry("vendor/lib"), _entry("tools/plugins/lib"))
    assert _check(stub) == []
    assert stub.asked == [(HEAD, None)]


def test_mk_002_without_a_git_runner_adds_nothing() -> None:
    assert list(SymlinkCheck().run(make_context(head=HEAD))) == []


def test_mk_002_lets_a_git_error_through() -> None:
    stub = _TreeStub(error=GitError("ls-tree", 128))
    with pytest.raises(GitError):
        _check(stub)


@pytest.mark.git
def test_mk_002_refuses_a_gitlink_of_a_real_repository(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    index_env = {"GIT_INDEX_FILE": str(repo.scratch / "gitlink-index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index_env)
    cacheinfo = ["update-index", "--add", "--cacheinfo", f"160000,{OID},{VENDOR}"]
    gitrepo.git_ok(repo, cacheinfo, env_extra=index_env)
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index_env).decode("ascii").strip()
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": gitrepo.timestamp_text(datetime(2026, 12, 20, tzinfo=UTC)),
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": gitrepo.timestamp_text(datetime(2026, 12, 20, tzinfo=UTC)),
    }
    args = ["commit-tree", "-m", "gitlink", "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    gitrepo.write_ref(repo, f"refs/heads/{HEAD}", commit)
    ctx = _context(SubprocessGit(repo.git_dir, env=repo.env))
    assert list(SymlinkCheck().run(ctx)) == [_gitlink_error(VENDOR)]
