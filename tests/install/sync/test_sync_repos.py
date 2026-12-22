"""The throwaway repository builder of the sync tests (tests/install/support/sync_repos.py).

Fast checks only: the environment of a call, the refusals that happen before any git starts, the
`RepoBackedRemote` on a hand-written ref file, and the few tests that build a repository (marked
`git`, not `slow`: a handful of plumbing calls). The commit id is compared with the id computed a
second way (SHA-1 of the object text), so a clock, a configuration or a host name that leaked into
a commit turns the test red. The real-git behaviour of the transport is in test_gitrun_real.py.
"""

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_repos import (
    AUTHOR_EMAIL,
    AUTHOR_NAME,
    COMMIT_STAMP,
    RepoBackedRemote,
    commit_tree,
    make_feed_repo,
    make_git_env,
    make_marketplace_repo,
    private_home,
    write_ref,
)
from yakiire.install.errors import InstallError
from yakiire.install.sync.gitrun import GitRunError, GitTransport

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SHA_A: Final = "a" * 40
SHA_B: Final = "b" * 40
URL: Final = "https://example.test/org/market.git"
FLAT: Final = {"README.md": b"hello\n", "run.sh": b"#!/bin/sh\necho hi\n"}
EXECUTABLE: Final = frozenset({"run.sh"})
NESTED: Final = {"plugin.json": b"{}\n", "skills/one/SKILL.md": b"---\nname: one\n---\n"}
ENV_NAMES: Final = {
    "HOME",
    "PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
    "GIT_CEILING_DIRECTORIES",
    "LC_ALL",
}


def oid_of(kind: str, body: bytes) -> str:
    """The SHA-1 object id of `body` as a git object of `kind` ("blob", "tree" or "commit")."""
    header = f"{kind} {len(body)}".encode("ascii") + b"\0"
    return hashlib.sha1(header + body, usedforsecurity=False).hexdigest()


def expected_commit(
    files: Mapping[str, bytes],
    executable: frozenset[str],
    message: str,
    parents: Sequence[str] = (),
) -> str:
    """The id of the commit `commit_tree` writes for a flat tree, computed without git."""
    entries = sorted(files.items(), key=lambda item: item[0].encode())
    tree_body = b"".join(
        f"{'100755' if name in executable else '100644'} {name}".encode()
        + b"\0"
        + bytes.fromhex(oid_of("blob", data))
        for name, data in entries
    )
    person = f"{AUTHOR_NAME} <{AUTHOR_EMAIL}> {COMMIT_STAMP}"
    lines = [f"tree {oid_of('tree', tree_body)}", *(f"parent {parent}" for parent in parents)]
    lines += [f"author {person}", f"committer {person}", "", message]
    return oid_of("commit", ("\n".join(lines) + "\n").encode())


def listing(folder: Path) -> list[str]:
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))


# --- the environment of a call -------------------------------------------------------------------


def test_the_environment_holds_only_the_pinned_names_and_no_ambient_git_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_SSH_COMMAND", "GIT_EXEC_PATH"):
        monkeypatch.setenv(name, str(tmp_path / "decoy"))
    home = tmp_path / "work" / "home"
    env = make_git_env(home)
    assert set(env) == ENV_NAMES
    assert env["HOME"] == str(home)
    assert env["GIT_CONFIG_GLOBAL"] == str(home / "gitconfig")
    assert (home / "gitconfig").is_file()
    assert env["GIT_CEILING_DIRECTORIES"] == str(home.parent)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    folders = env["PATH"].split(":")
    assert folders
    assert all(folder.startswith("/") for folder in folders)


def test_a_relative_home_is_refused() -> None:
    with pytest.raises(ValueError):
        make_git_env(Path("relative-home"))


# --- refusals that happen before any git starts --------------------------------------------------


@pytest.mark.parametrize(
    "bad_ref", ["../x", "a/../b", "a..b", "/abs", "a//b", "", "x y", ".hidden", "a.lock"]
)
def test_a_bad_ref_is_refused_before_anything_is_built(tmp_path: Path, bad_ref: str) -> None:
    root = tmp_path / "root"
    with pytest.raises(ValueError):
        make_marketplace_repo(root, FLAT, ref=bad_ref)
    with pytest.raises(ValueError):
        make_feed_repo(root, FLAT, FLAT, feed_ref=bad_ref)
    assert not root.exists()


def test_write_ref_with_dotdot_writes_nothing_outside_the_heads_folder(tmp_path: Path) -> None:
    git_dir = tmp_path / "bare.git"
    (git_dir / "refs" / "heads").mkdir(parents=True)
    before = listing(tmp_path)
    for bad in ("../../../escape", "a/../../escape", "refs/../../escape"):
        with pytest.raises(ValueError):
            write_ref(git_dir, bad, SHA_A)
    with pytest.raises(ValueError):
        write_ref(git_dir, "release", "not-a-sha")
    assert listing(tmp_path) == before


@pytest.mark.parametrize(
    "path", ["", "/abs", "a/../b", "../b", "./b", "a//b", ".git/config", "a\\b", "a\nb", "a\x00b"]
)
def test_commit_tree_refuses_a_path_that_is_not_a_plain_relative_one(
    tmp_path: Path, path: str
) -> None:
    git_dir = tmp_path / "never-made.git"
    with pytest.raises(ValueError):
        commit_tree(git_dir, {path: b"x"})
    assert not git_dir.exists()


def test_commit_tree_refuses_an_executable_that_is_not_in_the_tree_or_a_bad_parent(
    tmp_path: Path,
) -> None:
    git_dir = tmp_path / "never-made.git"
    with pytest.raises(ValueError):
        commit_tree(git_dir, FLAT, executable=frozenset({"missing.sh"}))
    with pytest.raises(ValueError):
        commit_tree(git_dir, FLAT, parents=("main",))
    assert not git_dir.exists()


# --- RepoBackedRemote on a hand-written ref file (no git) ----------------------------------------


def hand_written_source(tmp_path: Path) -> Path:
    source = tmp_path / "source.git"
    heads = source / "refs" / "heads"
    heads.mkdir(parents=True)
    (heads / "release").write_text(f"{SHA_A}\n", encoding="ascii")
    (heads / "experiments").write_text(f"{SHA_B}\n", encoding="ascii")
    return source


def test_remote_sha_and_fetch_give_the_sha_of_the_ref_file_and_write_nothing(
    tmp_path: Path,
) -> None:
    source = hand_written_source(tmp_path)
    remote: GitTransport = RepoBackedRemote(source)
    market = tmp_path / "market" / "repo.git"
    before = listing(tmp_path)
    assert remote.remote_sha(market, URL, "release") == SHA_A
    assert remote.remote_sha(market, URL, "experiments") == SHA_B
    assert remote.fetch(market, URL, "release") == SHA_A
    assert remote.fetch(market, URL, "experiments") == SHA_B
    assert remote.remote_sha(market, URL, "absent") is None
    assert listing(tmp_path) == before


def test_a_missing_ref_cannot_be_fetched_and_a_bad_or_malformed_one_is_refused(
    tmp_path: Path,
) -> None:
    source = hand_written_source(tmp_path)
    (source / "refs" / "heads" / "broken").write_text("zz\n", encoding="ascii")
    remote = RepoBackedRemote(source)
    market = tmp_path / "market" / "repo.git"
    with pytest.raises(GitRunError) as missing:
        remote.fetch(market, URL, "absent")
    assert missing.value.kind == "ref_missing"
    with pytest.raises(GitRunError) as malformed:
        remote.remote_sha(market, URL, "broken")
    assert malformed.value.kind == "failed"
    with pytest.raises(InstallError):
        remote.remote_sha(market, URL, "../escape")


def test_every_call_is_recorded_as_the_verb_and_what_it_asked_for(tmp_path: Path) -> None:
    remote = RepoBackedRemote(hand_written_source(tmp_path))
    market = tmp_path / "market" / "repo.git"
    remote.ensure_repo(market)
    remote.remote_sha(market, URL, "release")
    remote.fetch(market, URL, "experiments")
    assert remote.calls == [
        ("ensure_repo", "repo.git"),
        ("remote_sha", "release"),
        ("fetch", "experiments"),
    ]


# --- the builder itself (a few plumbing calls) ---------------------------------------------------


@pytest.mark.git
def test_the_same_files_give_the_same_commit_in_two_folders_and_the_hand_computed_one(
    tmp_path: Path,
) -> None:
    def build(name: str) -> str:
        git_dir, release = make_marketplace_repo(tmp_path / name, FLAT)
        assert commit_tree(git_dir, FLAT, executable=EXECUTABLE) != release
        return commit_tree(git_dir, FLAT, executable=EXECUTABLE)

    first, second = build("one"), build("two")
    assert first == second == expected_commit(FLAT, EXECUTABLE, "release")
    git_dir = tmp_path / "one" / "market.git"
    child = commit_tree(git_dir, FLAT, message="next", parents=(first,), executable=EXECUTABLE)
    assert child == expected_commit(FLAT, EXECUTABLE, "next", (first,))


@pytest.mark.git
def test_a_marketplace_repo_is_bare_has_the_ref_file_and_no_dot_git_folder(
    tmp_path: Path,
) -> None:
    git_dir, sha = make_marketplace_repo(tmp_path / "root", NESTED)
    assert git_dir == tmp_path / "root" / "market.git"
    assert (git_dir / "HEAD").is_file()
    assert (git_dir / "objects").is_dir()
    assert not (git_dir / ".git").exists()
    assert (git_dir / "refs" / "heads" / "release").read_text(encoding="ascii") == f"{sha}\n"
    assert (private_home(git_dir) / "gitconfig").is_file()
    assert RepoBackedRemote(git_dir).remote_sha(tmp_path / "m" / "repo.git", URL, "release") == sha


@pytest.mark.git
def test_a_feed_repo_adds_the_experiments_branch_as_a_commit_of_its_own(tmp_path: Path) -> None:
    feed = {"experiments.json": b'{"schema": 1}\n'}
    git_dir, release, experiments = make_feed_repo(tmp_path / "root", NESTED, feed)
    remote = RepoBackedRemote(git_dir)
    market = tmp_path / "m" / "repo.git"
    assert release != experiments
    assert remote.remote_sha(market, URL, "release") == release
    assert remote.remote_sha(market, URL, "experiments") == experiments
