"""`archive_git_exec` and `archive_to` against real git: the output limit and what git writes.

What is pinned here:

- The exec built by `archive_git_exec` carries the limit of the formula and no other: an archive
  at the member cap (longer than the byte total, no longer than the formula and longer than the
  formula minus its fixed part) goes through it, and an archive between the formula and the
  formula plus its fixed part is stopped by the output cap of the exec (exit -1), not later.
- A tree whose attributes make git write other bytes than the blobs (`eol`, `ident`) is refused
  as 'archive differs from tree', although every path is there.
- A file that spans several hash chunks matches the object id that git printed for it.
- A file name that is not UTF-8 is read back from the tree listing and the tar alike; a filesystem
  that refuses such names (APFS) ends the call at the write, after the tree check.

Repositories come from `tests/market/support/gitrepo.py`; git is started by `core.proc` alone.
"""

import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.market.support import fixtures, gitrepo
from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps
from yakiire.market.gitarchive import archive_git_exec, archive_output_limit, archive_to
from yakiire.market.gitexec import GitExec

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

WHEN = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
# The fixed part of the formula of contract C9: the end blocks and the padding to a record.
FIXED_TAR_OVERHEAD = 10240
ARCHIVE_P = ["archive", "--format=tar", "--end-of-options", "main:p"]
CHUNK_SPANNING_BYTES = 150_000
RAW_NAME = b"caf\xe9.txt"
FILE_MODE = "100644"


def archive_size(repo: gitrepo.Repo) -> int:
    """The bytes git prints for `main:p`, from an exec with the default limit."""
    return len(GitExec(repo.git_dir, env=repo.env).run(ARCHIVE_P))


@pytest.mark.git
def test_archive_git_exec_lets_through_an_archive_at_the_member_cap(tmp_path: Path) -> None:
    count = 40
    repo = gitrepo.make_repo(tmp_path)
    files = {f"p/f{index:03d}.txt": b"x" for index in range(count)}
    gitrepo.commit_files(repo, files, "many", WHEN)
    caps = ArchiveCaps(max_files=count, max_file_bytes=1, max_total_bytes=count)
    size = archive_size(repo)
    limit = archive_output_limit(caps)
    assert size > caps.max_total_bytes
    assert limit - FIXED_TAR_OVERHEAD < size <= limit
    git = archive_git_exec(repo.git_dir, caps, env=repo.env)
    result = archive_to(git, "main", "p", tmp_path / "ok", caps)
    assert (result.files, result.bytes) == (count, count)


@pytest.mark.git
def test_archive_git_exec_stops_git_at_the_formula_and_not_above_it(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    gitrepo.commit_files(repo, {"p/mid.bin": b"x" * 12_000}, "mid", WHEN)
    caps = ArchiveCaps(max_files=5, max_file_bytes=10, max_total_bytes=10)
    size = archive_size(repo)
    limit = archive_output_limit(caps)
    assert limit < size < limit + FIXED_TAR_OVERHEAD
    git = archive_git_exec(repo.git_dir, caps, env=repo.env)
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        archive_to(git, "main", "p", dest, caps)
    assert str(raised.value) == "git archive failed (exit -1)"
    assert raised.value.detail == "archive too large"
    assert not dest.exists()


@pytest.mark.git
@pytest.mark.parametrize(
    ("attributes", "content"),
    [("a.txt text eol=crlf\n", b"one\ntwo\n"), ("a.txt ident\n", b"$Id$\n")],
    ids=["eol-conversion", "ident-expansion"],
)
def test_a_path_that_git_converts_in_the_archive_is_refused(
    tmp_path: Path, attributes: str, content: bytes
) -> None:
    repo = gitrepo.make_repo(tmp_path)
    files = {"p/.gitattributes": attributes.encode(), "p/a.txt": content}
    gitrepo.commit_files(repo, files, "convert", WHEN)
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        archive_to(GitExec(repo.git_dir, env=repo.env), "main", "p", dest, ArchiveCaps())
    assert str(raised.value) == "git archive failed (exit 0)"
    assert raised.value.detail == "archive differs from tree"
    assert not dest.exists()


@pytest.mark.git
def test_a_file_that_spans_several_hash_chunks_matches_its_tree_id(tmp_path: Path) -> None:
    body = bytes(index % 251 for index in range(CHUNK_SPANNING_BYTES))
    repo = gitrepo.make_repo(tmp_path)
    gitrepo.commit_files(repo, {"p/big.bin": body}, "chunks", WHEN)
    dest = tmp_path / "out"
    result = archive_to(GitExec(repo.git_dir, env=repo.env), "main", "p", dest, ArchiveCaps())
    assert (result.files, result.bytes) == (1, CHUNK_SPANNING_BYTES)
    assert (dest / "big.bin").read_bytes() == body


def commit_raw_path(repo: gitrepo.Repo, path: bytes, body: bytes) -> str:
    """Commit a one-file tree whose path is raw bytes, through `update-index --index-info -z`."""
    stored = gitrepo.git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=body)
    index = {"GIT_INDEX_FILE": str(Path(tempfile.mkdtemp(dir=repo.scratch)) / "index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index)
    entry = f"{FILE_MODE} ".encode() + stored.strip() + b"\t" + path + b"\0"
    gitrepo.git_ok(
        repo, ["update-index", "--add", "-z", "--index-info"], stdin=entry, env_extra=index
    )
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(WHEN)
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree", "-m", "raw", "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    gitrepo.write_ref(repo, f"refs/heads/{gitrepo.BRANCH}", commit)
    return commit


def accepts_raw_names(folder: Path) -> bool:
    """True when the filesystem under `folder` takes a name that is not valid UTF-8."""
    probe = folder / os.fsdecode(b"probe-\xe9")
    try:
        probe.write_bytes(b"")
    except OSError:
        return False
    return True


@pytest.mark.git
def test_a_file_name_that_is_not_utf8_is_matched_against_the_tree_listing(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    commit_raw_path(repo, b"p/" + RAW_NAME, b"raw\n")
    dest = tmp_path / "out"
    git = GitExec(repo.git_dir, env=repo.env)
    if not accepts_raw_names(tmp_path):
        with pytest.raises(GitError) as raised:
            archive_to(git, "main", "p", dest, ArchiveCaps())
        assert raised.value.detail == "archive could not be extracted"
        return
    result = archive_to(git, "main", "p", dest, ArchiveCaps())
    assert (result.files, result.bytes) == (1, len(b"raw\n"))
    assert (dest / os.fsdecode(RAW_NAME)).read_bytes() == b"raw\n"
