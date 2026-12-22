"""Throwaway bare git repositories for the sync lane tests, built with plumbing only.

Nothing here uses `yakiire.install.sync.gitrun`: the code under test must not build its own test
data, so this module spells its own argv and its own environment. Every call goes through
`yakiire.core.proc`, the one place that starts a program, with argv that have rows in its
argument rules: `init --bare --quiet`, `hash-object -w --stdin --no-filters`, `read-tree --empty`,
`update-index --add --cacheinfo`, `write-tree` and `commit-tree -p -m`.

- The environment of every call is built from explicit values, never inherited: a private HOME next
  to the repository (`<name>.git.home`) holding an empty-ish git configuration, GIT_CONFIG_GLOBAL
  pointing at it, GIT_CONFIG_NOSYSTEM=1, GIT_TERMINAL_PROMPT=0, an absolute ceiling and the
  absolute folders of the PATH of this process. An ambient GIT_DIR, GIT_INDEX_FILE or
  GIT_WORK_TREE of the test process therefore never reaches a call.
- A commit is built from its parts with a temporary index (GIT_INDEX_FILE) and fixed GIT_AUTHOR_*
  and GIT_COMMITTER_* names and dates, so the same files give the same commit id on any machine
  and on any day.
- A ref is written as a plain file `refs/heads/<ref>` (proc has no `update-ref` row).

`RepoBackedRemote` is a `GitTransport` over such a repository: `remote_sha` reads the ref file,
`fetch` returns that sha and writes nothing, `archive` runs the REAL `ProcGit.archive` on the
source repository (an archive needs no transport).

NOT attempted here, and why (blocker B1): a real clone, fetch or ls-remote of a local repository.
`core.proc` forces GIT_ALLOW_PROTOCOL=https:ssh, so real git can never use a local path or a
`file://` URL as a remote. The network verbs are proved by their argv against the real proc
vetting (tests/install/sync/test_gitrun_argv.py); the first real https or ssh run is a human step.
"""

import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from yakiire.core import proc
from yakiire.install.sync.gitrun import GitRunError, ProcGit
from yakiire.install.sync.urls import check_ref

__all__ = [
    "AUTHOR_EMAIL",
    "AUTHOR_NAME",
    "COMMIT_STAMP",
    "COMMIT_WHEN",
    "RepoBackedRemote",
    "commit_tree",
    "make_bare_repo",
    "make_feed_repo",
    "make_git_env",
    "make_marketplace_repo",
    "private_home",
    "write_fetch_head",
    "write_ref",
]

COMMIT_WHEN: Final = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
COMMIT_STAMP: Final = f"{int(COMMIT_WHEN.timestamp())} +0000"
AUTHOR_NAME: Final = "Sync Test"
AUTHOR_EMAIL: Final = "sync-test@example.invalid"
PRIVATE_CONFIG: Final = (
    "[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n[tag]\n\tgpgsign = false\n"
)
HOME_SUFFIX: Final = ".home"
CONFIG_NAME: Final = "gitconfig"
REPO_NAME: Final = "market.git"
FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
DEFAULT_REF: Final = "release"
FEED_REF: Final = "experiments"
FETCH_HEAD_URL: Final = "https://example.test/org/market"
BUILD_TIMEOUT_S: Final = 30.0
BUILD_OUTPUT_LIMIT: Final = 64 * 1024 * 1024
RELEASE_MESSAGE: Final = "release"
FEED_MESSAGE: Final = "experiments"

SYNC_REPOS_SHA_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}")
SYNC_REPOS_REF_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")


def private_home(git_dir: Path) -> Path:
    """The private HOME of a repository: a sibling folder, never the real home."""
    return git_dir.parent / f"{git_dir.name}{HOME_SUFFIX}"


def _absolute_path_variable() -> str:
    """The PATH of this process without the folders `core.proc` would refuse (relative ones)."""
    folders = proc.pick_env(("PATH",)).get("PATH", "").split(os.pathsep)
    return os.pathsep.join(folder for folder in folders if os.path.isabs(folder))


def make_git_env(world_home: Path) -> dict[str, str]:
    """The whole environment of a git call, from explicit values. `world_home` is made (with a
    private git configuration in it) when it does not exist. Nothing is inherited, so no ambient
    GIT_DIR, GIT_INDEX_FILE or GIT_WORK_TREE can come along."""
    if not world_home.is_absolute():
        raise ValueError("world_home must be an absolute folder")
    world_home.mkdir(parents=True, exist_ok=True)
    config = world_home / CONFIG_NAME
    if not config.exists():
        config.write_text(PRIVATE_CONFIG, encoding="utf-8")
    return {
        "HOME": str(world_home),
        "PATH": _absolute_path_variable(),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CEILING_DIRECTORIES": str(world_home.parent),
        "LC_ALL": "C",
    }


def _git(
    git_dir: Path,
    args: Sequence[str],
    *,
    stdin: bytes | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> bytes:
    """`git --git-dir=<git_dir> <args>` through proc; the stdout of a call that exited 0."""
    env = {**make_git_env(private_home(git_dir)), **(extra_env or {})}
    result = proc.run(
        ["git", f"--git-dir={git_dir}", *args],
        cwd=git_dir.parent,
        env=env,
        timeout_s=BUILD_TIMEOUT_S,
        max_output_bytes=BUILD_OUTPUT_LIMIT,
        stdin=stdin,
    )
    if result.returncode != 0:
        first = result.stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
        raise RuntimeError(f"git {args[0]} exited {result.returncode}: {first}")
    return result.stdout


def make_bare_repo(path: Path) -> Path:
    """A bare repository at `path` (its parent is made when missing); an existing one is left as
    it is, so the call is idempotent."""
    if not path.is_absolute():
        raise ValueError("path must be an absolute folder")
    path.parent.mkdir(parents=True, exist_ok=True)
    env = make_git_env(private_home(path))
    result = proc.run(
        ["git", "init", "--bare", "--quiet", "--", str(path)],
        cwd=path.parent,
        env=env,
        timeout_s=BUILD_TIMEOUT_S,
        max_output_bytes=BUILD_OUTPUT_LIMIT,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git init exited {result.returncode}")
    return path


def _check_member_path(path: str) -> str:
    """A path of a file of a tree: relative, plain segments, no `.git` folder."""
    segments = path.split("/")
    bad = (
        path == ""
        or path.startswith("/")
        or any(char in path for char in ("\x00", "\n", "\\"))
        or any(segment in ("", ".", "..", ".git") for segment in segments)
    )
    if bad:
        raise ValueError("a file of a tree must be a plain relative path")
    return path


def _check_sha(sha: str) -> str:
    if SYNC_REPOS_SHA_PATTERN.fullmatch(sha) is None:
        raise ValueError("a commit id is exactly 40 lowercase hex digits")
    return sha


def _check_ref(ref: str) -> str:
    if SYNC_REPOS_REF_PATTERN.fullmatch(ref) is None or any(
        segment.startswith(".") or segment.endswith(".lock") or ".." in segment
        for segment in ref.split("/")
    ):
        raise ValueError("a ref must be a plain branch name")
    return ref


def commit_tree(
    git_dir: Path,
    files: Mapping[str, bytes],
    *,
    message: str = RELEASE_MESSAGE,
    parents: Sequence[str] = (),
    executable: frozenset[str] = frozenset(),
) -> str:
    """Commit exactly `files` (a complete tree) on top of `parents` and return the commit id.

    The date, the author and the committer are fixed, so the same input gives the same id. No ref
    is written; use `write_ref`. `executable` names files that get mode 100755."""
    paths = [_check_member_path(path) for path in files]
    stray = executable - set(files)
    if stray:
        raise ValueError("an executable file must be one of the files of the tree")
    for parent in parents:
        _check_sha(parent)
    blobs = {
        path: _git(git_dir, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=files[path])
        .decode("ascii")
        .strip()
        for path in paths
    }
    index = Path(tempfile.mkdtemp(dir=make_git_env(private_home(git_dir))["HOME"])) / "index"
    index_env = {"GIT_INDEX_FILE": str(index)}
    _git(git_dir, ["read-tree", "--empty"], extra_env=index_env)
    for path in sorted(blobs):
        mode = EXECUTABLE_MODE if path in executable else FILE_MODE
        _git(
            git_dir,
            ["update-index", "--add", "--cacheinfo", f"{mode},{blobs[path]},{path}"],
            extra_env=index_env,
        )
    tree = _git(git_dir, ["write-tree"], extra_env=index_env).decode("ascii").strip()
    identity = {
        "GIT_AUTHOR_NAME": AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": COMMIT_STAMP,
        "GIT_COMMITTER_NAME": AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": COMMIT_STAMP,
    }
    args = ["commit-tree"]
    for parent in parents:
        args += ["-p", parent]
    args += ["-m", message, "--end-of-options", tree]
    return _git(git_dir, args, extra_env=identity).decode("ascii").strip()


def write_ref(git_dir: Path, ref: str, sha: str) -> None:
    """Write `refs/heads/<ref>` as a plain file holding the commit id."""
    path = git_dir / "refs" / "heads" / _check_ref(ref)
    sha = _check_sha(sha)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{sha}\n", encoding="ascii")


def write_fetch_head(git_dir: Path, sha: str, *, ref: str = DEFAULT_REF) -> None:
    """Write a FETCH_HEAD in the shape git writes after `fetch <url> refs/heads/<ref>`."""
    line = f"{_check_sha(sha)}\t\tbranch '{_check_ref(ref)}' of {FETCH_HEAD_URL}\n"
    (git_dir / "FETCH_HEAD").write_text(line, encoding="ascii")


def make_marketplace_repo(
    root: Path,
    files: Mapping[str, bytes],
    *,
    ref: str = DEFAULT_REF,
    executable: frozenset[str] = frozenset(),
) -> tuple[Path, str]:
    """A bare repository `<root>/market.git` whose branch `ref` is one commit of `files`.
    Returns the repository and the commit id. A bad `ref` is refused before anything is built."""
    _check_ref(ref)
    git_dir = make_bare_repo(root / REPO_NAME)
    sha = commit_tree(git_dir, files, executable=executable)
    write_ref(git_dir, ref, sha)
    return git_dir, sha


def make_feed_repo(
    root: Path,
    files: Mapping[str, bytes],
    feed_files: Mapping[str, bytes],
    *,
    ref: str = DEFAULT_REF,
    feed_ref: str = FEED_REF,
    executable: frozenset[str] = frozenset(),
) -> tuple[Path, str, str]:
    """Like `make_marketplace_repo`, plus the branch `feed_ref` holding `feed_files` as a commit
    of its own (the experiment feed). Returns the repository, the release and the feed commit."""
    _check_ref(feed_ref)
    git_dir, release_sha = make_marketplace_repo(root, files, ref=ref, executable=executable)
    feed_sha = commit_tree(git_dir, feed_files, message=FEED_MESSAGE)
    write_ref(git_dir, feed_ref, feed_sha)
    return git_dir, release_sha, feed_sha


class RepoBackedRemote:
    """A `GitTransport` over a local source repository (see the module docstring).

    Each call is recorded as (verb, ref or sha). The `git_dir` and `url` the engine passes are not
    used: the source repository is the remote. `ensure_repo` and `fetch` write nothing."""

    def __init__(self, source_repo: Path) -> None:
        self._source = source_repo
        self._git: ProcGit | None = None
        self.calls: list[tuple[str, str]] = []

    def ensure_repo(self, git_dir: Path) -> None:
        self.calls.append(("ensure_repo", git_dir.name))

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        self.calls.append(("remote_sha", ref))
        return self._read_ref(ref)

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        self.calls.append(("fetch", ref))
        sha = self._read_ref(ref)
        if sha is None:
            raise GitRunError("ref_missing", "fetch", 128, "couldn't find remote ref")
        return sha

    def archive(self, git_dir: Path, sha: str, *, max_bytes: int) -> bytes:
        self.calls.append(("archive", sha))
        if self._git is None:
            self._git = ProcGit(make_git_env(private_home(self._source)))
        return self._git.archive(self._source, sha, max_bytes=max_bytes)

    def _read_ref(self, ref: str) -> str | None:
        path = self._source / "refs" / "heads" / check_ref(ref)
        if not path.is_file():
            return None
        try:
            text = path.read_text(encoding="ascii").strip()
        except UnicodeDecodeError as exc:
            raise GitRunError("failed", "ls-remote", 0, "the ref file is malformed") from exc
        if SYNC_REPOS_SHA_PATTERN.fullmatch(text) is None:
            raise GitRunError("failed", "ls-remote", 0, "the ref file is malformed")
        return text
