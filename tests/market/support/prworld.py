"""A pull-request world for the CI tests: a base commit and a head commit, and the head on disk.

`build_pr` copies a fixture (market-min by default), applies the ops of the base on it, commits
that tree as the BASE, applies the ops of the head and commits the result on top of it as the
HEAD, in a real bare repository from `gitrepo`. `PrWorld.root` is the head tree on disk (the
checkout a run reads), `PrWorld.base_root` the base tree, `PrWorld.git` the `SubprocessGit` of the
repository, `base` and `head` the 40-hex commit ids.

Ops are `Write`, `Remove` (a file, a link or a whole folder), `Symlink` and `Move`; a mapping of
`path -> bytes` (None removes) is the short form of writes. `gitrepo.commit_files` can not write a
link (its modes are 100644 and 100755 only), so `commit_dir` repeats its plumbing with the
mode 120000 for a link and nothing else; git is started by `core.proc` through `gitrepo` alone.

`clean_ambient` clears the git variables of the caller and every YAKIIRE_* variable (LENS-7);
the repositories are built with an environment of their own, so it is the answer under test that
must not depend on the caller's.
"""

import os
import shutil
import stat
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import gitrepo
from yakiire.market.gitrunner import SubprocessGit

DEFAULT_FIXTURE: Final = "market-min"
AMBIENT_GIT_VARIABLES: Final = (
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
LINK_MODE: Final = "120000"
BASE_TIME: Final = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
HEAD_TIME: Final = BASE_TIME + timedelta(hours=1)
BASE_TREE_DIR: Final = "base-tree"
HEAD_TREE_DIR: Final = "head-tree"
REPO_NAME: Final = "world"


@dataclass(frozen=True, slots=True)
class Write:
    """Write a file (a link at that path is replaced by a file)."""

    path: str
    data: bytes


@dataclass(frozen=True, slots=True)
class Remove:
    """Remove a file, a link or a whole folder; a path that is not there is an error."""

    path: str


@dataclass(frozen=True, slots=True)
class Symlink:
    """Create a symbolic link at `path` that points at `target`."""

    path: str
    target: str


@dataclass(frozen=True, slots=True)
class Move:
    """Rename a file or a folder; the folder above the new place is created."""

    source: str
    target: str


type Op = Write | Remove | Symlink | Move
type Ops = Mapping[str, bytes | None] | Sequence[Op]


@dataclass(frozen=True, slots=True)
class PrWorld:
    """The two commits of a pull request and the trees they were made from."""

    root: Path
    base_root: Path
    repo: gitrepo.Repo
    git: SubprocessGit
    base: str
    head: str


def clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove GIT_DIR, GIT_INDEX_FILE and the other git variables and every YAKIIRE_* variable."""
    for name in AMBIENT_GIT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name in [key for key in os.environ if key.startswith("YAKIIRE_")]:
        monkeypatch.delenv(name, raising=False)


def copy_fixture(dest: Path, fixture: str | None = DEFAULT_FIXTURE) -> Path:
    """A writable copy of a fixture of `tests/market/fixtures` at `dest` (links kept as links).

    `fixture=None` makes an empty folder. The pinned fixture itself is never touched.
    """
    if fixture is None:
        dest.mkdir(parents=True)
    else:
        shutil.copytree(oracles.FIXTURE_ROOT.parent / fixture, dest, symlinks=True)
    return dest


def _apply(root: Path, op: Op) -> None:
    match op:
        case Write(path, data):
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                target.unlink()
            target.write_bytes(data)
        case Remove(path):
            target = root / path
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        case Symlink(path, link_target):
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link_target, target)
        case Move(source, destination):
            target = root / destination
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(root / source, target)


def apply_ops(root: Path, ops: Ops) -> None:
    """Apply the ops to the tree at `root`, in order."""
    if isinstance(ops, Mapping):
        steps: Sequence[Op] = [
            Remove(p) if data is None else Write(p, data) for p, data in ops.items()
        ]
    else:
        steps = ops
    for step in steps:
        _apply(root, step)


def _read_tree(root: Path) -> dict[str, tuple[str, bytes]]:
    """`path -> (git mode, bytes)` of every file and link below `root`; a link is not followed."""
    found: dict[str, tuple[str, bytes]] = {}
    for folder, dirs, files in os.walk(root):
        for name in (*dirs, *files):
            full = Path(folder) / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                found[rel] = (LINK_MODE, os.readlink(full).encode())
            elif full.is_file():
                executable = full.stat().st_mode & stat.S_IXUSR
                mode = gitrepo.EXECUTABLE_MODE if executable else gitrepo.FILE_MODE
                found[rel] = (mode, full.read_bytes())
    return found


def commit_dir(
    repo: gitrepo.Repo,
    root: Path,
    message: str,
    when: datetime,
    parents: Sequence[str] = (),
    *,
    branch: str | None = None,
) -> str:
    """Commit exactly the files and links below `root` on top of `parents`; return the commit id."""
    entries = _read_tree(root)
    index = Path(tempfile.mkdtemp(dir=repo.scratch)) / "index"
    index_env = {"GIT_INDEX_FILE": str(index)}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index_env)
    for path in sorted(entries):
        mode, data = entries[path]
        blob = gitrepo.git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
        cacheinfo = f"{mode},{blob.decode('ascii').strip()},{path}"
        gitrepo.git_ok(
            repo, ["update-index", "--add", "--cacheinfo", cacheinfo], env_extra=index_env
        )
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index_env).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(when)
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree"]
    for parent in parents:
        args += ["-p", parent]
    args += ["-m", message, "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    if branch is not None:
        gitrepo.write_ref(repo, f"refs/heads/{branch}", commit)
    return commit


def build_pr(
    tmp_path: Path,
    *,
    base_files: Ops = (),
    head_files: Ops = (),
    fixture: str | None = DEFAULT_FIXTURE,
) -> PrWorld:
    """A repository with a base commit (fixture plus `base_files`) and a head commit on top of it
    (the base tree plus `head_files`), and both trees on disk below `tmp_path`."""
    base_root = copy_fixture(tmp_path / BASE_TREE_DIR, fixture)
    apply_ops(base_root, base_files)
    head_root = tmp_path / HEAD_TREE_DIR
    shutil.copytree(base_root, head_root, symlinks=True)
    apply_ops(head_root, head_files)
    repo = gitrepo.make_repo(tmp_path, REPO_NAME)
    base = commit_dir(repo, base_root, "base", BASE_TIME, branch="main")
    head = commit_dir(repo, head_root, "head", HEAD_TIME, (base,), branch="head")
    git = SubprocessGit(repo.git_dir, env=repo.env)
    return PrWorld(root=head_root, base_root=base_root, repo=repo, git=git, base=base, head=head)
