"""Throwaway bare git repositories for the marketplace tests, built with plumbing only.

Nothing here uses `yakiire.market.gitexec`: the code under test must not build its own test
data, so this module has its own argument lists, its own environment and its own object-id
arithmetic. Every call goes through `yakiire.core.proc`, the one place that starts a program.

- The owner's git configuration is never read. Each repository gets a private HOME with a
  `gitconfig` of its own (`init.defaultBranch main`, no signing), pinned as GIT_CONFIG_GLOBAL,
  so a hostile or unusual global configuration of the machine changes nothing here.
- A commit is built from its parts: `hash-object -w --stdin` for each blob, a temporary index
  file (`read-tree --empty`, `update-index --add --cacheinfo`, `write-tree`) and `commit-tree`
  with a fixed author, committer and date, so the same input gives the same commit id.
- A ref is written as a plain file under the repository, because `update-ref` has no row in the
  argument rules of `core.proc`.
- `oid_of`, `tree_body` and `commit_body` compute the ids a second way (SHA-1 of the object
  text), which is the oracle the tests compare git's answers with.
"""

import hashlib
import os
import tempfile
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from yakiire.core import proc

PRIVATE_CONFIG: Final = (
    "[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n[tag]\n\tgpgsign = false\n"
)
BRANCH: Final = "main"
AUTHOR_NAME: Final = "Market Test"
AUTHOR_EMAIL: Final = "market-test@example.invalid"
FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
TIMEOUT_S: Final = 30.0
MAX_OUTPUT_BYTES: Final = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Repo:
    """A bare repository, the private home that holds its git configuration, and the scratch
    folder for temporary index files. `env` is the whole environment of every call."""

    git_dir: Path
    home: Path
    config: Path
    scratch: Path
    env: Mapping[str, str]


def absolute_path_variable() -> str:
    """The PATH of this process without the folders `core.proc` would refuse (relative ones)."""
    folders = os.environ.get("PATH", "").split(os.pathsep)
    return os.pathsep.join(folder for folder in folders if os.path.isabs(folder))


def run_git(
    repo: Repo,
    args: Sequence[str],
    *,
    stdin: bytes | None = None,
    env_extra: Mapping[str, str] | None = None,
) -> proc.RunResult:
    """`git --git-dir=<repo> <args>` through proc; a non-zero exit is returned, not raised."""
    return proc.run(
        ["git", f"--git-dir={repo.git_dir}", *args],
        cwd=repo.git_dir,
        env={**repo.env, **(env_extra or {})},
        timeout_s=TIMEOUT_S,
        max_output_bytes=MAX_OUTPUT_BYTES,
        stdin=stdin,
    )


def git_ok(
    repo: Repo,
    args: Sequence[str],
    *,
    stdin: bytes | None = None,
    env_extra: Mapping[str, str] | None = None,
) -> bytes:
    """Like `run_git`, but the stdout of a call that exited 0; anything else is a RuntimeError."""
    result = run_git(repo, args, stdin=stdin, env_extra=env_extra)
    if result.returncode != 0:
        first = result.stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
        raise RuntimeError(f"git {args[0]} exited {result.returncode}: {first}")
    return result.stdout


def make_repo(tmp_path: Path, name: str = "repo") -> Repo:
    """A new empty bare repository `<name>.git` under `tmp_path`, with its private home."""
    home = tmp_path / f"{name}-home"
    scratch = tmp_path / f"{name}-scratch"
    git_dir = tmp_path / f"{name}.git"
    for folder in (home, scratch, git_dir):
        folder.mkdir(parents=True)
    config = home / "gitconfig"
    config.write_text(PRIVATE_CONFIG, encoding="utf-8")
    env = {
        "HOME": str(home),
        "PATH": absolute_path_variable(),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    result = proc.run(
        ["git", "init", "--bare", "-q"],
        cwd=git_dir,
        env=env,
        timeout_s=TIMEOUT_S,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git init exited {result.returncode}")
    return Repo(git_dir=git_dir, home=home, config=config, scratch=scratch, env=env)


def write_ref(repo: Repo, name: str, oid: str) -> None:
    """Write `refs/...` as a plain file holding the object id (proc has no `update-ref` row)."""
    if not name.startswith("refs/") or ".." in name:
        raise ValueError("a ref name must be a plain name under refs/")
    path = repo.git_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{oid}\n", encoding="ascii")


def timestamp_text(when: datetime) -> str:
    """The raw date git reads from GIT_AUTHOR_DATE: epoch seconds and a UTC offset."""
    if when.tzinfo is None:
        raise ValueError("when must be a timezone-aware datetime")
    return f"{int(when.astimezone(UTC).timestamp())} +0000"


def commit_files(
    repo: Repo,
    files: Mapping[str, bytes],
    message: str,
    when: datetime,
    parents: Sequence[str] = (),
    *,
    branch: str | None = BRANCH,
    executable: Collection[str] = (),
) -> str:
    """Commit exactly `files` (a complete tree, not a change) on top of `parents`; return the id.

    The branch file `refs/heads/<branch>` is set to the new commit unless `branch` is None.
    """
    stamp = timestamp_text(when)
    blobs = {
        path: git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
        .decode("ascii")
        .strip()
        for path, data in files.items()
    }
    index = Path(tempfile.mkdtemp(dir=repo.scratch)) / "index"
    index_env = {"GIT_INDEX_FILE": str(index)}
    git_ok(repo, ["read-tree", "--empty"], env_extra=index_env)
    for path in sorted(blobs):
        mode = EXECUTABLE_MODE if path in executable else FILE_MODE
        entry = f"{mode},{blobs[path]},{path}"
        git_ok(repo, ["update-index", "--add", "--cacheinfo", entry], env_extra=index_env)
    tree = git_ok(repo, ["write-tree"], env_extra=index_env).decode("ascii").strip()
    identity = {
        "GIT_AUTHOR_NAME": AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree"]
    for parent in parents:
        args += ["-p", parent]
    args += ["-m", message, "--end-of-options", tree]
    commit = git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    if branch is not None:
        write_ref(repo, f"refs/heads/{branch}", commit)
    return commit


def oid_of(kind: str, body: bytes) -> str:
    """The SHA-1 object id of `body` as a git object of `kind` ("blob", "tree" or "commit")."""
    header = f"{kind} {len(body)}".encode("ascii") + b"\0"
    return hashlib.sha1(header + body, usedforsecurity=False).hexdigest()


def tree_body(entries: Mapping[str, tuple[str, str]]) -> bytes:
    """The text of a flat tree: `name -> (mode, blob id)`, in git's order (byte order of names)."""
    return b"".join(
        f"{mode} {name}".encode() + b"\0" + bytes.fromhex(oid)
        for name, (mode, oid) in sorted(entries.items(), key=lambda item: item[0].encode())
    )


def commit_body(tree: str, parents: Sequence[str], message: str, when: datetime) -> bytes:
    """The text of the commit that `commit_files` writes for these parts."""
    stamp = timestamp_text(when)
    person = f"{AUTHOR_NAME} <{AUTHOR_EMAIL}> {stamp}"
    lines = [f"tree {tree}", *(f"parent {parent}" for parent in parents)]
    lines += [f"author {person}", f"committer {person}", "", message]
    return ("\n".join(lines) + "\n").encode()
