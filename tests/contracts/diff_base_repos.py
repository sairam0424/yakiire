"""Throwaway repositories shaped like this branch, for the tests of the diff base and of the guards.

`merged_branch` is the shape the guards meet once the pull request's own step has been taken: the
repository the lanes were forked from (`main`) moved on, the branch merged it in, and the lanes
went on working. The commits, oldest first:

    fork     main at the fork: a test, a workflow, a source file of the telemetry, a protected
             source file, a document, `pyproject.toml` and `uv.lock`
    base     on `work`: the two requirement lines, a new `uv.lock`, a `.gitattributes`, the stub of
             a lane; tagged `wave-a-base`
    moved    on `main`: a changed workflow and a changed telemetry source file; `origin/main` is
             set to it
    merge    `main` merged into `work`
    lanes    on `work`: a changed document, a changed stub and a new source file

The tag is therefore behind the merge, and `git diff wave-a-base...HEAD` lists what `main` changed
as well as what the lanes did; `git diff origin/main...HEAD` lists only what the branch did.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from tests.contracts.diff_base import TAG
from tests.contracts.guards_b import commit_all, git, init_repo, tag_here

SOME_SHA: Final = "0123456789abcdef0123456789abcdef01234567"
WORK_BRANCH: Final = "work"
REMOTE_MAIN_REF: Final = "refs/remotes/origin/main"
WORKFLOW: Final = ".github/workflows/ci.yml"
TELEMETRY: Final = "src/yakiire/telemetry/cli.py"
A_TEST: Final = "tests/test_a.py"
REDACT: Final = "src/yakiire/core/redact.py"
STUB: Final = "src/yakiire/core/lint/cli_lint.py"
README: Final = "README.md"

PYPROJECT_TEXT: Final = """[project]
name = "demo"
dependencies = [
    "typer>=0.29,<0.30",
]

[tool.ruff]
line-length = 100
"""
PYPROJECT_WITH_THE_TWO_REQUIREMENTS: Final = PYPROJECT_TEXT.replace(
    '    "typer>=0.29,<0.30",\n',
    '    "markdown-it-py>=4.3,<5",\n    "ruamel-yaml>=0.19,<0.20",\n    "typer>=0.29,<0.30",\n',
)
FORK_FILES: Final[Mapping[str, str]] = {
    A_TEST: "def test_a() -> None:\n    assert True\n",
    WORKFLOW: "name: ci\n",
    TELEMETRY: "home = 0\n",
    REDACT: "x = 1\n",
    "src/yakiire/core/clock.py": "tick = 1\n",
    README: "readme\n",
    "pyproject.toml": PYPROJECT_TEXT,
    "uv.lock": "lock 1\n",
}
BASE_FILES: Final[Mapping[str, str]] = {
    "pyproject.toml": PYPROJECT_WITH_THE_TWO_REQUIREMENTS,
    "uv.lock": "lock 2\n",
    ".gitattributes": "* -text\n",
    STUB: "stub = 1\n",
}
MAIN_MOVED_FILES: Final[Mapping[str, str]] = {
    WORKFLOW: "name: ci\njobs: windows\n",
    TELEMETRY: "home = 1\n",
}
LANE_FILES: Final[Mapping[str, str]] = {
    README: "more readme\n",
    STUB: "real = 1\n",
    "src/yakiire/core/lint/rules.py": "rules = 1\n",
}


def put(repo: Path, files: Mapping[str, str]) -> None:
    """Write each file of `files` below `repo`, making the folders; nothing else is touched."""
    for name, text in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def tip(repo: Path, ref: str) -> str:
    """The commit `ref` points at, in full."""
    return git(repo, "rev-parse", f"{ref}^{{commit}}").strip()


def merged_branch(path: Path) -> Path:
    """The repository described in the module docstring, with `work` checked out."""
    repo = init_repo(path)
    put(repo, FORK_FILES)
    commit_all(repo, "fork")
    git(repo, "switch", "-q", "-c", WORK_BRANCH)
    put(repo, BASE_FILES)
    commit_all(repo, "base")
    tag_here(repo, TAG)
    git(repo, "switch", "-q", "main")
    put(repo, MAIN_MOVED_FILES)
    commit_all(repo, "moved")
    git(repo, "update-ref", REMOTE_MAIN_REF, "main")
    git(repo, "switch", "-q", WORK_BRANCH)
    git(repo, "merge", "-q", "--no-ff", "--no-edit", "main")
    put(repo, LANE_FILES)
    commit_all(repo, "lanes")
    return repo


def tag_only_branch(path: Path) -> Path:
    """`merged_branch` after `origin/main` was dropped and `main` renamed, so that only the tag
    `wave-a-base` (an annotated one) is left to be the base."""
    repo = merged_branch(path)
    git(repo, "update-ref", "-d", REMOTE_MAIN_REF)
    git(repo, "branch", "-m", "main", "trunk")
    git(repo, "tag", "-f", "-a", "-m", "the base of the wave", TAG, f"{TAG}~0")
    return repo
