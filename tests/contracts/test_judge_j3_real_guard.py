"""J3, fix round: the real guard of the protected files is run on a change, in a throwaway clone.

The independent verifier's finding on the J3 fix round (MEDIUM, mutant r30). The only guard of the
real checkout for `uv.lock`, `pyproject.toml` and `.github/` is
`test_the_protected_files_are_untouched_since_the_base` of `test_static_guards.py`: it reads the
protected paths that differ since the diff base (`found = protected_since(REPO_ROOT, base)`) and
asserts that there are none. `protected_since` is tested on throwaway repositories, and the guard is
green on the real checkout because nothing differs there, so no test ran the wiring: replacing that
line by `found = ()` left every test of the step green, and a modified `uv.lock` would have passed.

What is pinned here: the REAL test function is run by pytest in a throwaway clone of HEAD in which
`origin/main` is HEAD (the way the other end-to-end tests of this step shape a clone, so the diff
base is the commit the clone starts from and the diff is exactly what the case commits on top):

- a clone with nothing committed on top passes it (the run shows the passed test, so a run that
  collected nothing cannot stand for a pass), and so does a clone in which only a document or an
  unprotected source file changed (it blames nothing that is not protected);
- a clone in which a protected path was committed fails it: a modified `uv.lock`, a modified
  `pyproject.toml` (a field outside the `[tool.*]` tables, and a comment), a modified
  `.gitattributes`, a modified and an added file of `.github/`, a modified protected source file,
  and each of `uv.lock`, `.gitattributes` and the workflow deleted. The run ends with 1, shows the
  failed test, says `A3: changed since the diff base` and names the path.

The rows pin behaviour that was already true, so they could not be red first; each is shown to fail
by the mutation that replaces `found = protected_since(REPO_ROOT, base)` by `found = ()`.

Two readings of `protected_changes` that the mutation sweep of this fix round found that nothing
told apart, pinned on a small throwaway repository (they too pin behaviour that was already true):

- it reads `git diff BASE...HEAD`, the changes since the branch left BASE, so a protected file that
  `main` changed after the branch left it is not the branch's change (read as `BASE` against the
  working tree it would be, and with it every file that `main` gained); a protected file that the
  branch changed is still found against such a base. The real guards pass the merge base, where
  the two readings agree, so this pins the function as its docstring says it works;
- renames are switched off (`--no-renames`): a protected file that was renamed is listed under
  both names, the old one as well as the new one, as a moved test shows as a delete and an add.
"""

import re
import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.diff_base import TAG
from tests.contracts.guards_b import (
    commit_all,
    git,
    init_repo,
    landed_clone,
    protected_changes,
    tag_here,
    unavailable,
)
from tests.support.paths import REPO_ROOT

GUARD: Final = (
    "tests/contracts/test_static_guards.py::test_the_protected_files_are_untouched_since_the_base"
)
A3_MESSAGE: Final = "A3: changed since the diff base"
RUN_TIMEOUT_S: Final = 300
PASSED_GUARD: Final = re.compile(rf"^PASSED {re.escape(GUARD)}$", re.MULTILINE)
FAILED_GUARD: Final = re.compile(rf"^FAILED {re.escape(GUARD)}\b", re.MULTILINE)
ENDED_RED: Final = 1  # pytest's exit status for a run in which a test failed


@dataclass(frozen=True, slots=True)
class Edit:
    """A change of one file: `new` replaces the first `old` of its text, or is appended where `old`
    is empty (a file that does not exist yet is added)."""

    path: str
    old: str
    new: str

    def text_in(self, clone: Path) -> str:
        """The text the file has once the edit is made; an edit that changes nothing is an error."""
        target = clone / self.path
        text = target.read_text(encoding="utf-8") if target.is_file() else ""
        changed = text.replace(self.old, self.new, 1) if self.old else text + self.new
        assert changed != text, f"{self.path}: the edit changes nothing"
        return changed


CHANGED_PROTECTED: Final = (
    pytest.param(Edit("uv.lock", "", "# a different hash of a dependency\n"), id="uv.lock"),
    pytest.param(
        Edit("pyproject.toml", 'version = "0.0.0"', 'version = "0.0.1"'), id="pyproject.toml field"
    ),
    pytest.param(
        Edit("pyproject.toml", "", "# a comment, no table changed\n"), id="pyproject.toml comment"
    ),
    pytest.param(Edit(".gitattributes", "", "* text=auto\n"), id=".gitattributes"),
    pytest.param(
        Edit(".github/workflows/ci.yml", "", "# a weaker workflow\n"), id=".github workflow"
    ),
    pytest.param(Edit(".github/CODEOWNERS", "", "* @someone\n"), id=".github file added"),
    pytest.param(
        Edit("src/yakiire/core/redact.py", "", "# a changed file\n"), id="protected source file"
    ),
)
DELETED_PROTECTED: Final = ("uv.lock", ".gitattributes", ".github/workflows/ci.yml")
CHANGED_UNPROTECTED: Final = (
    pytest.param(Edit("README.md", "", "\nmore on the readme\n"), id="a document"),
    pytest.param(Edit("src/yakiire/core/clock.py", "", "# a changed file\n"), id="a source file"),
)


@pytest.fixture(scope="module")
def clone(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One throwaway clone of HEAD in which `origin/main` is HEAD, for the module."""
    reason = unavailable(REPO_ROOT, "HEAD")
    if reason is not None:
        pytest.skip(reason)
    return landed_clone(REPO_ROOT, tmp_path_factory.mktemp("j3-real-guard"))


@contextmanager
def committed(clone: Path, files: Mapping[str, str], removed: Sequence[str] = ()) -> Iterator[None]:
    """Commit `files` and the removal of `removed` on a detached HEAD of `clone`, so that the diff
    base (HEAD of the clone as it was) differs by exactly that; afterwards HEAD is moved back."""
    start = git(clone, "rev-parse", "HEAD").strip()
    git(clone, "switch", "-q", "--detach", start)
    try:
        for name, text in files.items():
            (clone / name).parent.mkdir(parents=True, exist_ok=True)
            (clone / name).write_text(text, encoding="utf-8")
        for name in removed:
            git(clone, "rm", "-q", name)
        commit_all(clone, "the change under test")
        yield
    finally:
        git(clone, "switch", "-q", "--detach", start)


def run_guard(clone: Path) -> subprocess.CompletedProcess[str]:
    """The one test `GUARD` run by pytest in `clone`, with the passed and the failed test listed."""
    command = [sys.executable, "-B", "-m", "pytest", GUARD, "-q", "-rfp", "-p", "no:cacheprovider"]
    return subprocess.run(
        command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )


def said(done: subprocess.CompletedProcess[str]) -> str:
    return done.stdout + done.stderr


@pytest.mark.git
def test_the_guard_passes_in_a_clone_where_nothing_changed_since_the_base(clone: Path) -> None:
    done = run_guard(clone)
    assert done.returncode == 0, said(done)[-2000:]
    assert PASSED_GUARD.search(done.stdout), said(done)[-2000:]


@pytest.mark.git
@pytest.mark.parametrize("edit", CHANGED_PROTECTED)
def test_the_guard_fails_on_a_commit_that_changed_a_protected_path(edit: Edit, clone: Path) -> None:
    with committed(clone, {edit.path: edit.text_in(clone)}):
        done = run_guard(clone)
    output = said(done)
    assert done.returncode == ENDED_RED, output[-2000:]
    assert FAILED_GUARD.search(done.stdout), output[-2000:]
    assert A3_MESSAGE in output, output[-2000:]
    assert f"'{edit.path}'" in output, output[-2000:]


@pytest.mark.git
@pytest.mark.parametrize("path", DELETED_PROTECTED)
def test_the_guard_fails_on_a_commit_that_deleted_a_protected_file(path: str, clone: Path) -> None:
    with committed(clone, {}, removed=(path,)):
        done = run_guard(clone)
    output = said(done)
    assert done.returncode == ENDED_RED, output[-2000:]
    assert FAILED_GUARD.search(done.stdout), output[-2000:]
    assert A3_MESSAGE in output, output[-2000:]
    assert f"'{path}'" in output, output[-2000:]


@pytest.mark.git
@pytest.mark.parametrize("edit", CHANGED_UNPROTECTED)
def test_the_guard_blames_nothing_that_is_not_protected(edit: Edit, clone: Path) -> None:
    with committed(clone, {edit.path: edit.text_in(clone)}):
        done = run_guard(clone)
    assert done.returncode == 0, said(done)[-2000:]
    assert PASSED_GUARD.search(done.stdout), said(done)[-2000:]


@pytest.mark.git
def test_the_clone_is_back_at_the_commit_it_started_from_after_every_case(clone: Path) -> None:
    """Last in the file: a case that left its commit behind would show in the cases above it too,
    and here as a HEAD that is not the diff base, or as files that differ from it."""
    assert git(clone, "rev-parse", "HEAD") == git(clone, "rev-parse", "refs/remotes/origin/main")
    assert git(clone, "status", "--porcelain") == ""


# --- how `protected_changes` reads git, on a small throwaway repository -------------------------

WORKFLOW: Final = ".github/workflows/ci.yml"
RENAMED_WORKFLOW: Final = ".github/workflows/ci_renamed.yml"
THE_WORK_BRANCH: Final = "work"
MAIN: Final = "main"


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def seed(tmp_path: Path) -> Path:
    """A repository with a workflow and a lock file on `main`, tagged `wave-a-base`, and `work`
    checked out."""
    repo = init_repo(tmp_path / "repo")
    write(repo, WORKFLOW, "name: ci\n")
    write(repo, "uv.lock", "lock 1\n")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    git(repo, "switch", "-q", "-c", THE_WORK_BRANCH)
    return repo


def main_moves_on_and_changes_the_lock(repo: Path) -> None:
    git(repo, "switch", "-q", MAIN)
    write(repo, "uv.lock", "lock 2\n")
    commit_all(repo, "main moves on and changes uv.lock")
    git(repo, "switch", "-q", THE_WORK_BRANCH)


@pytest.mark.git
def test_a_protected_file_that_main_changed_after_the_branch_left_it_is_not_the_branchs_change(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/work.py", "w = 1\n")
    commit_all(repo, "the branch works")
    main_moves_on_and_changes_the_lock(repo)
    assert protected_changes(repo, MAIN) == ()


@pytest.mark.git
def test_a_protected_file_that_the_branch_changed_is_found_against_a_base_that_moved_on(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, WORKFLOW, "name: weaker\n")
    commit_all(repo, "the branch changes the workflow")
    main_moves_on_and_changes_the_lock(repo)
    assert protected_changes(repo, MAIN) == (WORKFLOW,)


@pytest.mark.git
def test_a_protected_file_that_was_renamed_is_listed_under_both_names(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", WORKFLOW, RENAMED_WORKFLOW)
    commit_all(repo, "rename the workflow")
    assert protected_changes(repo, TAG) == (WORKFLOW, RENAMED_WORKFLOW)
