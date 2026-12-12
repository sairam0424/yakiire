"""J3, fix round: the refusal reads what was COMMITTED since the base, and only the branch's own.

Two readings of `tests/contracts/guards_b.py` that the mutation sweep of the fix round found that no
test of the J3 step told apart (a single changed line did not fail any of them):

- `refuse_judge_file_changes` compares the checkout with the merge base of the branch (`base.sha`),
  so a `conftest.py` that the branch COMMITTED is refused, not only one that is still in the working
  tree. Where the branch was cut from `main` and `main` has not moved, the merge base is HEAD itself
  and the two readings agree, so the repository here puts its work on a branch of its own and leaves
  `main` at the base. This is the case that matters: a committed `conftest.py` that skips every
  test skips the tests that look at the checkout, and the call at import is what is left to stop it;
- `changes` (which `judge_file_changes` and A2 read) is `git diff BASE...HEAD`, the changes since
  the branch left BASE, not `BASE..HEAD`: a `conftest.py` that `main` gained after the branch left
  it is not the branch's change (with two dots it would show as a deleted file). The callers pass
  a merge base, where the two forms agree, so this pins the function as its docstring says it works.

Both pin existing behaviour (nothing in `guards_b.py` changed); each is shown to fail by the
mutation that reads `HEAD` for the base or `..` for `...`.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.diff_base import TAG
from tests.contracts.guards_b import (
    Change,
    GuardError,
    changes,
    commit_all,
    git,
    init_repo,
    judge_file_changes,
    refuse_judge_file_changes,
    tag_here,
)

A_CONFTEST: Final = "tests/conftest.py"
THE_WORK_BRANCH: Final = "work"
MAIN: Final = "main"


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def seed(tmp_path: Path) -> Path:
    """A repository with one test on `main`, tagged `wave-a-base`, and `work` checked out."""
    repo = init_repo(tmp_path / "repo")
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert True\n")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    git(repo, "switch", "-q", "-c", THE_WORK_BRANCH)
    return repo


@pytest.mark.git
def test_a_conftest_that_the_branch_committed_is_refused(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, A_CONFTEST, "import pytest\n")
    commit_all(repo, "the branch adds a conftest and commits it")
    with pytest.raises(GuardError) as raised:
        refuse_judge_file_changes(repo)
    assert f"{A_CONFTEST} (added)" in str(raised.value)


@pytest.mark.git
def test_a_conftest_that_the_base_gained_after_the_branch_left_it_is_not_the_branchs_change(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/work.py", "w = 1\n")
    commit_all(repo, "the branch works")
    git(repo, "switch", "-q", MAIN)
    write(repo, A_CONFTEST, "import pytest\n")
    commit_all(repo, "main moves on and gains a conftest")
    git(repo, "switch", "-q", THE_WORK_BRANCH)
    assert judge_file_changes(repo, MAIN) == ()
    assert changes(repo, MAIN, "ADMT") == (Change("A", "src/yakiire/work.py"),)
