"""J3, item 2: a file that decides how the tests are found, hooked and run is refused.

The judge step of 12 December 2026 (the owner answered `One judge step, all three (Recommended)`).
Finding TESTS-1 of the final review: the guards looked only at files that were deleted, modified or
retyped, so a NEW `tests/conftest.py` that skips or ignores the whole suite passed every one of them
(IC-20 says: "a file that is only added is not a weakening"). A `conftest.py` is read before the
tests below it are collected, so it is a judge file; so are the files that pytest reads for its
configuration before it reads `pyproject.toml`.

What is pinned here, on throwaway repositories (the real checkout is read by the two real-checkout
tests of `test_ic_20_judge_not_weakened.py` and `test_static_guards.py`):

- `JUDGE_FILE_NAMES` is exactly eight names: `conftest.py`, the six files that pytest 9 reads for
  its configuration besides `pyproject.toml` (`pytest.toml`, `.pytest.toml`, `pytest.ini`,
  `.pytest.ini`, `tox.ini`, `setup.cfg`) and the coverage file `.coveragerc`; a name is matched on
  the last part of the path, in any folder, in any case (pytest finds `Conftest.py` on a disk that
  does not tell the cases apart), and not on a part of a name;
- `judge_file_changes` (the changes since the base, as A2 reads them) and
  `checkout_judge_file_changes` (the checkout as it is, as IC-20 reads it) find each of those names
  added, modified, deleted or changed in type, at the root and below any folder, and nothing else;
  the second also sees a file that is staged, modified in the working tree or not yet added to git
  (and not ignored); what `main` changed and the branch merged is not blamed on the branch;
- `describe_changes` names each file and what happened to it, for the message of a failure;
- `refuse_judge_file_changes` raises a `GuardError` that names them, and says nothing where there is
  no base; the test modules of IC-20 and A2 call it when they are IMPORTED, so that a `conftest.py`
  that marks every test as skipped (which skips the tests of the guards too: pytest ends with 0)
  stops the run at collection instead: shown in a throwaway clone for a `tests/conftest.py`, a
  root `conftest.py`, a nested one and two pytest configuration files, with a clean clone as the
  control. What a `conftest.py` gets past that keeps the guard modules from being imported at all
  (`collect_ignore_glob`, `collect_ignore`, `pytest_ignore_collect`) is in
  `test_judge_j3_ignored_modules.py`.
"""

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.contracts import guards_b as guards
from tests.contracts.diff_base import ORIGIN_MAIN, TAG, resolve_diff_base
from tests.contracts.guards_b import Change, commit_all, git, init_repo, landed_clone, tag_here
from tests.support.paths import REPO_ROOT

EXPECTED_NAMES: Final = (
    "conftest.py",
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "setup.cfg",
    ".coveragerc",
)
FOLDERS: Final = ("", "tests/", "tests/security/sub/")
THE_CONFTEST_OF_THE_BASE: Final = "tests/core/lint/conftest.py"
GUARD_MODULES: Final = (
    "tests/contracts/test_ic_20_judge_not_weakened.py",
    "tests/contracts/test_static_guards.py",
)
RUN_TIMEOUT_S: Final = 300
SKIP_EVERYTHING: Final = (
    "import pytest\n\n\ndef pytest_collection_modifyitems(items):\n"
    "    for item in items:\n        item.add_marker(pytest.mark.skip(reason='x'))\n"
)


def seed(tmp_path: Path) -> Path:
    """A repository with a test, a document, a source file and the one conftest that the real base
    has, tagged `wave-a-base`."""
    repo = tmp_path / "repo"
    init_repo(repo)
    files = {
        "tests/test_a.py": "def test_a() -> None:\n    assert True\n",
        THE_CONFTEST_OF_THE_BASE: "import pytest\n",
        "README.md": "readme\n",
        "src/yakiire/other.py": "y = 1\n",
    }
    for name, text in files.items():
        write(repo, name, text)
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def committed(repo: Path) -> tuple[Change, ...]:
    return guards.judge_file_changes(repo, TAG)


def in_checkout(repo: Path) -> tuple[Change, ...]:
    return guards.checkout_judge_file_changes(repo, TAG)


def test_the_names_that_decide_how_the_tests_run_are_the_eight_of_the_owner() -> None:
    assert frozenset(EXPECTED_NAMES) == guards.JUDGE_FILE_NAMES
    assert isinstance(guards.JUDGE_FILE_NAMES, frozenset)
    assert all(name == name.lower() for name in guards.JUDGE_FILE_NAMES), "compared in lower case"


@pytest.mark.git
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("name", EXPECTED_NAMES)
def test_an_added_file_of_each_name_is_found_at_the_root_and_in_any_folder(
    name: str, folder: str, tmp_path: Path
) -> None:
    repo = seed(tmp_path)
    write(repo, f"{folder}{name}", "x = 1\n")
    commit_all(repo, "add it")
    assert committed(repo) == (Change("A", f"{folder}{name}"),)
    assert in_checkout(repo) == (Change("A", f"{folder}{name}"),)


@pytest.mark.git
def test_a_new_conftest_that_skips_every_test_is_found_wherever_it_is(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    where = ("conftest.py", "tests/conftest.py", "tests/contracts/conftest.py")
    for name in (*where, "tests/security/sub/conftest.py"):
        write(repo, name, SKIP_EVERYTHING)
    commit_all(repo, "skip the suite")
    found = {change.path for change in committed(repo)}
    assert found == {*where, "tests/security/sub/conftest.py"}
    assert {change.status for change in committed(repo)} == {"A"}


@pytest.mark.git
@pytest.mark.parametrize("name", ["Conftest.py", "CONFTEST.PY", "conftest.PY", "Pytest.INI"])
def test_a_file_of_these_names_in_any_case_is_found(name: str, tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, f"tests/{name}", SKIP_EVERYTHING)
    commit_all(repo, "add it")
    assert committed(repo) == (Change("A", f"tests/{name}"),)
    assert in_checkout(repo) == (Change("A", f"tests/{name}"),)


@pytest.mark.git
def test_the_conftest_of_the_base_may_not_be_modified(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, THE_CONFTEST_OF_THE_BASE, SKIP_EVERYTHING)
    commit_all(repo, "weaken it")
    assert committed(repo) == (Change("M", THE_CONFTEST_OF_THE_BASE),)
    assert in_checkout(repo) == (Change("M", THE_CONFTEST_OF_THE_BASE),)


@pytest.mark.git
def test_the_conftest_of_the_base_may_not_be_deleted(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", THE_CONFTEST_OF_THE_BASE)
    commit_all(repo, "drop it")
    assert committed(repo) == (Change("D", THE_CONFTEST_OF_THE_BASE),)
    assert in_checkout(repo) == (Change("D", THE_CONFTEST_OF_THE_BASE),)


@pytest.mark.git
def test_the_conftest_of_the_base_may_not_become_a_link(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / THE_CONFTEST_OF_THE_BASE).unlink()
    os.symlink("../../../README.md", repo / THE_CONFTEST_OF_THE_BASE)
    commit_all(repo, "link it")
    assert committed(repo) == (Change("T", THE_CONFTEST_OF_THE_BASE),)
    assert in_checkout(repo) == (Change("T", THE_CONFTEST_OF_THE_BASE),)


@pytest.mark.git
def test_a_conftest_that_was_moved_away_is_found_as_a_delete_and_one_moved_in_as_an_add(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", THE_CONFTEST_OF_THE_BASE, "tests/core/lint/helpers.py")
    git(repo, "mv", "tests/test_a.py", "tests/conftest.py")
    commit_all(repo, "move them, content unchanged")
    both = (Change("A", "tests/conftest.py"), Change("D", THE_CONFTEST_OF_THE_BASE))
    assert tuple(sorted(committed(repo), key=lambda change: change.path)) == both
    assert tuple(sorted(in_checkout(repo), key=lambda change: change.path)) == both


@pytest.mark.git
def test_a_conftest_that_is_moved_in_the_working_tree_only_is_found_too(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", "tests/test_a.py", "tests/conftest.py")
    assert in_checkout(repo) == (Change("A", "tests/conftest.py"),)


@pytest.mark.git
def test_a_checkout_that_changed_nothing_has_nothing_to_report(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    commit_all(repo, "empty", allow_empty=True)
    assert committed(repo) == ()
    assert in_checkout(repo) == ()


@pytest.mark.git
@pytest.mark.parametrize(
    "name",
    [
        "conftest_helpers.py",
        "my_conftest.py",
        "conftest.pyi",
        "conftest.py.orig",
        "conftest.md",
        "pytest.ini.bak",
        "tox.ini.txt",
        "setup.py",
        "pyproject.cfg",
        "coveragerc",
        "notes/conftest.py/README.txt",
    ],
)
def test_a_file_that_only_looks_like_one_is_not_found(name: str, tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, f"tests/{name}", "x = 1\n")
    commit_all(repo, "add it")
    assert committed(repo) == ()
    assert in_checkout(repo) == ()


@pytest.mark.git
def test_a_changed_test_a_changed_document_and_a_changed_source_file_are_not_found(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    write(repo, "README.md", "more readme\n")
    write(repo, "src/yakiire/other.py", "y = 2\n")
    commit_all(repo, "edit")
    assert committed(repo) == ()
    assert in_checkout(repo) == ()


@pytest.mark.git
def test_the_checkout_sees_a_file_that_is_staged_and_the_committed_reading_does_not(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/conftest.py", SKIP_EVERYTHING)
    git(repo, "add", "tests/conftest.py")
    assert committed(repo) == ()
    assert in_checkout(repo) == (Change("A", "tests/conftest.py"),)


@pytest.mark.git
def test_the_checkout_sees_a_file_that_git_does_not_know_yet(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/security/conftest.py", SKIP_EVERYTHING)
    assert committed(repo) == ()
    assert in_checkout(repo) == (Change("A", "tests/security/conftest.py"),)


@pytest.mark.git
def test_the_checkout_sees_the_conftest_of_the_base_modified_in_the_working_tree(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, THE_CONFTEST_OF_THE_BASE, SKIP_EVERYTHING)
    assert committed(repo) == ()
    assert in_checkout(repo) == (Change("M", THE_CONFTEST_OF_THE_BASE),)


@pytest.mark.git
def test_the_checkout_does_not_see_a_file_that_git_ignores(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ".gitignore", ".venv/\n")
    commit_all(repo, "ignore the environment")
    write(repo, ".venv/lib/site-packages/some_package/conftest.py", "x = 1\n")
    write(repo, ".venv/tox.ini", "[tox]\n")
    assert in_checkout(repo) == ()


@pytest.mark.git
def test_a_conftest_that_main_added_and_the_branch_merged_is_not_blamed_on_the_branch(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    git(repo, "switch", "-q", "-c", "work")
    write(repo, "src/yakiire/work.py", "w = 1\n")
    commit_all(repo, "the branch works")
    git(repo, "switch", "-q", "main")
    write(repo, "tests/conftest.py", "import pytest\n")
    commit_all(repo, "main adds a conftest")
    git(repo, "update-ref", "refs/remotes/origin/main", "main")
    git(repo, "switch", "-q", "work")
    git(repo, "merge", "-q", "--no-ff", "--no-edit", "main")
    base = resolve_diff_base(repo).base
    assert base is not None and base.source == ORIGIN_MAIN
    assert guards.judge_file_changes(repo, base.sha) == ()
    assert guards.checkout_judge_file_changes(repo, base.sha) == ()
    assert committed(repo) == (Change("A", "tests/conftest.py"),), "the tag would blame main"
    write(repo, "tests/contracts/conftest.py", SKIP_EVERYTHING)
    commit_all(repo, "the branch adds one of its own")
    assert guards.judge_file_changes(repo, base.sha) == (
        Change("A", "tests/contracts/conftest.py"),
    )


def test_a_failure_names_each_file_and_what_happened_to_it() -> None:
    found = (
        Change("A", "tests/conftest.py"),
        Change("M", "tests/core/lint/conftest.py"),
        Change("D", "pytest.ini"),
        Change("T", "tox.ini"),
        Change("U", "setup.cfg"),
    )
    assert guards.describe_changes(found) == (
        "tests/conftest.py (added), tests/core/lint/conftest.py (modified), "
        "pytest.ini (deleted), tox.ini (changed in type), setup.cfg (status U)"
    )
    assert guards.describe_changes(()) == ""


@pytest.mark.git
def test_the_refusal_names_each_file_that_was_added_since_the_base(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/conftest.py", SKIP_EVERYTHING)
    write(repo, "pytest.ini", "[pytest]\n")
    with pytest.raises(guards.GuardError) as raised:
        guards.refuse_judge_file_changes(repo)
    said = str(raised.value)
    assert said.startswith("a file that decides how the tests run was added or changed since")
    assert "tests/conftest.py (added)" in said and "pytest.ini (added)" in said
    base = resolve_diff_base(repo).base
    assert base is not None and base.label in said, "it says which base it compared with"


@pytest.mark.git
def test_the_refusal_says_nothing_where_nothing_was_added_or_changed(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    commit_all(repo, "edit a test")
    guards.refuse_judge_file_changes(repo)  # raises nothing


@pytest.mark.git
def test_the_refusal_says_nothing_where_there_is_no_base_to_compare_with(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "--initial-branch=trunk")
    write(repo, "tests/conftest.py", SKIP_EVERYTHING)
    commit_all(repo, "a conftest and no base")
    assert resolve_diff_base(repo).base is None
    guards.refuse_judge_file_changes(repo)  # raises nothing


def collect_in(clone: Path) -> subprocess.CompletedProcess[str]:
    """`pytest --collect-only` of the two guard modules in `clone`, which imports them."""
    command = [sys.executable, "-m", "pytest", *GUARD_MODULES, "--collect-only", "-q"]
    command += ["-p", "no:cacheprovider"]
    return subprocess.run(
        command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )


@pytest.mark.git
@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("tests/conftest.py", SKIP_EVERYTHING),
        ("conftest.py", SKIP_EVERYTHING),
        ("tests/security/sub/conftest.py", SKIP_EVERYTHING),
        ("tests/contracts/pytest.ini", "[pytest]\n"),
        ("pytest.toml", "[pytest]\n"),
    ],
)
def test_the_guards_stop_at_collection_when_a_file_that_decides_how_the_tests_run_was_added(
    name: str, text: str, tmp_path: Path
) -> None:
    clone = landed_clone(REPO_ROOT, tmp_path)
    clean = collect_in(clone)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    write(clone, name, text)
    done = collect_in(clone)
    assert done.returncode != 0, "the guards did not refuse it"
    output = done.stdout + done.stderr
    assert f"{name} (added)" in output, output[-2000:]
    for module in GUARD_MODULES:  # each of the two modules refuses it, not only one
        header = rf"ERROR collecting (\S+/)?{re.escape(Path(module).name)}"  # rootdir may move
        assert re.search(header, output), output[-2000:]
