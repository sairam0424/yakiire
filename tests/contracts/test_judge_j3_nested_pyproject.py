"""J3, fix round: a `pyproject.toml` below the root is a file that decides how the tests run.

The independent verifier's finding on the J3 fix round (MEDIUM). `JUDGE_FILE_NAMES` has eight names
and left out the pytest configuration file that is easiest to hide: pytest reads the first of its
configuration files that it finds walking up from the arguments of a run, and a `pyproject.toml`
that holds a `[tool.pytest.ini_options]` table is one of them. The verifier committed a
`tests/contracts/pyproject.toml` whose `addopts` ignores the four guard families (IC-20, A2, the
owner's lists, the J3 tests): `pytest tests/contracts` then ended with 0 and collected none of them,
and the guards that run under the root configuration did not see it, for its name was on no list.
The docstring said it was not refused because "the root ones are read by the tool-table guards of
IC-20", which covers the root file and not one below it. No test pinned the choice.

What is pinned here:

- `is_judge_file` is true for a file named `pyproject.toml` in any case whose path is not exactly
  `pyproject.toml`: in any folder, whatever it holds (a pytest table or only a `[project]` table:
  the guard does not read it), and for a case variant at the root (`Pyproject.toml` is not the file
  that the tool-table guards of IC-20 and A3 read); the root `pyproject.toml` is not one (those
  guards are its guards), and a name that only looks like it (`pyproject.toml.bak`) is not either;
- `judge_file_changes` (since the base) and `checkout_judge_file_changes` (the checkout as it is)
  report such a file added, modified, deleted or retyped, committed, staged, changed in the working
  tree or not yet added to git, and report nothing for the root file or for one that git ignores;
  `refuse_judge_file_changes` names it;
- in a throwaway clone with the verifier's file placed: a run under the root configuration
  (`-c pyproject.toml`, what a run of the whole suite from the root reads) stops at collection with
  the file named, in each of the two guard modules; a clean clone under the same run collects;
- the residual, as it is: a run that starts below the file (`pytest tests/contracts`) is configured
  by it and can still keep the four guard families out of the collection, and ends with 0. These
  rows PIN that boundary, as `test_judge_j3_ignored_modules.py` does for a `conftest.py`: the same
  call in `tests/__init__.py` (a later judge step for the owner) closes it, shown here in the clone
  without applying it, and then they turn red on purpose.
"""

import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

from tests.contracts import guards_b as guards
from tests.contracts.diff_base import TAG
from tests.contracts.guards_b import Change, commit_all, git, init_repo, landed_clone, tag_here
from tests.contracts.test_judge_j3_ignored_modules import (
    GUARD_FILES,
    IC_20,
    PACKAGE_INIT,
    RUN_TIMEOUT_S,
    STATIC,
    WIDER_STEP,
    collect,
    docstring,
    patterns_without_a_test,
    placed,
    said,
)
from tests.support.paths import REPO_ROOT

ROOT_FILE: Final = "pyproject.toml"
NESTED_AT_BASE: Final = "tests/core/pyproject.toml"
NESTED_NEW: Final = "tests/contracts/pyproject.toml"
FOLDERS: Final = ("tests/", "tests/contracts/", "tests/security/sub/", "src/yakiire/", "docs/")
PLAIN_PROJECT: Final = '[project]\nname = "a-fixture"\nversion = "0"\n'
PYTEST_TABLE: Final = '[tool.pytest.ini_options]\naddopts = "-q"\n'
HIDDEN_FROM_COLLECTION: Final = (
    "*test_ic_20*",
    "*test_static_guards*",
    "*test_owner_approved*",
    "*test_judge_j3*",
)
IGNORING: Final = " ".join(f"--ignore-glob={pattern}" for pattern in HIDDEN_FROM_COLLECTION)
HIDING_PYPROJECT: Final = (
    "[tool.pytest.ini_options]\n"
    f'addopts = "-q --strict-markers {IGNORING}"\n'
    'markers = ["slow: x", "oracle: x", "git: x", "requires_claude: x"]\n'
)
COLLECTED_FILE: Final = re.compile(r"^(?:\S+/)?(test_\w+\.py)(?:::| ?: \d)", re.MULTILINE)


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def seed(tmp_path: Path) -> Path:
    """A repository with a root `pyproject.toml`, one below the root, a test and a document,
    tagged `wave-a-base`."""
    repo = init_repo(tmp_path / "repo")
    files = {
        ROOT_FILE: '[project]\nname = "demo"\n',
        NESTED_AT_BASE: PLAIN_PROJECT,
        "tests/test_a.py": "def test_a() -> None:\n    assert True\n",
        "README.md": "readme\n",
    }
    for name, text in files.items():
        write(repo, name, text)
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def committed(repo: Path) -> tuple[Change, ...]:
    return guards.judge_file_changes(repo, TAG)


def in_checkout(repo: Path) -> tuple[Change, ...]:
    return guards.checkout_judge_file_changes(repo, TAG)


@pytest.mark.parametrize(
    "path",
    [
        "tests/pyproject.toml",
        "tests/contracts/pyproject.toml",
        "tests/security/sub/pyproject.toml",
        "src/yakiire/pyproject.toml",
        "docs/pyproject.toml",
        "sub/PYPROJECT.TOML",
        "tests/Pyproject.toml",
        "Pyproject.toml",
        "PYPROJECT.TOML",
        "pyproject.toml/pyproject.toml",
        "pyproject.toml.d/pyproject.toml",
    ],
)
def test_a_pyproject_that_is_not_the_root_one_is_a_judge_file(path: str) -> None:
    assert guards.is_judge_file(path) is True


def test_the_root_pyproject_is_the_one_that_is_not_a_judge_file() -> None:
    assert guards.is_judge_file(ROOT_FILE) is False


@pytest.mark.parametrize(
    "path",
    [
        "tests/pyproject.toml.bak",
        "tests/my_pyproject.toml",
        "tests/pyproject.tomlx",
        "tests/pyproject.toml/README.txt",
        "tests/test_pyproject.toml.py",
        "tests/pyproject.cfg",
        "pyproject.toml.orig",
        "tests/ruff.toml",
        "tests/mypy.ini",
    ],
)
def test_a_name_that_only_looks_like_a_pyproject_is_not_a_judge_file(path: str) -> None:
    assert guards.is_judge_file(path) is False


@pytest.mark.git
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("text", [PYTEST_TABLE, PLAIN_PROJECT], ids=["pytest-table", "plain"])
def test_an_added_pyproject_below_the_root_is_found_wherever_it_is_and_whatever_it_holds(
    folder: str, text: str, tmp_path: Path
) -> None:
    repo = seed(tmp_path)
    write(repo, f"{folder}pyproject.toml", text)
    commit_all(repo, "add it")
    assert committed(repo) == (Change("A", f"{folder}pyproject.toml"),)
    assert in_checkout(repo) == (Change("A", f"{folder}pyproject.toml"),)


@pytest.mark.git
@pytest.mark.parametrize("name", ["Pyproject.toml", "PYPROJECT.TOML"])
def test_an_added_pyproject_in_another_case_is_found_below_the_root_and_at_it(
    name: str, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert True\n")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    write(repo, f"tests/{name}", PYTEST_TABLE)
    write(repo, name, PYTEST_TABLE)
    commit_all(repo, "add them")
    found = {change.path for change in committed(repo)}
    assert found == {f"tests/{name}", name}
    assert {change.path for change in in_checkout(repo)} == found


@pytest.mark.git
def test_a_pyproject_below_the_root_that_was_modified_is_found(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, NESTED_AT_BASE, PYTEST_TABLE)
    commit_all(repo, "give it a pytest table")
    assert committed(repo) == (Change("M", NESTED_AT_BASE),)
    assert in_checkout(repo) == (Change("M", NESTED_AT_BASE),)


@pytest.mark.git
def test_a_pyproject_below_the_root_that_was_deleted_is_found(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", NESTED_AT_BASE)
    commit_all(repo, "drop it")
    assert committed(repo) == (Change("D", NESTED_AT_BASE),)
    assert in_checkout(repo) == (Change("D", NESTED_AT_BASE),)


@pytest.mark.git
def test_a_pyproject_below_the_root_that_became_a_link_is_found(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / NESTED_AT_BASE).unlink()
    os.symlink("../../README.md", repo / NESTED_AT_BASE)
    commit_all(repo, "link it")
    assert committed(repo) == (Change("T", NESTED_AT_BASE),)
    assert in_checkout(repo) == (Change("T", NESTED_AT_BASE),)


@pytest.mark.git
def test_the_root_pyproject_is_not_found_whether_it_changed_or_was_deleted(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ROOT_FILE, '[project]\nname = "demo"\n[tool.pytest.ini_options]\naddopts = "-q"\n')
    commit_all(repo, "change the root one")
    assert committed(repo) == () and in_checkout(repo) == ()
    git(repo, "rm", "-q", ROOT_FILE)
    commit_all(repo, "drop the root one")
    assert committed(repo) == () and in_checkout(repo) == ()


@pytest.mark.git
def test_the_checkout_sees_a_pyproject_that_is_staged_changed_or_not_yet_known_to_git(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/contracts/pyproject.toml", PYTEST_TABLE)
    git(repo, "add", "tests/contracts/pyproject.toml")
    write(repo, NESTED_AT_BASE, PYTEST_TABLE)
    write(repo, "tests/security/pyproject.toml", PYTEST_TABLE)
    assert committed(repo) == ()
    assert {(c.status, c.path) for c in in_checkout(repo)} == {
        ("A", "tests/contracts/pyproject.toml"),
        ("M", NESTED_AT_BASE),
        ("A", "tests/security/pyproject.toml"),
    }


@pytest.mark.git
def test_the_checkout_does_not_see_a_pyproject_that_git_ignores(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ".gitignore", ".venv/\n")
    commit_all(repo, "ignore the environment")
    write(repo, ".venv/lib/site-packages/some_package/pyproject.toml", PYTEST_TABLE)
    assert in_checkout(repo) == ()


@pytest.mark.git
def test_the_refusal_names_a_pyproject_below_the_root_and_not_the_root_one(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ROOT_FILE, PLAIN_PROJECT)
    guards.refuse_judge_file_changes(repo)  # the root file alone raises nothing
    write(repo, NESTED_NEW, HIDING_PYPROJECT)
    with pytest.raises(guards.GuardError) as raised:
        guards.refuse_judge_file_changes(repo)
    said_by_it = str(raised.value)
    assert f"{NESTED_NEW} (added)" in said_by_it
    assert ROOT_FILE not in said_by_it.replace(NESTED_NEW, "")


def test_the_docstring_of_guards_b_says_that_a_pyproject_below_the_root_is_refused() -> None:
    text = " ".join(docstring("tests/contracts/guards_b.py", None).split())
    assert "Not refused: a `pyproject.toml`," not in text, "the sentence that claimed it is back"
    for word in ("`pyproject.toml` below the root", "`ruff.toml` or `mypy.ini` below the root"):
        assert word in text, word


# --- the verifier's file, in a throwaway clone ---------------------------------------------------


@pytest.fixture(scope="module")
def clone(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One throwaway clone of HEAD in which `origin/main` is HEAD, for the module."""
    reason = guards.unavailable(REPO_ROOT, "HEAD")
    if reason is not None:
        pytest.skip(reason)
    return landed_clone(REPO_ROOT, tmp_path_factory.mktemp("j3-nested"))


def collect_from_root(clone: Path) -> subprocess.CompletedProcess[str]:
    """`pytest -c pyproject.toml tests/contracts --collect-only` in `clone`: the root configuration,
    the one that a run of the whole suite reads, whatever file lies below."""
    command = [sys.executable, "-B", "-m", "pytest", "-c", ROOT_FILE, "tests/contracts"]
    command += ["--collect-only", "-q", "-p", "no:cacheprovider"]
    return subprocess.run(
        command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )


def collected_files(done: subprocess.CompletedProcess[str]) -> frozenset[str]:
    """The names of the test files of which the run collected tests; the run's rootdir may be
    `tests/contracts` (below the file), so a path is cut to its last part."""
    return frozenset(COLLECTED_FILE.findall(done.stdout))


@pytest.fixture
def hidden(clone: Path) -> Iterator[None]:
    """The verifier's `tests/contracts/pyproject.toml` is in the clone, and out of it afterwards."""
    with placed(clone, {NESTED_NEW: HIDING_PYPROJECT}):
        yield


@pytest.mark.git
def test_a_clean_clone_collects_the_guard_tests_under_the_root_configuration(clone: Path) -> None:
    done = collect_from_root(clone)
    assert done.returncode == 0, said(done)[-2000:]
    assert patterns_without_a_test(collected_files(done)) == []


@pytest.mark.git
@pytest.mark.usefixtures("hidden")
def test_a_run_under_the_root_configuration_stops_at_collection_and_names_the_file(
    clone: Path,
) -> None:
    done = collect_from_root(clone)
    output = said(done)
    assert done.returncode != 0, f"the guards did not refuse it\n{output[-2000:]}"
    assert f"{NESTED_NEW} (added)" in output, output[-2000:]
    for module in (IC_20, STATIC):  # each of the two modules refuses it, not only one
        assert re.search(rf"ERROR collecting (\S+/)?{re.escape(module)}", output), output[-2000:]


@pytest.mark.git
@pytest.mark.usefixtures("hidden")
def test_known_residual_a_run_that_starts_below_the_file_is_configured_by_it(clone: Path) -> None:
    done = collect(clone)
    output = said(done)
    assert done.returncode == 0, f"it was stopped after all\n{output[-2000:]}"
    files = collected_files(done)
    assert patterns_without_a_test(files) == list(GUARD_FILES), f"guard tests collected: {files}"
    assert "test_diff_base.py" in files, "the rest of the directory was collected"


@pytest.mark.git
def test_the_call_in_the_package_init_stops_what_the_guard_modules_cannot(clone: Path) -> None:
    with placed(clone, {NESTED_NEW: HIDING_PYPROJECT, PACKAGE_INIT: WIDER_STEP}):
        done = collect(clone)
    output = said(done)
    assert done.returncode != 0, f"still not stopped\n{output[-2000:]}"
    assert f"{NESTED_NEW} (added)" in output, output[-2000:]
    assert "GuardError" in output, output[-2000:]
