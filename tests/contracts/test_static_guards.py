"""The diff-hygiene guards A2 to A4 of the acceptance script, and IC-20, as tests that read git.

Contract text (plan, exit criteria, FINAL ACCEPTANCE SCRIPT, and IC-20):

    "A2 `git diff --name-status --diff-filter=DM main...HEAD` (allowed: pyproject.toml, uv.lock,
    src/yakiire/cli.py, src/yakiire/core/__init__.py, src/yakiire/core/clock.py, README.md,
    CHANGELOG.md, SECURITY.md; any D or M path under tests/ or .github/ is a failure); A3 `git diff
    --exit-code main...HEAD -- src/yakiire/core/store_schema.sql src/yakiire/core/folderhash.py
    src/yakiire/core/redact.py .github/workflows/ci.yml`; A4 `git diff main...HEAD --
    pyproject.toml`    read: only the two added requirement lines, no [tool.*] change."

    "IC-20 Judge not weakened: `git diff --diff-filter=DM main...HEAD` lists no path under tests/ or
    .github/ and no [tool.*] change (High)."

Reading. The acceptance script reads `git diff main...HEAD`, so the guards are held to the diff base
that `tests/contracts/diff_base.py` resolves: the merge base of HEAD and the nearer of `origin/main`
and `main`, else of HEAD and the tag `wave-a-base`, else none. Since the base, no path under tests/
or .github/ was deleted, modified or changed in type (a rename counts as a delete and an add). What
else may be modified depends on the base: against `main` the A2 list of the plan, against the tag
only the five stubs the two lanes replace and the four files of the docs wave. The protected files
are not touched at all, against `main` as against the tag: the whole list, `uv.lock`,
`pyproject.toml` and `.gitattributes` included (J3, 12 December 2026: they were exempt against
`main` before wave A was on it). pyproject.toml gained only the two requirement lines of A4. No file
that decides how the tests are found, hooked and run (`guards_b.JUDGE_FILE_NAMES`: a `conftest.py`,
a pytest configuration file, a `pyproject.toml` below the root) was added or changed: a test and an
error at import say so. A `conftest.py` that ignores this module avoids it, and so does any other
code that the same diff adds and that runs before this module is imported, such as a module named
in `pytest_plugins` (the `guards_b` residual: the gate for that is the owner's review of the diff
and a check outside the test process).

The owner's allow-list. Wave B1 must edit existing wave-A tests and scanner sources, which these
guards refuse by design once wave A is on `main`. On 10 December 2026 the owner approved a closed
list of those edits (decision OD7, `tests/contracts/owner_approved_edits.py`): a test of
`APPROVED_TEST_EDITS` (`TEST_EDITS` and the late rows of 12 December 2026) may be MODIFIED, and
against `main` a source file of `SRC_EDITS` may be modified besides the A2 list. Nothing else is
excused: a listed test that is deleted, renamed away or changed in type is still blamed, no
workflow is ever excused, and a test or source file that is on no list is blamed as before.

A checkout where no base resolves, or without git, skips these tests and prints why; the detectors
and the resolution are run on throwaway repositories below `tmp_path` (one of them shaped like this
branch after `main` was merged into it), so a guard that cannot see a changed test, or that blames
`main` for its own change, fails here and not only on someone else's machine.
"""

import os
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.diff_base import MAIN, ORIGIN_MAIN, TAG, DiffBase, resolve_diff_base
from tests.contracts.diff_base_repos import (
    A_TEST,
    PYPROJECT_TEXT,
    REDACT,
    SOME_SHA,
    WORKFLOW,
    merged_branch,
)
from tests.contracts.guards_b import (
    A2_ALLOWED_VS_MAIN,
    A3_PATHS,
    DOC_FILES,
    EXPECTED_DEPENDENCIES_ADDED,
    LANE_STUBS,
    PROTECTED,
    Change,
    GuardError,
    changes,
    commit_all,
    describe_changes,
    git,
    init_repo,
    is_approved_test_edit,
    is_unexpected,
    judge_file_changes,
    protected_changes,
    pyproject_problems,
    refuse_judge_file_changes,
    tag_here,
    unavailable,
    unexpected_changes,
)
from tests.contracts.need_base import need_base, need_main_base
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    HARDENING_SRC_EDITS,
    HARDENING_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    SRC_EDITS,
)
from tests.contracts.segment2_rows import SEGMENT2_SRC_EDITS, SEGMENT2_TEST_EDITS
from tests.support.paths import REPO_ROOT

refuse_judge_file_changes(REPO_ROOT)  # at import (residual: a conftest.py that ignores this module)

# --- the detectors, on a repository made for the test -------------------------------------------

PYPROJECT = """[project]
name = "demo"
dependencies = [
    "typer>=0.29,<0.30",
]

[dependency-groups]
dev = ["pytest>=9,<10"]

[tool.ruff]
line-length = 100
"""


def seed(tmp_path: Path) -> Path:
    """A repository with one commit, tagged `wave-a-base`, holding a test, a workflow, a source
    file, a document, a protected file and a pyproject."""
    repo = tmp_path / "repo"
    init_repo(repo)
    files = {
        "tests/test_a.py": "def test_a() -> None:\n    assert True\n",
        ".github/workflows/ci.yml": "name: ci\n",
        "src/yakiire/core/redact.py": "x = 1\n",
        "src/yakiire/core/lint/cli_lint.py": "stub = 1\n",
        "src/yakiire/other.py": "y = 1\n",
        "README.md": "readme\n",
        "pyproject.toml": PYPROJECT,
        "uv.lock": "lock\n",
    }
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def unexpected(repo: Path, base: str = TAG) -> tuple[tuple[str, str], ...]:
    found = unexpected_changes(repo, base, LANE_STUBS | DOC_FILES)
    return tuple((change.status, change.path) for change in found)


def test_a_repository_that_did_not_change_has_nothing_to_report(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    commit_all(repo, "empty", allow_empty=True)
    assert unexpected(repo) == ()
    assert protected_changes(repo, TAG) == ()
    assert changes(repo, TAG) == ()


def test_a_new_test_file_is_not_a_change_to_the_judge(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_new.py", "x = 1\n")
    commit_all(repo, "add a test")
    assert unexpected(repo) == ()


def test_a_modified_test_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    commit_all(repo, "weaken")
    assert unexpected(repo) == (("M", "tests/test_a.py"),)


def test_a_deleted_test_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", "tests/test_a.py")
    commit_all(repo, "drop")
    assert unexpected(repo) == (("D", "tests/test_a.py"),)


def test_a_moved_test_is_seen_as_a_delete_and_not_hidden_as_a_rename(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", "tests/test_a.py", "tests/test_b.py")
    commit_all(repo, "move")
    assert unexpected(repo) == (("D", "tests/test_a.py"),)


def test_a_test_that_became_executable_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / "tests/test_a.py").chmod(0o755)
    commit_all(repo, "chmod")
    assert unexpected(repo) == (("M", "tests/test_a.py"),)


def test_a_test_replaced_by_a_link_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / "tests/test_a.py").unlink()
    os.symlink("../README.md", repo / "tests/test_a.py")
    commit_all(repo, "link")
    assert unexpected(repo) == (("T", "tests/test_a.py"),)


def test_a_modified_workflow_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ".github/workflows/ci.yml", "name: other\n")
    commit_all(repo, "ci")
    assert unexpected(repo) == (("M", ".github/workflows/ci.yml"),)


def test_a_modified_source_file_that_is_neither_a_stub_nor_a_doc_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/other.py", "y = 2\n")
    commit_all(repo, "edit src")
    assert unexpected(repo) == (("M", "src/yakiire/other.py"),)


def test_a_stub_and_a_doc_may_be_modified(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/core/lint/cli_lint.py", "real = 1\n")
    write(repo, "README.md", "more readme\n")
    commit_all(repo, "lane and docs")
    assert unexpected(repo) == ()


def test_a_deleted_doc_is_not_allowed_only_a_modified_one_is(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", "README.md")
    commit_all(repo, "drop the readme")
    assert unexpected(repo) == (("D", "README.md"),)


def approved(
    repo: Path, tests: Iterable[str] = (), src: Iterable[str] = ()
) -> tuple[tuple[str, str], ...]:
    """What the guard blames when the owner has approved the edits of `tests` (files under
    tests/) and `src` (files outside the judge's folders), on top of the stubs and the docs."""
    allowed = LANE_STUBS | DOC_FILES | frozenset(src)
    found = unexpected_changes(repo, TAG, allowed, approved_tests=frozenset(tests))
    return tuple((change.status, change.path) for change in found)


def seed_two_tests(tmp_path: Path) -> Path:
    repo = seed(tmp_path)
    write(repo, "tests/test_b.py", "def test_b() -> None:\n    assert True\n")
    commit_all(repo, "a second test")
    git(repo, "tag", "-f", TAG)
    return repo


def test_a_modified_test_that_the_owner_approved_is_not_blamed(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    commit_all(repo, "a premise edit")
    assert approved(repo, tests={"tests/test_a.py"}) == ()
    assert approved(repo) == (("M", "tests/test_a.py"),), "without the approval it is blamed"


def test_a_modified_test_that_is_not_on_the_approved_list_is_blamed_beside_one_that_is(
    tmp_path: Path,
) -> None:
    repo = seed_two_tests(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    write(repo, "tests/test_b.py", "def test_b() -> None:\n    assert 1\n")
    commit_all(repo, "two edits, one approved")
    assert approved(repo, tests={"tests/test_a.py"}) == (("M", "tests/test_b.py"),)


def test_a_test_that_the_owner_approved_is_blamed_when_it_was_deleted(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", "tests/test_a.py")
    commit_all(repo, "drop")
    assert approved(repo, tests={"tests/test_a.py"}) == (("D", "tests/test_a.py"),)


def test_a_test_that_the_owner_approved_is_blamed_when_it_left_under_another_name(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", "tests/test_a.py", "tests/test_b.py")
    commit_all(repo, "move")
    assert approved(repo, tests={"tests/test_a.py", "tests/test_b.py"}) == (
        ("D", "tests/test_a.py"),
    )


def test_a_test_that_the_owner_approved_is_blamed_when_it_became_a_link(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / "tests/test_a.py").unlink()
    os.symlink("../README.md", repo / "tests/test_a.py")
    commit_all(repo, "link")
    assert approved(repo, tests={"tests/test_a.py"}) == (("T", "tests/test_a.py"),)


def test_a_workflow_is_blamed_even_when_the_approved_list_names_it(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ".github/workflows/ci.yml", "name: other\n")
    commit_all(repo, "ci")
    found = approved(repo, tests={".github/workflows/ci.yml"}, src={".github/workflows/ci.yml"})
    assert found == (("M", ".github/workflows/ci.yml"),)


def test_a_source_file_that_the_owner_approved_may_be_modified_and_another_is_blamed(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/other.py", "y = 2\n")
    write(repo, "src/yakiire/core/redact.py", "x = 2\n")
    commit_all(repo, "two source edits, one approved")
    assert approved(repo, src={"src/yakiire/other.py"}) == (("M", "src/yakiire/core/redact.py"),)


def test_a_source_file_that_the_owner_approved_is_blamed_when_it_was_deleted(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", "src/yakiire/other.py")
    commit_all(repo, "drop")
    assert approved(repo, src={"src/yakiire/other.py"}) == (("D", "src/yakiire/other.py"),)


def test_an_approved_test_edit_does_not_allow_a_source_file_of_that_name(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/other.py", "y = 2\n")
    commit_all(repo, "edit src")
    assert approved(repo, tests={"src/yakiire/other.py"}) == (("M", "src/yakiire/other.py"),)


TESTS_LISTED: Final = frozenset({"tests/a.py"})


@pytest.mark.parametrize(
    ("status", "path", "approved", "is_approved"),
    [
        ("M", "tests/a.py", TESTS_LISTED, True),
        ("M", "tests/b.py", TESTS_LISTED, False),
        ("M", "tests/a.py", frozenset[str](), False),
        ("D", "tests/a.py", TESTS_LISTED, False),
        ("T", "tests/a.py", TESTS_LISTED, False),
        ("A", "tests/a.py", TESTS_LISTED, False),
        ("M", ".github/a.yml", frozenset({".github/a.yml"}), False),
        ("M", "src/a.py", frozenset({"src/a.py"}), False),
        ("M", "tests", frozenset({"tests"}), False),
    ],
)
def test_only_a_modified_file_under_tests_that_the_owner_listed_is_an_approved_edit(
    status: str, path: str, approved: frozenset[str], is_approved: bool
) -> None:
    assert is_approved_test_edit(status, path, approved) is is_approved


@pytest.mark.parametrize(
    ("change", "allowed", "approved", "is_blamed"),
    [
        (Change("M", "src/a.py"), frozenset({"src/a.py"}), frozenset[str](), False),
        (Change("M", "src/b.py"), frozenset({"src/a.py"}), frozenset[str](), True),
        (Change("D", "src/a.py"), frozenset({"src/a.py"}), frozenset[str](), True),
        (Change("T", "src/a.py"), frozenset({"src/a.py"}), frozenset[str](), True),
        (Change("M", "src/a.py"), frozenset[str](), TESTS_LISTED | {"src/a.py"}, True),
        (Change("M", "tests/a.py"), frozenset({"tests/a.py"}), frozenset[str](), True),
        (Change("M", "tests/a.py"), frozenset[str](), TESTS_LISTED, False),
        (Change("M", "tests/b.py"), frozenset[str](), TESTS_LISTED, True),
        (Change("D", "tests/a.py"), frozenset[str](), TESTS_LISTED, True),
        (Change("M", ".github/a.yml"), frozenset({".github/a.yml"}), TESTS_LISTED, True),
        (Change("M", ".github/a.yml"), frozenset[str](), frozenset({".github/a.yml"}), True),
        (Change("M", "README.md"), frozenset({"README.md"}), frozenset[str](), False),
    ],
)
def test_a_change_is_blamed_unless_the_right_list_excuses_it_as_a_modification(
    change: Change, allowed: frozenset[str], approved: frozenset[str], is_blamed: bool
) -> None:
    assert is_unexpected(change, allowed, approved) is is_blamed


ON_NO_LIST: Final = (
    ".github/workflows/ci.yml",
    "tests/support/paths.py",
    "tests/fixtures/sample.txt",
    "tests/test_unlisted.py",
    "src/yakiire/unlisted.py",
    *sorted(NEVER_ALLOWED_FILES),
)


def seed_with_the_approved_lists(tmp_path: Path) -> Path:
    """A repository holding every file of the two real lists and some that are on none of them
    (a workflow, a support module, a fixture, the helpers of the judge), tagged `wave-a-base`."""
    repo = tmp_path / "repo"
    init_repo(repo)
    for name in (*APPROVED_TEST_EDITS, *SRC_EDITS, *ON_NO_LIST):
        write(repo, name, "x = 1\n")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def test_every_file_of_the_two_real_lists_may_be_modified_and_none_may_be_deleted(
    tmp_path: Path,
) -> None:
    repo = seed_with_the_approved_lists(tmp_path)
    for name in (*APPROVED_TEST_EDITS, *SRC_EDITS):
        write(repo, name, "x = 2\n")
    commit_all(repo, "edit them all")
    allowed = A2_ALLOWED_VS_MAIN | frozenset(SRC_EDITS)
    assert unexpected_changes(repo, TAG, allowed, APPROVED_TEST_EDITS) == ()
    for name in (*APPROVED_TEST_EDITS, *SRC_EDITS):
        git(repo, "rm", "-q", name)
    commit_all(repo, "delete them all")
    gone = unexpected_changes(repo, TAG, allowed, APPROVED_TEST_EDITS)
    assert {(change.status, change.path) for change in gone} == {
        ("D", name) for name in (*APPROVED_TEST_EDITS, *SRC_EDITS)
    }


def test_a_file_that_is_on_no_list_is_still_blamed_beside_the_two_real_lists(
    tmp_path: Path,
) -> None:
    repo = seed_with_the_approved_lists(tmp_path)
    for name in ON_NO_LIST:
        write(repo, name, "x = 3\n")
    commit_all(repo, "edit what no list names")
    allowed = A2_ALLOWED_VS_MAIN | frozenset(SRC_EDITS)
    found = unexpected_changes(repo, TAG, allowed, APPROVED_TEST_EDITS)
    assert {change.path for change in found} == set(ON_NO_LIST)
    assert {change.status for change in found} == {"M"}


def test_a_change_is_measured_from_the_base_not_from_the_last_commit(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    commit_all(repo, "weaken")
    commit_all(repo, "and then nothing", allow_empty=True)
    assert unexpected(repo) == (("M", "tests/test_a.py"),)


def test_a_protected_file_that_changed_is_seen(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "src/yakiire/core/redact.py", "x = 2\n")
    commit_all(repo, "edit redact")
    assert protected_changes(repo, TAG) == ("src/yakiire/core/redact.py",)


def test_an_added_file_below_the_workflow_folder_is_a_protected_change(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, ".github/workflows/new.yml", "name: new\n")
    commit_all(repo, "a new workflow")
    assert protected_changes(repo, TAG) == (".github/workflows/new.yml",)


@pytest.mark.parametrize("name", ["pyproject.toml", "uv.lock", ".gitattributes"])
def test_the_dependency_files_are_protected(name: str, tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, name, "changed\n")
    commit_all(repo, "edit")
    assert protected_changes(repo, TAG) == (name,)


def test_the_protected_files_are_the_ones_of_a3_and_the_three_of_the_base() -> None:
    assert A3_PATHS == (
        "src/yakiire/core/store_schema.sql",
        "src/yakiire/core/redact.py",
        ".github/workflows/ci.yml",
    )
    assert set(PROTECTED) == {
        ".github/",
        "src/yakiire/core/store_schema.sql",
        "src/yakiire/core/redact.py",
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
    }


def test_the_protected_files_against_main_are_those_the_base_of_the_wave_left_alone() -> None:
    # J3 (12 December 2026). The name is kept: this pinned the three files that the base of the
    # wave changed against the main of that time (pyproject.toml, uv.lock, .gitattributes), which
    # were left out of the protected files against main. Wave A is on main: nothing is left out.
    assert set(PROTECTED) == {
        ".github/",
        "src/yakiire/core/store_schema.sql",
        "src/yakiire/core/redact.py",
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
    }
    assert all(path in PROTECTED or path.startswith(".github/") for path in A3_PATHS), (
        "every path of A3 is held, directly or through the folder .github/"
    )
    assert set(A2_ALLOWED_VS_MAIN) & set(PROTECTED) == {"pyproject.toml", "uv.lock"}, (
        "A2 as the plan wrote it allows these two to be modified; the protection refuses them"
    )


def test_the_allowed_lists_are_the_ones_of_the_plan() -> None:
    assert {
        "pyproject.toml",
        "uv.lock",
        "src/yakiire/cli.py",
        "src/yakiire/core/__init__.py",
        "src/yakiire/core/clock.py",
        "README.md",
        "CHANGELOG.md",
        "SECURITY.md",
        # Temporary (OD24): a follow-up pull request removes these two.
        "src/yakiire/core/folderhash.py",
        "NOTICE",
    } == A2_ALLOWED_VS_MAIN
    assert {"README.md", "CHANGELOG.md", "SECURITY.md", "src/yakiire/cli.py"} == DOC_FILES
    assert {
        "src/yakiire/core/lint/__init__.py",
        "src/yakiire/core/lint/cli_lint.py",
        "src/yakiire/core/skillfmt/__init__.py",
        "src/yakiire/security/__init__.py",
        "src/yakiire/security/cli.py",
    } == LANE_STUBS
    assert {"markdown-it-py>=4.3,<5", "ruamel-yaml>=0.19,<0.20"} == EXPECTED_DEPENDENCIES_ADDED
    # The owner's allow-list (OD7) is added to the plan's list against main, and to nothing else.
    assert allowed_modifications(DiffBase(MAIN, SOME_SHA)) == (
        A2_ALLOWED_VS_MAIN | set(SRC_EDITS) | set(HARDENING_SRC_EDITS) | set(SEGMENT2_SRC_EDITS)
    )
    assert set(SRC_EDITS).isdisjoint(A2_ALLOWED_VS_MAIN | DOC_FILES)
    # B1 is on main, so the five stubs are modified since main as well as since the tag. The one
    # stub that lane S12 edits needs a row against main (it is allowed against the tag through
    # LANE_STUBS); no other stub may have one.
    assert set(SRC_EDITS) & LANE_STUBS == {"src/yakiire/security/cli.py"}


def test_a_pyproject_with_the_two_requirement_lines_and_nothing_else_is_fine(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    added = PYPROJECT.replace(
        '    "typer>=0.29,<0.30",\n',
        '    "markdown-it-py>=4.3,<5",\n    "ruamel-yaml>=0.19,<0.20",\n    "typer>=0.29,<0.30",\n',
    )
    write(repo, "pyproject.toml", added)
    commit_all(repo, "deps")
    assert pyproject_problems(repo, TAG) == ()


def test_a_tool_table_that_changed_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT.replace("line-length = 100", "line-length = 200"))
    commit_all(repo, "loosen")
    assert len(pyproject_problems(repo, TAG)) == 1
    assert "tool" in pyproject_problems(repo, TAG)[0]


def test_a_tool_table_that_was_added_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT + "\n[tool.mypy]\nstrict = false\n")
    commit_all(repo, "add a tool")
    assert len(pyproject_problems(repo, TAG)) == 1


def test_a_third_requirement_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT.replace('    "typer', '    "requests>=2",\n    "typer'))
    commit_all(repo, "dep")
    problems = pyproject_problems(repo, TAG)
    assert len(problems) == 1
    assert "requests>=2" in problems[0]


def test_a_removed_requirement_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT.replace('    "typer>=0.29,<0.30",\n', ""))
    commit_all(repo, "drop a dep")
    problems = pyproject_problems(repo, TAG)
    assert len(problems) == 1
    assert "typer" in problems[0]


def test_a_changed_dev_group_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT.replace('"pytest>=9,<10"', '"pytest>=1"'))
    commit_all(repo, "weaken dev")
    assert len(pyproject_problems(repo, TAG)) == 1


def test_a_changed_project_field_is_a_problem(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "pyproject.toml", PYPROJECT.replace('name = "demo"', 'name = "other"'))
    commit_all(repo, "rename")
    assert len(pyproject_problems(repo, TAG)) == 1


def test_a_missing_base_reports_why_instead_of_passing(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    reason = unavailable(repo, "no-such-tag")
    assert reason is not None
    assert "no-such-tag" in reason
    with pytest.raises(GuardError):
        changes(repo, "no-such-tag")


def test_a_folder_that_is_not_a_repository_reports_why(tmp_path: Path) -> None:
    reason = unavailable(tmp_path, TAG)
    assert reason is not None
    assert "repository" in reason


def test_a_base_that_exists_reports_nothing(tmp_path: Path) -> None:
    assert unavailable(seed(tmp_path), TAG) is None


def test_changes_are_listed_with_their_status_in_path_order(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "README.md", "x\n")
    write(repo, "tests/test_z.py", "z = 1\n")
    git(repo, "rm", "-q", "tests/test_a.py")
    commit_all(repo, "mix")
    found = changes(repo, TAG, "ADM")
    assert len(found) == 3
    assert set(found) == {
        Change("D", "tests/test_a.py"),
        Change("M", "README.md"),
        Change("A", "tests/test_z.py"),
    }


# --- the guards, on this repository -------------------------------------------------------------


def allowed_modifications(base: DiffBase) -> frozenset[str]:
    """The files besides the judge's folders that may be modified since `base`: the A2 list of the
    plan and the source files the owner approved (SRC_EDITS, decision OD7) against main, the five
    lane stubs and the four docs against the tag."""
    if base.is_main:
        return (
            A2_ALLOWED_VS_MAIN
            | frozenset(SRC_EDITS)
            | frozenset(HARDENING_SRC_EDITS)
            | frozenset(SEGMENT2_SRC_EDITS)
        )
    return LANE_STUBS | DOC_FILES


def unexpected_since(repo: Path, base: DiffBase) -> tuple[Change, ...]:
    """The changes the guard blames since `base`: those that are on none of the allowed lists. A
    test is excused only when the owner approved its modification (APPROVED_TEST_EDITS, and the
    three tests of judge step J5, HARDENING_TEST_EDITS, and the tranches of judge step J7,
    SEGMENT2_TEST_EDITS)."""
    approved = {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS, **SEGMENT2_TEST_EDITS}
    return unexpected_changes(repo, base.sha, allowed_modifications(base), approved)


FIXTURE_BASE_FILES: Final = (".gitattributes", "pyproject.toml", "uv.lock")  # the fixture's own


def protected_since(repo: Path, base: DiffBase) -> tuple[str, ...]:
    """The paths of PROTECTED that differ in any way since `base`, main or the tag alike (J3)."""
    return protected_changes(repo, base.sha, PROTECTED)


def test_no_test_or_workflow_file_was_deleted_or_modified_since_the_base() -> None:
    base = need_base(REPO_ROOT)
    found = [
        change
        for change in unexpected_since(REPO_ROOT, base)
        if change.path.startswith(("tests/", ".github/"))
    ]
    assert found == [], f"A2: the judge was touched since the diff base {base.label}"


def test_only_the_allowed_files_were_modified_since_the_base() -> None:
    base = need_base(REPO_ROOT)
    found = unexpected_since(REPO_ROOT, base)
    assert found == (), f"A2: modified since the diff base {base.label}"


def test_the_protected_files_are_untouched_since_the_base() -> None:
    base = need_base(REPO_ROOT)
    found = protected_since(REPO_ROOT, base)
    assert found == (), f"A3: changed since the diff base {base.label}"


def test_pyproject_is_what_the_base_has_but_for_the_two_requirement_lines() -> None:
    base = need_base(REPO_ROOT)
    assert pyproject_problems(REPO_ROOT, base.sha) == (), f"A4: since the diff base {base.label}"


def test_the_a2_list_of_the_plan_holds_against_main() -> None:
    base = need_main_base(REPO_ROOT)
    assert unexpected_since(REPO_ROOT, base) == ()


def test_the_protected_files_are_untouched_since_main() -> None:
    base = need_main_base(REPO_ROOT)
    assert protected_changes(REPO_ROOT, base.sha, A3_PATHS) == ()


def test_pyproject_gained_only_the_two_requirement_lines_since_main() -> None:
    base = need_main_base(REPO_ROOT)
    assert pyproject_problems(REPO_ROOT, base.sha, allowed=EXPECTED_DEPENDENCIES_ADDED) == ()


def test_no_conftest_or_pytest_configuration_file_was_added_or_changed_since_the_base() -> None:
    base = need_base(REPO_ROOT)
    found = judge_file_changes(REPO_ROOT, base.sha)
    assert found == (), f"A2: a conftest.py or pytest config changed: {describe_changes(found)}"


# --- the guards, on a branch that has main merged into it -----------------------------------------


def base_of(repo: Path) -> DiffBase:
    base = resolve_diff_base(repo).base
    assert base is not None
    return base


def blamed(repo: Path) -> tuple[tuple[str, str], ...]:
    found = unexpected_since(repo, base_of(repo))
    return tuple((change.status, change.path) for change in found)


def test_what_main_changed_and_the_branch_merged_is_not_blamed_on_the_branch(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    base = base_of(repo)
    assert base.is_main
    assert blamed(repo) == ()
    assert protected_since(repo, base) == FIXTURE_BASE_FILES, "its own files, not what main changed"
    assert pyproject_problems(repo, base.sha) == ()
    assert unexpected_changes(repo, TAG, LANE_STUBS | DOC_FILES) != (), "the tag would blame main"


def test_a_test_modified_after_the_merge_is_seen(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    write(repo, A_TEST, "def test_a() -> None:\n    assert 1\n")
    commit_all(repo, "weaken")
    assert blamed(repo) == (("M", A_TEST),)


def test_a_test_deleted_after_the_merge_is_seen(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "rm", "-q", A_TEST)
    commit_all(repo, "drop")
    assert blamed(repo) == (("D", A_TEST),)


def test_a_workflow_changed_again_on_top_of_the_change_of_main_is_seen(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    write(repo, WORKFLOW, "name: weaker\n")
    commit_all(repo, "ci")
    base = base_of(repo)
    assert blamed(repo) == (("M", WORKFLOW),)
    assert protected_since(repo, base) == tuple(sorted((WORKFLOW, *FIXTURE_BASE_FILES)))


def test_a_workflow_added_after_the_merge_is_a_protected_change(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    write(repo, ".github/workflows/new.yml", "name: new\n")
    commit_all(repo, "a new workflow")
    base = base_of(repo)
    added = ".github/workflows/new.yml"
    assert protected_since(repo, base) == tuple(sorted((added, *FIXTURE_BASE_FILES)))


def test_a_protected_source_file_changed_after_the_merge_is_seen(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    write(repo, REDACT, "x = 2\n")
    commit_all(repo, "edit redact")
    base = base_of(repo)
    assert protected_since(repo, base) == tuple(sorted((REDACT, *FIXTURE_BASE_FILES)))
    assert blamed(repo) == (("M", REDACT),)


def test_a_tool_table_changed_after_the_merge_is_a_problem(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    write(repo, "pyproject.toml", PYPROJECT_TEXT.replace("line-length = 100", "line-length = 200"))
    commit_all(repo, "loosen")
    problems = pyproject_problems(repo, base_of(repo).sha)
    assert any("tool" in problem for problem in problems)


def test_a_third_requirement_added_after_the_merge_is_a_problem(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    text = (repo / "pyproject.toml").read_text(encoding="utf-8")
    write(repo, "pyproject.toml", text.replace('    "typer', '    "requests>=2",\n    "typer'))
    commit_all(repo, "dep")
    problems = pyproject_problems(repo, base_of(repo).sha)
    assert len(problems) == 1
    assert "requests>=2" in problems[0]


def test_the_lists_that_hold_against_the_tag_are_the_strict_ones() -> None:
    from_the_tag = DiffBase(TAG, SOME_SHA)
    assert allowed_modifications(from_the_tag) == LANE_STUBS | DOC_FILES


def test_the_lists_that_hold_against_main_are_those_of_the_plan() -> None:
    for source in (ORIGIN_MAIN, MAIN):
        from_main = DiffBase(source, SOME_SHA)
        assert allowed_modifications(from_main) == (
            A2_ALLOWED_VS_MAIN
            | frozenset(SRC_EDITS)
            | frozenset(HARDENING_SRC_EDITS)
            | frozenset(SEGMENT2_SRC_EDITS)
        )


def test_a_test_or_workflow_is_seen_even_when_the_allowed_list_names_it(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    write(repo, "tests/test_a.py", "def test_a() -> None:\n    assert 1\n")
    write(repo, ".github/workflows/ci.yml", "name: other\n")
    commit_all(repo, "weaken and change ci")
    allowed = frozenset({"tests/test_a.py", ".github/workflows/ci.yml"})
    found = unexpected_changes(repo, TAG, allowed)
    assert {change.path for change in found} == set(allowed)


def test_a_base_that_names_something_other_than_a_commit_is_not_available(tmp_path: Path) -> None:
    reason = unavailable(seed(tmp_path), "HEAD^{tree}")
    assert reason is not None
    assert "is not in this repository" in reason


def test_a_machine_without_git_reports_why_instead_of_passing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert unavailable(tmp_path, TAG) == "git is not installed"


def test_a_base_that_shares_no_history_with_head_reports_why(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "checkout", "-q", "--orphan", "elsewhere")
    write(repo, "other.txt", "x\n")
    commit_all(repo, "a root of its own")
    reason = unavailable(repo, TAG)
    assert reason is not None
    assert "share no history" in reason
