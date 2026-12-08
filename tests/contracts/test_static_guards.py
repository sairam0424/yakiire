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

Reading. This branch grew from the tag `wave-a-base`, so the lanes are held to that tag: since it,
no path under tests/ or .github/ was deleted, modified or changed in type (a rename counts as a
delete and an add, so a moved test is seen), the only other files modified are the five stubs the
two lanes replace and the four files of the docs wave, the protected files are not touched at all
(not even by an added file under .github/), and pyproject.toml and uv.lock are as the tag has them.
The same A2 list and the two requirement lines of A4 are also held against `main`, where that
branch exists. A clone without the tag, or without git, skips these tests and prints why; the
detectors themselves are run on a throwaway repository below `tmp_path`, so a guard that cannot see
a changed test fails here and not only on someone else's machine.
"""

import os
import shutil
from pathlib import Path

import pytest

from tests.contracts.guards_b import (
    A2_ALLOWED_VS_MAIN,
    A3_PATHS,
    DOC_FILES,
    EXPECTED_DEPENDENCIES_ADDED,
    LANE_STUBS,
    MAIN,
    PROTECTED,
    TAG,
    Change,
    GuardError,
    changes,
    commit_all,
    git,
    init_repo,
    protected_changes,
    pyproject_problems,
    tag_here,
    unavailable,
    unexpected_changes,
)
from tests.support.paths import REPO_ROOT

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
        "src/yakiire/core/folderhash.py",
        "src/yakiire/core/redact.py",
        ".github/workflows/ci.yml",
    )
    assert set(PROTECTED) == {
        ".github/",
        "src/yakiire/core/store_schema.sql",
        "src/yakiire/core/folderhash.py",
        "src/yakiire/core/redact.py",
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
    }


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


def need(base: str) -> None:
    reason = unavailable(REPO_ROOT, base)
    if reason is not None:
        pytest.skip(reason)


def test_no_test_or_workflow_file_was_deleted_or_modified_since_the_tag() -> None:
    need(TAG)
    found = [
        change
        for change in unexpected_changes(REPO_ROOT, TAG, LANE_STUBS | DOC_FILES)
        if change.path.startswith(("tests/", ".github/"))
    ]
    assert found == [], f"A2: the judge was touched since {TAG}"


def test_only_the_lane_stubs_and_the_docs_were_modified_since_the_tag() -> None:
    need(TAG)
    assert unexpected_changes(REPO_ROOT, TAG, LANE_STUBS | DOC_FILES) == ()


def test_the_protected_files_are_untouched_since_the_tag() -> None:
    need(TAG)
    assert protected_changes(REPO_ROOT, TAG) == ()


def test_pyproject_is_what_the_tag_has() -> None:
    need(TAG)
    assert pyproject_problems(REPO_ROOT, TAG) == ()


def test_the_a2_list_of_the_plan_holds_against_main() -> None:
    need(MAIN)
    assert unexpected_changes(REPO_ROOT, MAIN, A2_ALLOWED_VS_MAIN) == ()


def test_the_protected_files_are_untouched_since_main() -> None:
    need(MAIN)
    assert protected_changes(REPO_ROOT, MAIN, A3_PATHS) == ()


def test_pyproject_gained_only_the_two_requirement_lines_since_main() -> None:
    need(MAIN)
    assert pyproject_problems(REPO_ROOT, MAIN, allowed=EXPECTED_DEPENDENCIES_ADDED) == ()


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
