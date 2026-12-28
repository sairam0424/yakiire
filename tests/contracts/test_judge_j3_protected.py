"""J3, item 3: the protected files compare strictly with the diff base, `uv.lock` included.

The judge step of 12 December 2026 (the owner answered `One judge step, all three (Recommended)`).
Finding TESTS-2 of the final review: `test_static_guards.py` exempted `pyproject.toml`, `uv.lock`
and `.gitattributes` from the protected files whenever the base was `main`, because the base of the
wave itself had changed them against the main of that time (`CHANGED_BY_THE_BASE_OF_THE_WAVE`). Wave
A is on `origin/main` (0399207, tag `wave-a-2026-12-10`) and all three files are identical there to
what this branch has, so there is no difference left to excuse (`git diff --stat 0399207..HEAD --
uv.lock pyproject.toml .github .gitattributes` prints nothing), and a modified `uv.lock` (a
different version or hash of a dependency: the supply-chain edit) passed every guard.

What is pinned here, on a throwaway repository shaped like this branch after wave A was merged into
`main` and `main` into the branch (`branch_with_wave_a_on_main`; `merged_branch` of
`diff_base_repos.py` is the shape from BEFORE wave A was on `main`, where the base commit of the
branch changes those three files, which the guards now find): since the diff base, ANY difference in
a protected file is found, whatever the base is: a modified or deleted `uv.lock`, a `pyproject.toml`
that differs by a byte (its dependencies and its non-`[tool.*]` tables are also read by A4,
`pyproject_problems`), a modified `.gitattributes`, a modified or added file of `.github/`, a
changed protected source file; what `main` changed and the branch merged is not blamed on it; and
the exemption is gone from `guards_b.py` and does not come back under another name.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts import guards_b as guards
from tests.contracts import test_static_guards as static_guards
from tests.contracts.diff_base import DiffBase, resolve_diff_base
from tests.contracts.diff_base_repos import (
    BASE_FILES,
    FORK_FILES,
    LANE_FILES,
    MAIN_MOVED_FILES,
    REDACT,
    REMOTE_MAIN_REF,
    WORK_BRANCH,
    WORKFLOW,
    put,
)
from tests.contracts.guards_b import PROTECTED, commit_all, git, init_repo

EXEMPTION_NAMES: Final = ("CHANGED_BY_THE_BASE_OF_THE_WAVE", "PROTECTED_VS_MAIN")


def branch_with_wave_a_on_main(path: Path) -> Path:
    """The repository of `merged_branch` with wave A already on `main`: the files of the base
    commit (the two requirement lines, a new `uv.lock`, a `.gitattributes`, the stub) are in the
    fork, so the branch changes none of them. The branch works, `main` moves on (a changed
    workflow), the branch merges `main` and goes on."""
    repo = init_repo(path)
    put(repo, {**FORK_FILES, **BASE_FILES})
    commit_all(repo, "fork, wave A included")
    git(repo, "switch", "-q", "-c", WORK_BRANCH)
    put(repo, LANE_FILES)
    commit_all(repo, "lanes")
    git(repo, "switch", "-q", "main")
    put(repo, MAIN_MOVED_FILES)
    commit_all(repo, "moved")
    git(repo, "update-ref", REMOTE_MAIN_REF, "main")
    git(repo, "switch", "-q", WORK_BRANCH)
    git(repo, "merge", "-q", "--no-ff", "--no-edit", "main")
    return repo


def base_of(repo: Path) -> DiffBase:
    base = resolve_diff_base(repo).base
    assert base is not None
    return base


def protected_since(repo: Path) -> tuple[str, ...]:
    """What the real guard of `test_static_guards.py` reads: the protected paths that differ."""
    return static_guards.protected_since(repo, base_of(repo))


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def test_the_protected_files_are_the_seven_of_a3_and_the_base_of_the_wave() -> None:
    # The name is kept: OD24 (28 December 2026) took core/folderhash.py off, six are left.
    assert set(PROTECTED) == {
        ".github/",
        "src/yakiire/core/store_schema.sql",
        "src/yakiire/core/redact.py",
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
    }


@pytest.mark.parametrize("name", EXEMPTION_NAMES)
def test_the_exemption_of_the_files_the_base_of_the_wave_changed_is_gone(name: str) -> None:
    assert not hasattr(guards, name), f"{name} would excuse a change of a protected file"


@pytest.mark.git
def test_a_branch_that_changed_no_protected_file_has_nothing_to_report(tmp_path: Path) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    assert base_of(repo).is_main
    assert protected_since(repo) == ()
    assert guards.pyproject_problems(repo, base_of(repo).sha) == ()


@pytest.mark.git
def test_what_main_changed_and_the_branch_merged_is_not_blamed_on_the_branch(
    tmp_path: Path,
) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    assert (repo / WORKFLOW).read_text(encoding="utf-8") == MAIN_MOVED_FILES[WORKFLOW]
    assert protected_since(repo) == ()


@pytest.mark.git
@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("uv.lock", "lock 3\n"),
        ("uv.lock", "lock 2\n\n# one more line\n"),
        ("pyproject.toml", '[project]\nname = "demo"\n'),
        (".gitattributes", "* text=auto\n"),
        (WORKFLOW, "name: weaker\n"),
        (".github/workflows/new.yml", "name: new\n"),
        (".github/CODEOWNERS", "* @someone\n"),
        (REDACT, "x = 2\n"),
        (".github/dependabot.yml", "version: 2\n"),
        ("src/yakiire/core/store_schema.sql", "create table t (x);\n"),
    ],
)
def test_any_change_of_a_protected_file_after_the_merge_is_found(
    name: str, text: str, tmp_path: Path
) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    write(repo, name, text)
    commit_all(repo, "change it")
    assert protected_since(repo) == (name,)


@pytest.mark.git
def test_a_pyproject_that_differs_by_a_comment_is_found_though_its_tables_are_the_same(
    tmp_path: Path,
) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    text = (repo / "pyproject.toml").read_text(encoding="utf-8")
    write(repo, "pyproject.toml", text + "# a comment changes no table\n")
    commit_all(repo, "comment")
    assert guards.pyproject_problems(repo, base_of(repo).sha) == ()
    assert protected_since(repo) == ("pyproject.toml",)


@pytest.mark.git
@pytest.mark.parametrize("name", ["uv.lock", "pyproject.toml", ".gitattributes", WORKFLOW])
def test_a_protected_file_that_was_deleted_after_the_merge_is_found(
    name: str, tmp_path: Path
) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    git(repo, "rm", "-q", name)
    commit_all(repo, "drop it")
    assert protected_since(repo) == (name,)


@pytest.mark.git
def test_every_protected_file_that_is_changed_is_listed_and_a_file_that_is_not_is_not(
    tmp_path: Path,
) -> None:
    repo = branch_with_wave_a_on_main(tmp_path / "repo")
    write(repo, "uv.lock", "lock 3\n")
    write(repo, ".gitattributes", "* text=auto\n")
    write(repo, "README.md", "changed again\n")
    write(repo, "src/yakiire/core/lint/rules.py", "rules = 2\n")
    commit_all(repo, "a protected change, a document and a source file")
    assert protected_since(repo) == (".gitattributes", "uv.lock")
