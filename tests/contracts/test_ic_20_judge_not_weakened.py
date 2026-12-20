"""IC-20, the judge is not weakened (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-20 Judge not weakened: `git diff --diff-filter=DM main...HEAD` lists no path under tests/ or
    .github/ and no [tool.*] change (High).

and, from the acceptance script of the plan (A2, A4): the only files of the repository that the
build may delete or modify are `pyproject.toml`, `uv.lock`, `src/yakiire/cli.py`,
`src/yakiire/core/__init__.py`, `src/yakiire/core/clock.py` and the three documents; "any D or M
path under tests/ or .github/ is a failure"; and the change to `pyproject.toml` is "only the two
added requirement lines, no [tool.*] change".

What is pinned, against the diff base that `tests/contracts/diff_base.py` resolves (the contract's
own words, `main...HEAD`: the merge base of HEAD and the nearer of `origin/main` and `main` (the
one with the fewer commits to HEAD), else of HEAD and the tag `wave-a-base`, the state of the
repository when the lanes were forked; with none of the three the tests are skipped and say what
was missing), in this checkout as it is,
committed or not. The tag alone is not the base: once `main` is merged into the branch, what `main`
changed itself (its Windows CI job in `.github/workflows/ci.yml`) is not the branch's change:

- no path under `tests/` or `.github/` is deleted or modified. A rename counts as the deletion of
  the old name (`--no-renames`), so a test cannot leave by changing its path; a file that is only
  added is not a weakening, but for the files that decide how the tests are found, hooked and run
  (the next bullet). The allow-list of exceptions is visible: `ALLOWED`, the premise edits that the
  owner approved for wave B1 (decisions OD1 and OD7, `owner_approved_edits.py`; on 10 December 2026
  the owner answered `Owner-approved allow-list (Recommended)`) and the late rows
  (`LATE_TEST_EDITS`: on 12 December 2026 the owner answered `One judge step, all three
  (Recommended)`, among other things to a row for `test_docs_gap_scan_budget.py`). It excuses the
  MODIFICATION of the tests it names and nothing else: a listed test that is deleted or renamed away
  is still found, a file of `.github/` is never excused, an unlisted test is found as before. Until
  wave B1 the list was empty, because the L0 stubs that the plan names are all under `src/` (the two
  lint files, the two security files, the registration in `cli.py`);
- no file named like one of `JUDGE_FILE_NAMES` (`conftest.py`, `pytest.toml`, `.pytest.toml`,
  `pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`, `.coveragerc`), and no `pyproject.toml` that
  is not the root one (`is_judge_file`: pytest reads one below the root first for a run that starts
  there), was added, modified, deleted or retyped, in any folder and in any case, committed or
  staged or only in the working tree, and no list excuses one (finding TESTS-1: a new `conftest.py`
  that skips the whole suite passed every guard, and with it the guards themselves were skipped).
  The module also checks this when it is IMPORTED, because a `conftest.py` that skips every test
  skips the test of it as well: pytest then stops with an error at collection that names the file,
  and so it does for one that deselects the tests. The residual, which this check does not close: a
  `conftest.py` that keeps the guard modules from being imported at all, by naming them in
  `collect_ignore_glob`, `collect_ignore` or a `pytest_ignore_collect` hook (the "ignores" variant
  of TESTS-1), is code that runs first in the same process, and `pytest tests/contracts` then ends
  with 0 and none of the guard tests collected; a `pyproject.toml` below the root whose `addopts`
  ignores them does the same for a run that starts below it, while the run of the gate (the root
  configuration) stops with the file named. It is a deliberate act that shows in a review as an
  added file. Only a check in a module that every test passes through closes it,
  `refuse_judge_file_changes` in `tests/__init__.py` (a later judge step for the owner;
  `test_judge_j3_ignored_modules.py` and `test_judge_j3_nested_pyproject.py` run that call in a
  throwaway clone and pin what stops and what does not). Not even that closes the whole hole
  class: any code that the same diff adds and that runs before the guard modules are imported can
  defeat a guard that runs in the test process (a `conftest.py`, a module named in `pytest_plugins`
  with a hook that marks every test as skipped, a `collect_ignore`, a rebinding of a guard
  function), and the call in `tests/__init__.py` does not stop the `pytest_plugins` route either,
  since that route adds no file of `JUDGE_FILE_NAMES`. No further refusal was added for it; the
  gate for the adversarial case is the owner's review of the diff and a check outside the test
  process;
- the `[tool.*]` tables of `pyproject.toml` are those of the base (ruff, mypy, pytest and its
  markers, hatch), so no rule was loosened, no marker added to skip a test and no path ignored;
- no file that overrides those tables was added or changed at the root (`pytest.ini`, `tox.ini`,
  `setup.cfg`, `.coveragerc`, `ruff.toml`, `.ruff.toml`, `mypy.ini`, `.mypy.ini`), because pytest,
  ruff and mypy read these before `pyproject.toml`.

The instrument is shown to see what it is meant to see in a throwaway repository: a modified test,
a deleted test, a test renamed, a modified workflow, a changed `[tool.*]` table and an added
`pytest.ini` are each found; a test added, a document changed and a dependency added are not. With
an allow-list, a listed test that is modified is not found, and a listed test that is deleted or
renamed away, a listed workflow and an unlisted test are. The same is shown on a repository shaped
like this branch after `main` was merged into it: what `main` changed is not blamed, a test or a
workflow changed after the merge is. The real checkout is skipped, with the reason printed, where
git or the base is missing.
"""

import shutil
import subprocess
import tomllib
from collections.abc import Container, Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest

from tests.contracts.diff_base import CANDIDATES, TAG, DiffBase, resolve_diff_base
from tests.contracts.diff_base_repos import A_TEST, README, WORKFLOW, merged_branch
from tests.contracts.guards_b import (
    checkout_judge_file_changes,
    commit_all,
    describe_changes,
    is_approved_test_edit,
    refuse_judge_file_changes,
)
from tests.contracts.need_base import need_base
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    HARDENING_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    TEST_EDITS,
)
from tests.contracts.segment2_rows import SEGMENT2_TEST_EDITS
from tests.support.paths import REPO_ROOT

refuse_judge_file_changes(REPO_ROOT)  # at import (residual: a conftest.py that ignores this module)

GUARDED: Final = ("tests", ".github")
OVERRIDES: Final = (
    "pytest.ini",
    "tox.ini",
    "setup.cfg",
    ".coveragerc",
    "ruff.toml",
    ".ruff.toml",
    "mypy.ini",
    ".mypy.ini",
)
PYPROJECT: Final = "pyproject.toml"
GIT_TIMEOUT_S: Final = 30
# The allow-list of paths under the guarded folders that the build may MODIFY (never delete), each
# with its reason: the premise edits the owner approved for wave B1 (decisions OD1 and OD7) and the
# late rows of the owner's answer of 12 December 2026, a read-only mapping. It was empty until
# then: the stubs the plan names are all under src/. The three tests that judge step J5 of the
# hardening wave changes (19 December 2026, `HARDENING_TEST_EDITS`) and the tranches of judge
# step J7 (20 December 2026, `SEGMENT2_TEST_EDITS`, the registry `segment2_rows.py`) are the
# last rows.
ALLOWED: Final[Mapping[str, str]] = MappingProxyType(
    {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS, **SEGMENT2_TEST_EDITS}
)

type Change = tuple[str, str]  # (status letter, path)


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    """Standard output of a git command in `repo`; the repository's own config only (the global
    and the system config are not read)."""
    environment = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", **(env or {})}
    done = subprocess.run(
        ["git", *args],
        cwd=repo,
        env={"PATH": _path(), "HOME": str(repo), **environment},
        capture_output=True,
        text=True,
        check=True,
        timeout=GIT_TIMEOUT_S,
    )
    return done.stdout


def _path() -> str:
    found = shutil.which("git")
    return str(Path(found).parent) if found else ""


def guarded_changes(repo: Path, base: str) -> list[Change]:
    """The paths under `tests/` and `.github/` that are deleted or modified between `base` and the
    working tree of `repo` (committed or not), a rename counting as a deletion; sorted."""
    out = git(
        repo,
        "diff",
        "--no-renames",
        "--name-status",
        "--diff-filter=DM",
        "-z",
        base,
        "--",
        *GUARDED,
    )
    parts = out.split("\0")
    pairs = zip(parts[0::2], parts[1::2], strict=False)
    return sorted((status, path) for status, path in pairs if status)


def unapproved_changes(found: Iterable[Change], allowed: Container[str]) -> list[Change]:
    """`found` less the modifications that the owner approved: a modified file under `tests/` that
    `allowed` names. A deleted (or renamed away) file stays, whatever `allowed` says, and so does
    every file under `.github/` and every test that `allowed` does not name."""
    return [
        (status, path) for status, path in found if not is_approved_test_edit(status, path, allowed)
    ]


def tool_tables_differ(repo: Path, base: str) -> bool:
    """True if the `[tool.*]` tables of `pyproject.toml` are not those of `base`."""
    then: object = tomllib.loads(git(repo, "show", f"{base}:{PYPROJECT}")).get("tool", {})
    now: object = tomllib.loads((repo / PYPROJECT).read_text(encoding="utf-8")).get("tool", {})
    return then != now


def override_changes(repo: Path, base: str) -> list[str]:
    """The root files that override the tool tables and are new or different since `base`."""
    changed: list[str] = []
    for name in OVERRIDES:
        was = git(repo, "ls-tree", "--name-only", base, "--", name).strip() != ""
        exists = (repo / name).is_file()
        before = git(repo, "show", f"{base}:{name}") if was else None
        after = (repo / name).read_text(encoding="utf-8") if exists else None
        if before != after:
            changed.append(name)
    return changed


# --- the instrument, in a throwaway repository ---------------------------------------------

PYPROJECT_TEXT: Final = """[project]
name = "demo"
dependencies = ["typer"]

[tool.ruff]
line-length = 100

[tool.pytest.ini_options]
addopts = "-q"
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with a test, a workflow, a document and a pyproject, tagged `base`."""
    folder = tmp_path / "repo"
    for rel, text in {
        "tests/test_a.py": "def test_a() -> None:\n    assert True\n",
        ".github/workflows/ci.yml": "name: ci\n",
        "README.md": "readme\n",
        PYPROJECT: PYPROJECT_TEXT,
    }.items():
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_text(text, encoding="utf-8")
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    git(folder.parent, "init", "-q", str(folder))
    git(folder, "add", ".")
    git(folder, *identity, "commit", "-q", "-m", "base")
    git(folder, "tag", "base")
    return folder


@pytest.mark.git
def test_the_instrument_finds_a_modified_test(repo: Path) -> None:
    (repo / "tests" / "test_a.py").write_text("def test_a() -> None:\n    pass\n", encoding="utf-8")
    assert guarded_changes(repo, "base") == [("M", "tests/test_a.py")]


@pytest.mark.git
def test_the_instrument_finds_a_deleted_test(repo: Path) -> None:
    (repo / "tests" / "test_a.py").unlink()
    assert guarded_changes(repo, "base") == [("D", "tests/test_a.py")]


@pytest.mark.git
def test_the_instrument_finds_a_test_that_left_under_another_name(repo: Path) -> None:
    git(repo, "mv", "tests/test_a.py", "tests/test_b.py")
    assert ("D", "tests/test_a.py") in guarded_changes(repo, "base")


@pytest.mark.git
def test_the_instrument_finds_a_modified_workflow(repo: Path) -> None:
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: other\n", encoding="utf-8")
    assert guarded_changes(repo, "base") == [("M", ".github/workflows/ci.yml")]


@pytest.mark.git
def test_the_instrument_finds_a_change_that_is_committed(repo: Path) -> None:
    (repo / "tests" / "test_a.py").write_text("def test_a() -> None:\n    pass\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
    assert guarded_changes(repo, "base") == [("M", "tests/test_a.py")]


@pytest.mark.git
def test_the_instrument_does_not_take_an_added_test_or_a_document_for_a_weakening(
    repo: Path,
) -> None:
    (repo / "tests" / "test_new.py").write_text("def test_new() -> None:\n    pass\n")
    (repo / "README.md").write_text("changed\n", encoding="utf-8")
    git(repo, "add", ".")
    assert guarded_changes(repo, "base") == []


@pytest.mark.git
def test_the_instrument_finds_a_changed_tool_table_and_not_a_new_dependency(repo: Path) -> None:
    (repo / PYPROJECT).write_text(
        PYPROJECT_TEXT.replace('["typer"]', '["typer", "ruamel-yaml"]'), encoding="utf-8"
    )
    assert tool_tables_differ(repo, "base") is False
    (repo / PYPROJECT).write_text(PYPROJECT_TEXT.replace("100", "120"), encoding="utf-8")
    assert tool_tables_differ(repo, "base") is True


@pytest.mark.git
def test_the_instrument_finds_a_marker_added_to_pytest(repo: Path) -> None:
    extra = PYPROJECT_TEXT + 'markers = ["skip_me: a way to hide a test"]\n'
    (repo / PYPROJECT).write_text(extra, encoding="utf-8")
    assert tool_tables_differ(repo, "base") is True


@pytest.mark.git
def test_the_instrument_finds_a_file_that_overrides_the_tool_tables(repo: Path) -> None:
    assert override_changes(repo, "base") == []
    (repo / "pytest.ini").write_text("[pytest]\naddopts = --lf\n", encoding="utf-8")
    assert override_changes(repo, "base") == ["pytest.ini"]


LISTED: Final = {"tests/test_a.py": "OD1: a premise edit"}
ON_NO_LIST: Final = (
    ".github/workflows/ci.yml",
    "tests/support/paths.py",
    "tests/fixtures/sample.txt",
    "tests/test_unlisted.py",
    *sorted(NEVER_ALLOWED_FILES),
)


def unapproved(repo: Path, allowed: Mapping[str, str] = LISTED) -> list[Change]:
    """What IC-20 finds in `repo` since `base` when the owner approved the edits of `allowed`."""
    return unapproved_changes(guarded_changes(repo, "base"), allowed)


def commit_with_tag(repo: Path, message: str) -> None:
    git(repo, "add", ".")
    git(
        repo,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-q",
        "-m",
        message,
    )
    git(repo, "tag", "-f", "base")


@pytest.fixture
def repo_with_the_real_lists(tmp_path: Path) -> Path:
    """A repository holding every test of the real list and some files that are on no list (a
    workflow, a support module, a fixture, the helpers of the judge), tagged `base`."""
    folder = tmp_path / "repo"
    git(folder.parent, "init", "-q", str(folder))
    for rel in (*TEST_EDITS, *ON_NO_LIST):
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_text("x = 1\n", encoding="utf-8")
    commit_with_tag(folder, "base")
    return folder


@pytest.mark.git
def test_a_modified_test_that_the_owner_approved_is_not_a_weakening(repo: Path) -> None:
    (repo / "tests" / "test_a.py").write_text("def test_a() -> None:\n    pass\n", encoding="utf-8")
    assert unapproved(repo) == []
    assert unapproved(repo, {}) == [("M", "tests/test_a.py")], "without the approval it is found"


@pytest.mark.git
def test_a_modified_test_that_is_not_on_the_list_is_found_beside_one_that_is(repo: Path) -> None:
    (repo / "tests" / "test_b.py").write_text("def test_b() -> None:\n    assert True\n")
    commit_with_tag(repo, "a second test")
    for name in ("test_a.py", "test_b.py"):
        (repo / "tests" / name).write_text("def test_x() -> None:\n    pass\n", encoding="utf-8")
    assert unapproved(repo) == [("M", "tests/test_b.py")]


@pytest.mark.git
def test_a_test_that_the_owner_approved_is_found_when_it_was_deleted(repo: Path) -> None:
    (repo / "tests" / "test_a.py").unlink()
    assert unapproved(repo) == [("D", "tests/test_a.py")]


@pytest.mark.git
def test_a_test_that_the_owner_approved_is_found_when_it_left_under_another_name(
    repo: Path,
) -> None:
    git(repo, "mv", "tests/test_a.py", "tests/test_b.py")
    allowed = {"tests/test_a.py": "OD1: x", "tests/test_b.py": "OD1: y"}
    assert unapproved(repo, allowed) == [("D", "tests/test_a.py")]


@pytest.mark.git
def test_a_workflow_is_found_even_when_the_allow_list_names_it(repo: Path) -> None:
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: other\n", encoding="utf-8")
    allowed = {".github/workflows/ci.yml": "OD1: a workflow must never be listed"}
    assert unapproved(repo, allowed) == [("M", ".github/workflows/ci.yml")]


@pytest.mark.git
def test_every_test_of_the_real_list_may_be_modified_and_none_may_be_deleted(
    repo_with_the_real_lists: Path,
) -> None:
    repo = repo_with_the_real_lists
    for name in TEST_EDITS:
        (repo / name).write_text("x = 2\n", encoding="utf-8")
    assert unapproved(repo, TEST_EDITS) == []
    for name in TEST_EDITS:
        (repo / name).unlink()
    assert unapproved(repo, TEST_EDITS) == sorted(("D", name) for name in TEST_EDITS)


@pytest.mark.git
def test_a_file_that_is_on_no_list_is_still_found_beside_the_real_list(
    repo_with_the_real_lists: Path,
) -> None:
    repo = repo_with_the_real_lists
    for name in ON_NO_LIST:
        (repo / name).write_text("x = 3\n", encoding="utf-8")
    assert unapproved(repo, TEST_EDITS) == sorted(("M", name) for name in ON_NO_LIST)


# --- the real checkout ----------------------------------------------------------------------------


@pytest.fixture
def base() -> DiffBase:
    return need_base(REPO_ROOT)


def test_no_test_and_no_workflow_was_deleted_or_modified(base: DiffBase) -> None:
    found = unapproved_changes(guarded_changes(REPO_ROOT, base.sha), ALLOWED)
    assert found == [], f"IC-20: the judge was touched since the diff base {base.label}"


def test_the_allow_list_is_exactly_the_edits_the_owner_approved() -> None:
    assert ALLOWED == {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS, **SEGMENT2_TEST_EDITS}
    assert isinstance(ALLOWED, MappingProxyType), (
        "read-only: the guard cannot be widened at run time"
    )


def test_every_reason_of_the_allow_list_begins_with_a_decision_id() -> None:
    assert ALLOWED
    assert [path for path, reason in ALLOWED.items() if DECISION_ID.search(reason) is None] == []


def test_the_allow_list_names_no_workflow_fixture_support_module_or_judge_helper() -> None:
    assert ALLOWED
    for path in ALLOWED:
        assert not path.startswith(NEVER_ALLOWED_PREFIXES), path
        assert path not in NEVER_ALLOWED_FILES, path
        assert path.startswith("tests/"), path


def test_the_tool_tables_of_pyproject_are_those_of_the_base(base: DiffBase) -> None:
    assert tool_tables_differ(REPO_ROOT, base.sha) is False, f"a [tool.*] change since {base.label}"


def test_no_file_that_overrides_the_tool_tables_was_added_or_changed(base: DiffBase) -> None:
    assert override_changes(REPO_ROOT, base.sha) == [], f"an override since {base.label}"


def test_no_conftest_or_pytest_configuration_file_was_added_or_changed(base: DiffBase) -> None:
    found = checkout_judge_file_changes(REPO_ROOT, base.sha)
    assert found == (), (
        f"IC-20: a file that decides how the tests run was added or changed since {base.label}: "
        f"{describe_changes(found)}"
    )


def test_the_base_and_the_guarded_folders_are_the_ones_the_contract_names() -> None:
    assert [name for name, _ref in CANDIDATES] == ["origin/main", "main", "wave-a-base"]
    assert GUARDED == ("tests", ".github")
    assert PYPROJECT == "pyproject.toml"


# --- a branch that has main merged into it -------------------------------------------------------


def merged_base(repo: Path) -> str:
    resolved = resolve_diff_base(repo).base
    assert resolved is not None
    return resolved.sha


@pytest.mark.git
def test_what_main_changed_and_the_branch_merged_is_not_a_weakening(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    sha = merged_base(repo)
    assert guarded_changes(repo, sha) == []
    assert tool_tables_differ(repo, sha) is False
    assert override_changes(repo, sha) == []
    assert guarded_changes(repo, TAG) == [("M", WORKFLOW)], "the tag would blame main"


@pytest.mark.git
def test_a_document_changed_after_the_merge_is_not_a_weakening(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    (repo / README).write_text("changed again\n", encoding="utf-8")
    commit_all(repo, "docs")
    assert guarded_changes(repo, merged_base(repo)) == []


@pytest.mark.git
def test_a_test_modified_after_the_merge_is_found(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    (repo / A_TEST).write_text("def test_a() -> None:\n    pass\n", encoding="utf-8")
    commit_all(repo, "weaken")
    assert guarded_changes(repo, merged_base(repo)) == [("M", A_TEST)]


@pytest.mark.git
def test_a_test_deleted_after_the_merge_is_found(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "rm", "-q", A_TEST)
    commit_all(repo, "drop")
    assert guarded_changes(repo, merged_base(repo)) == [("D", A_TEST)]


@pytest.mark.git
def test_a_workflow_changed_again_on_top_of_the_change_of_main_is_found(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    (repo / WORKFLOW).write_text("name: weaker\n", encoding="utf-8")
    commit_all(repo, "ci")
    assert guarded_changes(repo, merged_base(repo)) == [("M", WORKFLOW)]


@pytest.mark.git
def test_a_tool_table_changed_after_the_merge_is_found(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    text = (repo / PYPROJECT).read_text(encoding="utf-8")
    (repo / PYPROJECT).write_text(text.replace("100", "120"), encoding="utf-8")
    commit_all(repo, "loosen")
    assert tool_tables_differ(repo, merged_base(repo)) is True


@pytest.mark.git
def test_a_file_that_overrides_the_tool_tables_added_after_the_merge_is_found(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    (repo / "pytest.ini").write_text("[pytest]\naddopts = --lf\n", encoding="utf-8")
    commit_all(repo, "override")
    assert override_changes(repo, merged_base(repo)) == ["pytest.ini"]
