"""IC-20, the judge is not weakened (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-20 Judge not weakened: `git diff --diff-filter=DM main...HEAD` lists no path under tests/ or
    .github/ and no [tool.*] change (High).

and, from the acceptance script of the plan (A2, A4): the only files of the repository that the
build may delete or modify are `pyproject.toml`, `uv.lock`, `src/yakiire/cli.py`,
`src/yakiire/core/__init__.py`, `src/yakiire/core/clock.py` and the three documents; "any D or M
path under tests/ or .github/ is a failure"; and the change to `pyproject.toml` is "only the two
added requirement lines, no [tool.*] change".

What is pinned, against the tag `wave-a-base` (the state of the repository when the lanes were
forked) and against the merge base with `main` (the contract's own words), in this checkout as it
is, committed or not:

- no path under `tests/` or `.github/` is deleted or modified. A rename counts as the deletion of
  the old name (`--no-renames`), so a test cannot leave by changing its path; a file that is only
  added is not a weakening. The allow-list of exceptions is visible: the L0 stubs that the plan
  names are all under `src/` (the two lint files, the two security files, the registration in
  `cli.py`), and none is under `tests/` or `.github/`, so the list is empty;
- the `[tool.*]` tables of `pyproject.toml` are those of the base (ruff, mypy, pytest and its
  markers, hatch), so no rule was loosened, no marker added to skip a test and no path ignored;
- no file that overrides those tables was added or changed at the root (`pytest.ini`, `tox.ini`,
  `setup.cfg`, `.coveragerc`, `ruff.toml`, `.ruff.toml`, `mypy.ini`, `.mypy.ini`), because pytest,
  ruff and mypy read these before `pyproject.toml`.

The instrument is shown to see what it is meant to see in a throwaway repository: a modified test,
a deleted test, a test renamed, a modified workflow, a changed `[tool.*]` table and an added
`pytest.ini` are each found; a test added, a document changed and a dependency added are not. The
real checkout is skipped, with the reason printed, where git or the base is missing.
"""

import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Final

import pytest

from tests.support.paths import REPO_ROOT

BASE_TAG: Final = "wave-a-base"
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
# The allow-list of paths under the guarded folders that the build may delete or modify, each with
# its reason. It is empty: the stubs the plan names are all under src/.
ALLOWED: Final[dict[str, str]] = {}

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


def has_ref(repo: Path, ref: str) -> bool:
    done = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        cwd=repo,
        env={"PATH": _path(), "HOME": str(repo), "GIT_CONFIG_GLOBAL": "/dev/null"},
        capture_output=True,
        check=False,
        timeout=GIT_TIMEOUT_S,
    )
    return done.returncode == 0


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


# --- the real checkout ----------------------------------------------------------------------------


def _base_for(ref: str) -> str:
    return ref if ref == BASE_TAG else git(REPO_ROOT, "merge-base", ref, "HEAD").strip()


@pytest.fixture(params=[BASE_TAG, "main"])
def base(request: pytest.FixtureRequest) -> str:
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("the folder is not a git checkout, or git is not installed")
    ref: str = request.param
    if not has_ref(REPO_ROOT, ref):
        pytest.skip(f"the checkout has no {ref!r} to compare with")
    return _base_for(ref)


def test_no_test_and_no_workflow_was_deleted_or_modified(base: str) -> None:
    found = [
        (status, path) for status, path in guarded_changes(REPO_ROOT, base) if path not in ALLOWED
    ]
    assert found == []


def test_the_allow_list_is_empty_because_the_stubs_of_the_plan_are_all_under_src() -> None:
    assert ALLOWED == {}


def test_the_tool_tables_of_pyproject_are_those_of_the_base(base: str) -> None:
    assert tool_tables_differ(REPO_ROOT, base) is False


def test_no_file_that_overrides_the_tool_tables_was_added_or_changed(base: str) -> None:
    assert override_changes(REPO_ROOT, base) == []


def test_the_base_and_the_guarded_folders_are_the_ones_the_contract_names() -> None:
    assert BASE_TAG == "wave-a-base"
    assert GUARDED == ("tests", ".github")
    assert PYPROJECT == "pyproject.toml"
