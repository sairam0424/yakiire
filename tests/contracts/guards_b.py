"""Reading git for the diff-hygiene guards A2 to A4 (and IC-20) of the acceptance script.

Every function takes the repository and the base to compare with, and reads `git diff
BASE...HEAD` (the changes of this branch since it left BASE). Which base that is for this checkout
is decided by `tests/contracts/diff_base.py` (the merge base with the nearer of `origin/main` and
`main`, else the tag `wave-a-base`); nothing here names a base. Nothing here writes to the
repository it is asked about; `init_repo`, `commit_all` and `tag_here` exist for the tests, which
build a throwaway repository below `tmp_path`, and so do `commit_gap`, `exists_at`, `tracked_paths`
and `landed_clone` (a throwaway CLONE of a repository, in which `origin/main` is moved to HEAD),
whose run of pytest `landing_problem` judges; `planning_files` finds the planning folder that sits
above a checkout of the owner's, where there is one.

Git is started with the user and system configuration switched off, so the diff does not depend on
the machine (`diff.renames`, quoting of paths, hooks). Renames are switched off too: a moved test
shows as a delete and an add, so it cannot hide from `--diff-filter`.

A modified file under tests/ is excused only when the caller passes it as an approved test edit
(`is_approved_test_edit`: the owner's list of `tests/contracts/owner_approved_edits.py`, decision
OD7). A file that was deleted, renamed away or retyped, and any file under .github/, never is.

A file that is only added is not an edit, with one exception that no list excuses: a file named
like one of `JUDGE_FILE_NAMES` (a `conftest.py`, a pytest configuration file), in any folder and in
any case, or a `pyproject.toml` below the root (`is_judge_file`: pytest takes the first of its
configuration files that it finds walking up from the arguments of a run, and a `pyproject.toml`
with a pytest table is one, so one that is not the root file is refused whatever it holds),
changes how every test below it is collected and run, so `judge_file_changes` (the changes since
the base) and `checkout_judge_file_changes` (the checkout as it is) report it added, modified,
deleted or retyped, and `describe_changes` names it for the message of a failure. Not refused: the
root `pyproject.toml` (the tool-table guards of IC-20 and A3 read it), a `ruff.toml` or `mypy.ini`
below the root (neither decides how the tests are found or run); a deliberate edit of this module is
the owner's review to catch. A lane that needs a file named `pyproject.toml` as a fixture builds it
below `tmp_path` when the test runs, as the tests of wave A do; none is tracked in the repository.

What that refusal does not stop (the residual, shown in `test_judge_j3_ignored_modules.py`).
`refuse_judge_file_changes` runs when the test modules of IC-20 and A2 are imported, so it stops a
`conftest.py` that skips or deselects tests (those modules are still imported, and the error ends
the run at collection). It cannot stop a `conftest.py` that keeps them from being imported at all,
by naming them in `collect_ignore`, `collect_ignore_glob` or a `pytest_ignore_collect` hook: a
`conftest.py` is code that runs first, in the same process, and `pytest tests/contracts` then ends
with 0 and none of those tests collected. That is a deliberate act, and a review of the diff sees
it as an added `conftest.py`. What closes it is the same call in a module that every test passes
through: `refuse_judge_file_changes` in `tests/__init__.py`, which pytest imports before it imports
a `conftest.py` below `tests/` (a later judge step for the owner, since it edits a file under
tests/; that test file runs the call in a throwaway clone and does not apply it). The same is true
of a `pyproject.toml` below the root whose pytest table has an `addopts` that ignores the guard
modules (`test_judge_j3_nested_pyproject.py`): a run that starts below it is configured by it and
ends with 0, while the run of the gate, which reads the root configuration, stops at the guard
modules with the file named.

No guard that runs in the test process is proof against code that the same diff adds and that runs
before the guard modules are imported, or beside them: a `conftest.py`, a `collect_ignore`, a module
named in `pytest_plugins`, a rebinding of a guard function. The `pytest_plugins` route needs no
`conftest.py`: a new test module that sets `pytest_plugins = [...]` and a new plain module with a
`pytest_collection_modifyitems` hook that marks every test as skipped (or removes the guard tests)
end `pytest` with 0 and every guard test skipped, and no file of it is one of `JUDGE_FILE_NAMES`,
so nothing here refuses it and the call in `tests/__init__.py` does not stop the `pytest_plugins`
route either (`test_judge_j3_ignored_modules.py` runs it in a throwaway clone; those rows turn red
on purpose when a later step closes the route). No further refusal was added for it: any one is
answered by the next module that the diff adds. The gate for the adversarial case is the owner's
review of the diff (a new module that names a plugin or defines such a hook is in it), the later
step that moves the call to `tests/__init__.py`, and a check outside the test process, such as a
step of the workflow that reads the diff itself, which code that pytest runs cannot rebind.
"""

import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Container, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

GIT_TIMEOUT_S: Final = 60
PLANNING_FOLDER: Final = "scratch-pad"
PLANNING_SUBFOLDER: Final = "yakiire-wave-2"
RED_SET_NAME: Final = "RED-SET.md"
PLAN_NAME: Final = "PLAN-W2.json"
NO_PLANNING: Final = f"no {PLANNING_FOLDER}/ with {PLANNING_SUBFOLDER}/{RED_SET_NAME}"
# A line of the short summary of `pytest -rp`: the id of a test that passed, `PASSED path::name`.
PASSED_LINE: Final = re.compile(r"^PASSED ([^\s:]+)::", re.MULTILINE)
TAIL_CHARS: Final = 4000
TESTS_PREFIX: Final = "tests/"
WORKFLOWS_PREFIX: Final = ".github/"
MODIFIED: Final = "M"

# The five stubs the lanes replace, and the four files of the docs wave: all that may be modified
# since the tag, apart from what each lane adds as new files.
LANE_STUBS: Final = frozenset(
    {
        "src/yakiire/core/lint/__init__.py",
        "src/yakiire/core/lint/cli_lint.py",
        "src/yakiire/core/skillfmt/__init__.py",
        "src/yakiire/security/__init__.py",
        "src/yakiire/security/cli.py",
    }
)
DOC_FILES: Final = frozenset({"README.md", "CHANGELOG.md", "SECURITY.md", "src/yakiire/cli.py"})
# A2 of the acceptance script: what may be modified since `main`.
A2_ALLOWED_VS_MAIN: Final = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "src/yakiire/cli.py",
        "src/yakiire/core/__init__.py",
        "src/yakiire/core/clock.py",
        "README.md",
        "CHANGELOG.md",
        "SECURITY.md",
        # Temporary (OD24, 28 December 2026): the move of the folder hash to
        # yakiire-tree-sha256-v2 and the sentence of NOTICE that names the algorithm. A follow-up
        # pull request removes both.
        "src/yakiire/core/folderhash.py",
        "NOTICE",
    }
)
# A3 of the acceptance script, and the files the lanes may not touch at all: against `main` too,
# since wave A is on `origin/main` (0399207) and nothing is left of what the base of the wave
# changed against the main of that time (J3, the owner's answer of 12 December 2026).
PROTECTED: Final = (
    ".github/",
    "src/yakiire/core/store_schema.sql",
    "src/yakiire/core/redact.py",
    "pyproject.toml",
    "uv.lock",
    ".gitattributes",
)
# A3 of the acceptance script, less core/folderhash.py for one change only (OD24, 28 December
# 2026: the folder hash moved to yakiire-tree-sha256-v2, and a follow-up pull request puts the file
# back): the three files that no branch may touch.
A3_PATHS: Final = (
    "src/yakiire/core/store_schema.sql",
    "src/yakiire/core/redact.py",
    ".github/workflows/ci.yml",
)
# A4: the two requirement lines the base added.
EXPECTED_DEPENDENCIES_ADDED: Final = frozenset(
    {"markdown-it-py>=4.3,<5", "ruamel-yaml>=0.19,<0.20"}
)
# The files, by their last name part in lower case (pytest finds `Conftest.py` on a disk that does
# not tell the cases apart), that decide how the tests are found, hooked and run: `conftest.py`,
# the six files that pytest 9 reads for its configuration besides `pyproject.toml`, and the file of
# the coverage run. One of them that is added or changed, in any folder, is refused. So is a
# `pyproject.toml` that is not the root one (`is_judge_file`): the root file is the one that the
# tool-table guards of IC-20 and A3 read, and pytest reads one below it first for a run that starts
# there.
ROOT_PYPROJECT: Final = "pyproject.toml"
JUDGE_FILE_NAMES: Final = frozenset(
    {
        "conftest.py",
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "tox.ini",
        "setup.cfg",
        ".coveragerc",
    }
)
JUDGE_FILE_STATUSES: Final = "ADMT"
STATUS_WORDS: Final = {"A": "added", "M": "modified", "D": "deleted", "T": "changed in type"}


class GuardError(Exception):
    """A git command that failed, with what it said."""


@dataclass(frozen=True, slots=True)
class Change:
    """One path of a diff and its status letter (A added, M modified, D deleted, T type changed)."""

    status: str
    path: str


def _environment() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_AUTHOR_NAME": "guard",
        "GIT_AUTHOR_EMAIL": "guard@example.invalid",
        "GIT_COMMITTER_NAME": "guard",
        "GIT_COMMITTER_EMAIL": "guard@example.invalid",
        "LC_ALL": "C",
    }


def git(repo: Path, *args: str) -> str:
    """The standard output of `git -C repo args`; GuardError when it exits with anything but 0."""
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        env=_environment(),
        timeout=GIT_TIMEOUT_S,
        check=False,
    )
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip()
        raise GuardError(f"git {' '.join(args)} ended with {done.returncode}: {said}")
    return done.stdout.decode("utf-8", "replace")


def unavailable(repo: Path, base: str) -> str | None:
    """Why the guards cannot run against `base`, or None when they can: git is missing, `repo` is
    no repository, `base` is not in it (a clone without tags), or it shares no history with HEAD."""
    if shutil.which("git") is None:
        return "git is not installed"
    try:
        git(repo, "rev-parse", "--git-dir")
    except GuardError:
        return f"{repo} is not a git repository"
    try:
        git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    except GuardError:
        return f"{base} is not in this repository (a clone without tags or without that branch)"
    try:
        git(repo, "merge-base", base, "HEAD")
    except GuardError:
        return f"{base} and HEAD share no history (a shallow clone)"
    return None


def _name_status(out: str) -> tuple[Change, ...]:
    """The changes of the output of `git diff --name-status -z` (renames off)."""
    fields = out.split("\0")[:-1]
    return tuple(Change(fields[i], fields[i + 1]) for i in range(0, len(fields), 2))


def changes(repo: Path, base: str, filters: str = "DMT") -> tuple[Change, ...]:
    """The paths of `base...HEAD` whose status is one of the letters of `filters`, renames off."""
    out = git(
        repo,
        "diff",
        "--name-status",
        "-z",
        "--no-renames",
        f"--diff-filter={filters}",
        f"{base}...HEAD",
    )
    return _name_status(out)


def is_judge_file(path: str) -> bool:
    """True when the last part of `path`, in lower case, is one of `JUDGE_FILE_NAMES`, or is
    `pyproject.toml` and `path` is not exactly `pyproject.toml` (the root file: one below it, or the
    root one in another case, is a file that pytest may read first)."""
    name = PurePosixPath(path).name.lower()
    if name == ROOT_PYPROJECT:
        return path != ROOT_PYPROJECT
    return name in JUDGE_FILE_NAMES


def judge_file_changes(repo: Path, base: str) -> tuple[Change, ...]:
    """The files of `JUDGE_FILE_NAMES` and the `pyproject.toml` below the root (`is_judge_file`), in
    any folder, that were added, modified, deleted or retyped since `base` (`base...HEAD`: what
    `main` changed and the branch merged is not one)."""
    return tuple(c for c in changes(repo, base, JUDGE_FILE_STATUSES) if is_judge_file(c.path))


def checkout_judge_file_changes(repo: Path, base: str) -> tuple[Change, ...]:
    """The same, in the checkout as it is: committed, staged, changed in the working tree, or not
    yet added to git (a file that git ignores is not one, a `.venv` holds many)."""
    tracked = _name_status(
        git(
            repo,
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            f"--diff-filter={JUDGE_FILE_STATUSES}",
            base,
        )
    )
    new = git(repo, "ls-files", "-z", "--others", "--exclude-standard")
    untracked = tuple(Change("A", path) for path in new.split("\0") if path)
    return tuple(c for c in (*tracked, *untracked) if is_judge_file(c.path))


def refuse_judge_file_changes(repo: Path) -> None:
    """Raise a GuardError that names each file when a judge file (`is_judge_file`: one of
    `JUDGE_FILE_NAMES`, or a `pyproject.toml` below the root) was added or changed in the checkout
    of `repo` since its diff base; do nothing when there is no base to compare with.

    The test modules of IC-20 and A2 call it when they are IMPORTED, besides their own tests: a
    `conftest.py` that marks every test as skipped skips those tests as well, and pytest then ends
    with 0 and everything skipped, while an error at collection cannot be skipped that way.

    The residual (module docstring): a `conftest.py` that keeps those modules from being imported,
    by naming them in `collect_ignore_glob`, `collect_ignore` or `pytest_ignore_collect`, is not
    stopped by a call that lives in them; the same call in `tests/__init__.py` would stop it. Code
    that is no judge file is not stopped by either, a module named in `pytest_plugins` for one: the
    gate for that is the owner's review of the diff and a check outside the test process."""
    from tests.contracts.diff_base import resolve_diff_base  # which imports this module

    base = resolve_diff_base(repo).base
    if base is None:
        return
    found = checkout_judge_file_changes(repo, base.sha)
    if found:
        raise GuardError(
            f"a file that decides how the tests run was added or changed since the diff base "
            f"{base.label}: {describe_changes(found)}"
        )


def describe_changes(found: Iterable[Change]) -> str:
    """Each path of `found` and what happened to it, for the message of a failure."""
    return ", ".join(
        f"{c.path} ({STATUS_WORDS.get(c.status, f'status {c.status}')})" for c in found
    )


def is_approved_test_edit(status: str, path: str, approved: Container[str]) -> bool:
    """True for a test that the owner approved to be modified: a file under tests/ that is listed
    in `approved` and whose status is a plain modification. A deleted, renamed away or retyped
    file is never one, and a file under .github/ is never one, whatever `approved` holds."""
    return status == MODIFIED and path.startswith(TESTS_PREFIX) and path in approved


def is_unexpected(change: Change, allowed: Container[str], approved_tests: Container[str]) -> bool:
    """True when `change` is blamed. Whatever is not a plain modification is; so is any path under
    .github/; a path under tests/ is unless it is an approved test edit (`allowed` does not excuse
    it); any other path is unless `allowed` names it: a file of `allowed` may be modified, never
    deleted."""
    if change.status != MODIFIED or change.path.startswith(WORKFLOWS_PREFIX):
        return True
    if change.path.startswith(TESTS_PREFIX):
        return not is_approved_test_edit(change.status, change.path, approved_tests)
    return change.path not in allowed


def unexpected_changes(
    repo: Path,
    base: str,
    allowed: frozenset[str],
    approved_tests: Container[str] = frozenset(),
) -> tuple[Change, ...]:
    """The deleted, modified or retyped paths since `base` that are blamed (`is_unexpected`):
    `allowed` excuses a modified file outside tests/ and .github/, `approved_tests` (the owner's
    list, `tests/contracts/owner_approved_edits.py`) excuses a modified file under tests/."""
    return tuple(
        change for change in changes(repo, base) if is_unexpected(change, allowed, approved_tests)
    )


def protected_changes(
    repo: Path, base: str, protected: tuple[str, ...] = PROTECTED
) -> tuple[str, ...]:
    """The paths below the protected ones that differ since `base` in any way, an added file too."""
    out = git(repo, "diff", "--name-only", "-z", "--no-renames", f"{base}...HEAD", "--", *protected)
    return tuple(sorted(path for path in out.split("\0") if path))


def _table(document: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = document.get(key, {})
    return value if isinstance(value, Mapping) else {}


def _without_requirements(project: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in project.items() if key != "dependencies"}


def _requirements(project: Mapping[str, object]) -> frozenset[str]:
    value = project.get("dependencies", [])
    return frozenset(str(item) for item in value) if isinstance(value, list) else frozenset()


def pyproject_problems(
    repo: Path, base: str, allowed: frozenset[str] = EXPECTED_DEPENDENCIES_ADDED
) -> tuple[str, ...]:
    """What changed in pyproject.toml since `base` apart from the requirement lines in `allowed`:
    a `[tool.*]` table, any other table, another field of `[project]`, a requirement removed or
    added that `allowed` does not name."""
    mark = git(repo, "merge-base", base, "HEAD").strip()
    before = tomllib.loads(git(repo, "show", f"{mark}:pyproject.toml"))
    after = tomllib.loads(git(repo, "show", "HEAD:pyproject.toml"))
    problems: list[str] = []
    if before.get("tool") != after.get("tool"):
        problems.append("a [tool.*] table changed")
    for key in sorted((set(before) | set(after)) - {"tool", "project"}):
        if before.get(key) != after.get(key):
            problems.append(f"[{key}] changed")
    old_project, new_project = _table(before, "project"), _table(after, "project")
    others = _without_requirements
    if others(old_project) != others(new_project):
        problems.append("[project] changed outside its requirements")
    old_requirements, new_requirements = _requirements(old_project), _requirements(new_project)
    for line in sorted(old_requirements - new_requirements):
        problems.append(f"requirement removed: {line}")
    for line in sorted(new_requirements - old_requirements - allowed):
        problems.append(f"requirement added that the plan does not name: {line}")
    return tuple(problems)


# --- for the tests: a throwaway repository ------------------------------------------------------


def init_repo(path: Path) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q", "--initial-branch=main")
    return path


def commit_all(repo: Path, message: str, *, allow_empty: bool = False) -> None:
    git(repo, "add", "-A")
    extra = ["--allow-empty"] if allow_empty else []
    git(repo, "commit", "-q", "--no-verify", "--no-gpg-sign", *extra, "-m", message)


def tag_here(repo: Path, name: str) -> None:
    git(repo, "tag", name)


# --- for the tests of the owner's lists: a pinned commit, a clone where the branch has landed ----


def succeeds(repo: Path, *args: str) -> bool:
    """True when `git -C repo args` exits with 0."""
    try:
        git(repo, *args)
    except GuardError:
        return False
    return True


def exists_at(repo: Path, rev: str, path: str) -> bool:
    """True when `path` is in the tree of `rev` (git cat-file -e REV:PATH)."""
    return succeeds(repo, "cat-file", "-e", f"{rev}:{path}")


def tracked_paths(repo: Path, rev: str) -> frozenset[str]:
    """Every path of the tree of `rev`."""
    out = git(repo, "ls-tree", "-r", "--name-only", "-z", rev)
    return frozenset(path for path in out.split("\0") if path)


@dataclass(frozen=True, slots=True)
class CommitGap:
    """Why a commit cannot be read in a clone, and whether that is a reason to skip (no git, no
    repository, a shallow clone) or to fail (the history is whole and the id is not in it)."""

    reason: str
    may_skip: bool


def commit_gap(repo: Path, commit: str) -> CommitGap | None:
    """None when `commit` is a commit of `repo`; else why it is not."""
    if shutil.which("git") is None:
        return CommitGap("git is not installed", True)
    if not succeeds(repo, "rev-parse", "--git-dir"):
        return CommitGap(f"{repo} is not a git repository", True)
    if succeeds(repo, "cat-file", "-e", f"{commit}^{{commit}}"):
        return None
    shallow = git(repo, "rev-parse", "--is-shallow-repository").strip() == "true"
    why = "a shallow clone, which may not hold it" if shallow else "a whole clone: the pin is wrong"
    return CommitGap(f"the commit {commit} is not in {repo}, {why}", shallow)


def landed_clone(repo: Path, work: Path) -> Path:
    """A throwaway clone of the HEAD of `repo` below `work` in which `origin/main` is HEAD itself:
    the branch as it is once it has landed, so that every diff base is HEAD and every diff empty."""
    clone = work / "checkout"
    git(work, "clone", "--quiet", str(repo), str(clone))
    git(clone, "update-ref", "refs/remotes/origin/main", "HEAD")
    return clone


def landing_problem(
    done: subprocess.CompletedProcess[str], planning_beside: bool, files: Iterable[str] = ()
) -> str | None:
    """Why a `pytest -rsp` run of `files` in a landed clone is not clean, or None: it passed
    something, failed nothing, showed a passed test of each of `files` (a run that was handed
    fewer files than it should have been would still pass), and skipped only for the missing
    planning folder, where none is beside the clone. What it says of a run that failed is the end
    of its output without the list of the tests that passed, which would push the failure out."""
    lines = done.stdout.splitlines()
    skips = [line for line in lines if line.startswith("SKIPPED")]
    if done.returncode != 0 or " passed" not in done.stdout:
        return "\n".join(line for line in lines if not PASSED_LINE.match(line))[-TAIL_CHARS:]
    unshown = sorted(set(files) - set(PASSED_LINE.findall(done.stdout)))
    if unshown:
        return f"no passed test is shown for: {', '.join(unshown)}"
    if any(NO_PLANNING not in line for line in skips):
        return f"a skip that is not the missing planning folder: {skips}"
    if bool(skips) == planning_beside:
        return f"{len(skips)} skips, planning folder beside the clone: {planning_beside}"
    return None


def planning_files(start: Path) -> tuple[Path, Path] | None:
    """RED-SET.md and PLAN-W2.json of the first `scratch-pad/yakiire-wave-2/` above `start`."""
    for folder in start.parents:
        planning = folder / PLANNING_FOLDER
        red_set = planning / PLANNING_SUBFOLDER / RED_SET_NAME
        plan = planning / PLANNING_SUBFOLDER / PLAN_NAME
        if red_set.is_file() and plan.is_file():
            return red_set, plan
    return None
