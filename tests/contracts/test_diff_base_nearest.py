"""The diff base is the nearer of `origin/main` and `main`, not `origin/main` whenever it resolves.

The finding of the verifier that this file answers (MEDIUM): `resolve_diff_base` took the merge base
with `origin/main` first and looked at `main` only when `origin/main` was missing. When
`origin/main` is the OLDER of the two (a remote ref nobody fetched since `main` moved on), the
guards blamed what `main` changed itself (its Windows CI job in `.github/workflows/ci.yml`, its
telemetry fix) on the branch again, while the acceptance script, `git diff --diff-filter=DM
main...HEAD` with the local `main`, listed nothing. The pull request merges `main` as it is, so the
local `main` is as good a reading of "main" as the remote one; the one that is further along is the
one to trust.

The reading pinned here, which refines the order of `tests/contracts/test_diff_base.py` and keeps it
in every case that file builds:

- of the merge bases of HEAD with `origin/main` and with `main`, the base is the one with the FEWER
  commits between it and HEAD (the descendant, when one is an ancestor of the other); the same
  commit, or a tie, goes to `origin/main` as before;
- a candidate that is missing or shares no history is passed over as before, and one that is not
  missing is not reported as missing when the other was chosen;
- the tag `wave-a-base` stays a fallback for when neither main gives a base; it never competes.

Every case is built in a throwaway repository below `tmp_path`.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.diff_base import MAIN, ORIGIN_MAIN, TAG, resolve_diff_base
from tests.contracts.diff_base_repos import (
    README,
    REMOTE_MAIN_REF,
    TELEMETRY,
    WORK_BRANCH,
    WORKFLOW,
    merged_branch,
    put,
    tip,
)
from tests.contracts.guards_b import changes, commit_all, git, init_repo
from tests.contracts.need_base import need_base, need_main_base
from tests.contracts.test_diff_base import not_skipped

NEAR_LINE_LENGTH: Final = 3
FAR_LINE_LENGTH: Final = 1


def stale_remote_main(tmp_path: Path) -> Path:
    """`merged_branch` with `origin/main` put back to the fork: older than `main`, which holds what
    main moved on to (the changed workflow and telemetry file that the branch merged)."""
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", REMOTE_MAIN_REF, tip(repo, f"{TAG}~1"))
    return repo


def commits_between(repo: Path, base: str) -> int:
    """How many commits HEAD has that `base` does not."""
    return int(git(repo, "rev-list", "--count", f"{base}..HEAD").strip())


def side_line(repo: Path, name: str, length: int) -> tuple[str, str]:
    """A branch off the root commit with `length` commits, and one more commit on top of it.

    Returns the last commit that HEAD will merge, and the commit with the extra one: a ref at the
    second has the first as its merge base with HEAD."""
    git(repo, "switch", "-q", "-c", name, "main")
    for number in range(length):
        put(repo, {f"{name}-{number}.txt": f"{number}\n"})
        commit_all(repo, f"{name} {number}")
    merged = tip(repo, "HEAD")
    put(repo, {f"{name}-extra.txt": "extra\n"})
    commit_all(repo, f"{name} extra")
    return merged, tip(repo, "HEAD")


@dataclass(frozen=True, slots=True)
class Lines:
    """A repository whose `work` branch merged two unrelated lines, the near one three commits long
    and the far one one commit long. A ref at the tip of a line has that line's merged commit as
    its merge base with HEAD, and neither merge base is an ancestor of the other."""

    repo: Path
    root: str
    near_merged: str
    near_tip: str
    far_merged: str
    far_tip: str


def diverged_lines(path: Path) -> Lines:
    repo = init_repo(path)
    put(repo, {"root.txt": "root\n"})
    commit_all(repo, "root")
    root = tip(repo, "HEAD")
    near_merged, near_tip = side_line(repo, "near", NEAR_LINE_LENGTH)
    far_merged, far_tip = side_line(repo, "far", FAR_LINE_LENGTH)
    git(repo, "switch", "-q", "-c", WORK_BRANCH, "main")
    put(repo, {"work.txt": "work\n"})
    commit_all(repo, "work")
    git(repo, "merge", "-q", "--no-ff", "--no-edit", near_merged)
    git(repo, "merge", "-q", "--no-ff", "--no-edit", far_merged)
    return Lines(repo, root, near_merged, near_tip, far_merged, far_tip)


@pytest.mark.git
def test_the_local_main_is_the_base_when_the_remote_main_is_the_older_of_the_two(
    tmp_path: Path,
) -> None:
    repo = stale_remote_main(tmp_path)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == MAIN
    assert resolution.base.sha == tip(repo, "main")
    assert resolution.missing == ()


@pytest.mark.git
def test_the_guards_blame_nothing_that_main_changed_when_the_remote_main_is_older(
    tmp_path: Path,
) -> None:
    repo = stale_remote_main(tmp_path)
    found = {change.path for change in changes(repo, need_base(repo).sha, "DM")}
    assert {README, "pyproject.toml", "uv.lock"} <= found, "the work of the branch is still seen"
    assert WORKFLOW not in found
    assert TELEMETRY not in found
    assert found == {change.path for change in changes(repo, "main", "DM")}


@pytest.mark.git
def test_the_readings_written_against_main_are_not_skipped_on_the_nearer_main(
    tmp_path: Path,
) -> None:
    repo = stale_remote_main(tmp_path)
    assert not_skipped(need_main_base, repo).source == MAIN
    assert not_skipped(need_base, repo).source == MAIN


@pytest.mark.git
@pytest.mark.parametrize("remote_is_the_near_one", [True, False])
def test_of_two_unrelated_merge_bases_the_one_with_fewer_commits_to_head_is_the_base(
    tmp_path: Path, remote_is_the_near_one: bool
) -> None:
    lines = diverged_lines(tmp_path / "repo")
    repo = lines.repo
    assert git(repo, "merge-base", lines.near_merged, lines.far_merged).strip() == lines.root
    assert commits_between(repo, lines.near_merged) < commits_between(repo, lines.far_merged)
    remote, local = (lines.near_tip, lines.far_tip)
    if not remote_is_the_near_one:
        remote, local = local, remote
    git(repo, "update-ref", REMOTE_MAIN_REF, remote)
    git(repo, "update-ref", "refs/heads/main", local)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == (ORIGIN_MAIN if remote_is_the_near_one else MAIN)
    assert resolution.base.sha == lines.near_merged


@pytest.mark.git
def test_the_tag_never_beats_a_main_even_when_it_is_nearer_than_both(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    fork = tip(repo, f"{TAG}~1")
    git(repo, "update-ref", REMOTE_MAIN_REF, fork)
    git(repo, "update-ref", "refs/heads/main", fork)
    assert commits_between(repo, TAG) < commits_between(repo, fork)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == ORIGIN_MAIN
    assert resolution.base.sha == fork


@pytest.mark.git
def test_a_missing_local_main_is_not_reported_when_the_remote_main_gave_the_base(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", "-d", "refs/heads/main")
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == ORIGIN_MAIN
    assert resolution.missing == ()
    assert resolution.reason == ""


@pytest.mark.git
def test_a_bare_repository_has_a_base_because_only_the_git_data_is_read(tmp_path: Path) -> None:
    source = merged_branch(tmp_path / "source")
    bare = tmp_path / "bare.git"
    git(source, "clone", "-q", "--bare", str(source), str(bare))
    resolution = resolve_diff_base(bare)
    assert resolution.base is not None
    assert resolution.base.source == MAIN
    assert resolution.base.sha == tip(source, "main")
