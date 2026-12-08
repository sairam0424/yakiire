"""The diff base of the guards that read git (IC-20 and A2 to A4 of the acceptance script).

The contract text (PLAN.json, `rules_or_behaviours`, part D, and the acceptance script):

    IC-20 Judge not weakened: `git diff --diff-filter=DM main...HEAD` lists no path under tests/ or
    .github/ and no [tool.*] change (High).

    A2 `git diff --name-status --diff-filter=DM main...HEAD` ... A3 `git diff --exit-code
    main...HEAD -- ...` ... A4 `git diff main...HEAD -- pyproject.toml`

The plan names `main`; the guards used to read the tag `wave-a-base` instead. Once `origin/main` was
merged into this branch (the pull request does the same), that tag counts what `main` itself
changed (its Windows CI job, its telemetry fix) as the branch's own. The lead's decision, which
these tests pin: the diff base is, in this order,

1. the merge base of HEAD and `origin/main`, when `origin/main` resolves;
2. else the merge base of HEAD and `main`;
3. else the merge base of HEAD and the tag `wave-a-base`, when the tag exists;
4. else there is no base, and the guards skip, printing what was missing.

The resolver says which of the three it used. A candidate that is in the repository but shares no
history with HEAD (a shallow clone) is passed over like a missing one. Every case is built in a
throwaway repository below `tmp_path`; the real checkout is read by the guards themselves.
"""

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.contracts.diff_base import (
    CANDIDATES,
    MAIN,
    NO_BASE,
    ORIGIN_MAIN,
    SHA_LABEL_LENGTH,
    TAG,
    DiffBase,
    resolve_diff_base,
)
from tests.contracts.diff_base_repos import (
    A_TEST,
    README,
    REMOTE_MAIN_REF,
    SOME_SHA,
    TELEMETRY,
    WORK_BRANCH,
    WORKFLOW,
    merged_branch,
    put,
    tag_only_branch,
    tip,
)
from tests.contracts.guards_b import changes, commit_all, git, init_repo
from tests.contracts.need_base import need_base, need_main_base


def paths_since(repo: Path, base: DiffBase) -> set[str]:
    return {change.path for change in changes(repo, base.sha, "ADMT")}


def orphan_commit(repo: Path) -> str:
    """A commit that shares no history with the rest of `repo`; the checkout stays where it was."""
    here = git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    git(repo, "switch", "-q", "--orphan", "elsewhere")
    put(repo, {"other.txt": "x\n"})
    commit_all(repo, "a root of its own")
    root = tip(repo, "HEAD")
    git(repo, "switch", "-q", here)
    return root


def only_a_work_branch(tmp_path: Path) -> Path:
    """One commit on a branch called `work`: no `main`, no `origin/main`, no tag."""
    repo = init_repo(tmp_path / "repo")
    put(repo, {"a.txt": "a\n"})
    commit_all(repo, "one")
    git(repo, "branch", "-m", WORK_BRANCH)
    return repo


def test_the_candidates_are_the_remote_main_then_main_then_the_tag() -> None:
    assert (ORIGIN_MAIN, MAIN, TAG) == ("origin/main", "main", "wave-a-base")
    assert [name for name, _ref in CANDIDATES] == [ORIGIN_MAIN, MAIN, TAG]
    assert [ref for _name, ref in CANDIDATES] == [
        "refs/remotes/origin/main",
        "refs/heads/main",
        "refs/tags/wave-a-base",
    ]


def test_the_remote_main_is_used_first_and_the_base_is_its_tip_after_a_merge(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", "refs/heads/main", tip(repo, f"{TAG}~1"))
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == ORIGIN_MAIN
    assert resolution.base.sha == tip(repo, REMOTE_MAIN_REF)
    assert resolution.base.sha != tip(repo, "main")
    assert resolution.missing == ()


def test_the_local_main_is_used_when_there_is_no_remote_main(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", "-d", REMOTE_MAIN_REF)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == MAIN
    assert resolution.base.sha == tip(repo, "main")
    assert resolution.missing == (f"{ORIGIN_MAIN} is not in this repository",)


def test_the_tag_is_used_when_neither_main_is_there_and_an_annotated_tag_is_peeled(
    tmp_path: Path,
) -> None:
    repo = tag_only_branch(tmp_path / "repo")
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == TAG
    assert resolution.base.sha == tip(repo, TAG)
    assert git(repo, "cat-file", "-t", TAG).strip() == "tag"
    assert resolution.missing == (
        f"{ORIGIN_MAIN} is not in this repository",
        f"{MAIN} is not in this repository",
    )
    assert resolution.reason == (
        f"{ORIGIN_MAIN} is not in this repository; {MAIN} is not in this repository"
    )


def test_a_base_found_at_once_has_nothing_to_explain(tmp_path: Path) -> None:
    resolution = resolve_diff_base(merged_branch(tmp_path / "repo"))
    assert resolution.base is not None
    assert resolution.missing == ()
    assert resolution.reason == ""


def test_a_base_found_after_a_passed_over_candidate_says_what_was_passed_over(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", "-d", REMOTE_MAIN_REF)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.reason == f"{ORIGIN_MAIN} is not in this repository"
    assert NO_BASE not in resolution.reason


def test_a_repository_with_none_of_the_three_has_no_base_and_says_what_was_missing(
    tmp_path: Path,
) -> None:
    resolution = resolve_diff_base(only_a_work_branch(tmp_path))
    assert resolution.base is None
    for name in (ORIGIN_MAIN, MAIN, TAG):
        assert f"{name} is not in this repository" in resolution.reason
    assert "shallow or foreign checkout" in resolution.reason
    assert resolution.reason.startswith("no diff base")


def test_a_candidate_that_shares_no_history_with_head_is_passed_over(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    git(repo, "update-ref", REMOTE_MAIN_REF, orphan_commit(repo))
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == MAIN
    assert resolution.missing == (f"{ORIGIN_MAIN} and HEAD share no history",)


def test_when_every_candidate_shares_no_history_there_is_no_base(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    root = orphan_commit(repo)
    git(repo, "update-ref", REMOTE_MAIN_REF, root)
    git(repo, "update-ref", "refs/heads/main", root)
    git(repo, "tag", "-f", TAG, root)
    resolution = resolve_diff_base(repo)
    assert resolution.base is None
    assert resolution.reason.count("share no history") == 3


def test_a_repository_without_a_commit_has_no_base(tmp_path: Path) -> None:
    resolution = resolve_diff_base(init_repo(tmp_path / "empty"))
    assert resolution.base is None
    assert f"{TAG} is not in this repository" in resolution.reason


def test_a_folder_that_is_not_a_repository_has_no_base(tmp_path: Path) -> None:
    resolution = resolve_diff_base(tmp_path)
    assert resolution.base is None
    assert "is not a git repository" in resolution.reason
    assert str(tmp_path) in resolution.reason


def test_a_machine_without_git_has_no_base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)
    resolution = resolve_diff_base(tmp_path)
    assert resolution.base is None
    assert resolution.reason == "no diff base: git is not installed"


def test_after_main_was_merged_the_changes_of_main_are_not_the_changes_of_the_branch(
    tmp_path: Path,
) -> None:
    repo = merged_branch(tmp_path / "repo")
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.sha == tip(repo, "main")
    since_the_base = paths_since(repo, resolution.base)
    assert WORKFLOW not in since_the_base
    assert TELEMETRY not in since_the_base
    assert {README, "pyproject.toml", "uv.lock", ".gitattributes"} <= since_the_base


def test_the_tag_would_count_what_main_changed_as_the_work_of_the_branch(tmp_path: Path) -> None:
    repo = merged_branch(tmp_path / "repo")
    since_the_tag = {change.path for change in changes(repo, TAG, "ADMT")}
    assert {WORKFLOW, TELEMETRY} <= since_the_tag


def test_the_base_is_where_the_branch_left_main_when_main_moved_on_without_a_merge(
    tmp_path: Path,
) -> None:
    repo = init_repo(tmp_path / "repo")
    put(repo, {A_TEST: "t = 1\n", README: "r\n"})
    commit_all(repo, "fork")
    fork = tip(repo, "HEAD")
    git(repo, "switch", "-q", "-c", WORK_BRANCH)
    put(repo, {"src/work.py": "w = 1\n"})
    commit_all(repo, "work")
    git(repo, "switch", "-q", "main")
    put(repo, {README: "main moved\n"})
    commit_all(repo, "main moved")
    git(repo, "update-ref", REMOTE_MAIN_REF, "main")
    git(repo, "switch", "-q", WORK_BRANCH)
    resolution = resolve_diff_base(repo)
    assert resolution.base is not None
    assert resolution.base.source == ORIGIN_MAIN
    assert resolution.base.sha == fork
    assert paths_since(repo, resolution.base) == {"src/work.py"}


def test_the_base_says_which_candidate_it_came_from() -> None:
    assert DiffBase(ORIGIN_MAIN, SOME_SHA).label == "origin/main (merge base 0123456789ab)"
    assert DiffBase(MAIN, SOME_SHA).label == "main (merge base 0123456789ab)"
    assert DiffBase(TAG, SOME_SHA).label == "wave-a-base (merge base 0123456789ab)"
    assert len("0123456789ab") == SHA_LABEL_LENGTH


def test_only_the_tag_is_not_a_main_base() -> None:
    assert DiffBase(ORIGIN_MAIN, SOME_SHA).is_main is True
    assert DiffBase(MAIN, SOME_SHA).is_main is True
    assert DiffBase(TAG, SOME_SHA).is_main is False


def test_a_checkout_without_a_base_is_skipped_and_the_reason_is_printed(tmp_path: Path) -> None:
    with pytest.raises(pytest.skip.Exception) as skipped:
        need_base(tmp_path)
    assert "no diff base" in str(skipped.value)
    assert "is not a git repository" in str(skipped.value)


def not_skipped(chooser: Callable[[Path], DiffBase], repo: Path) -> DiffBase:
    """What `chooser` returns for `repo`; a skip there is a failure here, so that a chooser that
    skips a checkout which has a base cannot hide behind a test that reports itself skipped."""
    try:
        return chooser(repo)
    except pytest.skip.Exception:
        pytest.fail("the checkout has a diff base and was skipped")


def test_a_checkout_with_a_base_is_not_skipped(tmp_path: Path) -> None:
    base = not_skipped(need_base, merged_branch(tmp_path / "repo"))
    assert base.source == ORIGIN_MAIN


def test_the_readings_written_against_main_are_skipped_when_only_the_tag_is_there(
    tmp_path: Path,
) -> None:
    repo = tag_only_branch(tmp_path / "repo")
    assert not_skipped(need_base, repo).source == TAG
    with pytest.raises(pytest.skip.Exception) as skipped:
        need_main_base(repo)
    assert "read against main" in str(skipped.value)
    assert TAG in str(skipped.value)


def test_the_readings_written_against_main_run_when_main_is_the_base(tmp_path: Path) -> None:
    base = not_skipped(need_main_base, merged_branch(tmp_path / "repo"))
    assert base.source == ORIGIN_MAIN
