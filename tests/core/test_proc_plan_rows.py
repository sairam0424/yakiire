"""core.proc, review finding PROC-2, fix round: the allow-list holds what the section plans run.

The first table held only what the review named. The plans of S02 (GitRunner, CI, release, the
GitHub port, the pull-request port) and S03 (the exclude block, sync) start more `git` and `gh`
calls through core.proc, and a lane cannot add a row to a module that is not its own. Each row
added for them has its tests here: the call a plan names must pass, and the dangerous form of the
same subcommand must not. `test_every_row_added_for_the_plans_has_its_case` turns red when a row is
added without a case here.
"""

from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import wait_until
from tests.core.test_proc_arguments import ENTRIES, accepted, via_exec, via_run, via_spawn
from yakiire.core import proc

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER = "fedcba9876543210fedcba9876543210fedcba98"
FIRST_ROUND_ROWS = {
    ("git", "clone"),
    ("git", "fetch"),
    ("git", "ls-remote"),
    ("git", "archive"),
    ("git", "rev-parse"),
    ("git", "init"),
    ("gh", "attestation", "verify"),
    ("gh", "api"),
}
# row -> (arguments after the subcommand that the plans run, forms of the same row that must fail)
ROW_CASES: dict[tuple[str, ...], tuple[list[str], list[list[str]]]] = {
    # S02 G1 show(ref, path, max_bytes), S02 load_config(ref=)
    ("git", "show"): (
        ["--end-of-options", f"{SHA}:plugins/a/SKILL.md"],
        [
            ["--output=/tmp/x", "--end-of-options", SHA],
            ["--ext-diff", "--end-of-options", SHA],
            ["--textconv", "--end-of-options", SHA],
            ["--end-of-options", "--output=/tmp/x"],
            [f"{SHA}:plugins/a/SKILL.md"],
        ],
    ),
    # S02 G1 ls_tree
    ("git", "ls-tree"): (
        ["-r", "-z", "--long", "--end-of-options", SHA],
        [["--format=%(path)", "--", SHA], ["--abbrev=4", "--", SHA], ["-r", SHA]],
    ),
    # S02 G1 diff_name_status -z, S02 C1 changed-plugin detection
    ("git", "diff"): (
        ["--name-status", "-z", "--diff-filter=DM", "--end-of-options", f"{SHA}...{OTHER}"],
        [
            ["--output=/tmp/x", "--end-of-options", SHA],
            ["--ext-diff", "--end-of-options", SHA],
            ["--no-index", "--", "/etc/hosts", "/etc/passwd"],
            ["--diff-filter", "--end-of-options", SHA],
        ],
    ),
    # S03 K-S03-2 probe: `git status --porcelain` stays clean
    ("git", "status"): (
        ["--porcelain", "-z"],
        [["--porcelain=v2"], ["--ignore-submodules"], ["--", "-x"], ["--untracked-files=all"]],
    ),
    # S02 G1 show(ref, path, max_bytes): the size is read before the blob is
    ("git", "cat-file"): (
        ["-s", "--", f"{SHA}:plugins/a/SKILL.md"],
        [["--textconv", "--", SHA], ["--filters", "--", SHA], ["--batch"], ["--batch-check"]],
    ),
    # S02 Y1 fetch step walks the release first-parent history, bounded
    ("git", "rev-list"): (
        ["--first-parent", "--max-count=50", "--end-of-options", SHA],
        [["--output=/tmp/x", "--", SHA], ["--exec=/tmp/p", "--", SHA], ["--all"]],
    ),
    # S02 G1 hash_object (the temporary-index release tree)
    ("git", "hash-object"): (
        ["-w", "--stdin"],
        [["--path=x", "--stdin"], ["--stdin-paths"], ["-t", "tree", "--stdin"], ["-w", "/etc/x"]],
    ),
    # S02 R1 temporary GIT_INDEX_FILE: read the main tree into it ...
    ("git", "read-tree"): (
        ["--end-of-options", SHA],
        [["-m", "-u", "--", SHA], ["--prefix=x/", "--", SHA], ["--index-output=/tmp/x", "--", SHA]],
    ),
    # ... add the two generated blobs ...
    ("git", "update-index"): (
        ["--add", "--cacheinfo", f"100644,{SHA},index.json"],
        [
            ["--cacheinfo", "--add"],
            ["--chmod=+x", "index.json"],
            ["--assume-unchanged", "x"],
            ["--add", "--cacheinfo=--evil"],
        ],
    ),
    # ... write the tree ...
    ("git", "write-tree"): (
        [],
        [["--prefix=x/"], ["--missing-ok", "--", "x"]],
    ),
    # ... and commit it with two parents
    ("git", "commit-tree"): (
        ["-p", SHA, "-p", OTHER, "-m", "release", "--end-of-options", SHA],
        [["-S", "--", SHA], ["--gpg-sign=x", "--", SHA], ["-F", "/etc/x", "--", SHA], ["-p", "-x"]],
    ),
    # S02 R1 tags <plugin>--v<version>, tag_exists, tag_commit
    ("git", "tag"): (
        ["--", "plugin--v1.0.0", SHA],
        [["-f", "--", "t", SHA], ["-d", "--", "t"], ["-s", "--", "t"], ["-u", "k", "--", "t"]],
    ),
    # S02 R1 fast-forward push of the release branch and the tags
    ("git", "push"): (
        ["--porcelain", "--atomic", "--", "origin", "refs/heads/release:refs/heads/release"],
        [
            ["--force", "--", "origin", "r"],
            ["-f", "--", "origin", "r"],
            ["--force-with-lease", "--", "origin", "r"],
            ["--delete", "--", "origin", "r"],
            ["--mirror", "--", "origin"],
            ["--tags", "--", "origin"],
            ["--receive-pack=/tmp/p", "--", "origin", "r"],
            ["--exec=/tmp/p", "--", "origin", "r"],
            ["--", "origin", "+refs/heads/release:refs/heads/release"],
            ["--end-of-options", "origin", "+r"],
            ["--", "origin", ":refs/heads/release"],
            ["--", "origin", "refs/heads/r:refs/heads/r", "--force"],
        ],
    ),
    # S02 U1 `--open-pr` behind a port: `gh pr create`
    ("gh", "pr", "create"): (
        ["--draft", "--title", "t", "--body", "b", "--base", "main", "--head", "feat/x", "--repo"]
        + ["o/r"],
        [
            ["--web"],
            ["--body-file", "/etc/hosts"],
            ["--fill"],
            ["--editor"],
            ["--title", "--web"],
            ["--end-of-options", "x"],
        ],
    ),
}
# options added to rows of the first round: the call a plan names and a form that stays refused
OPTION_CASES = [
    pytest.param(
        "git", ["rev-parse", "--git-path", "info/exclude"], True, id="s03-exclude-block-path"
    ),
    pytest.param("git", ["rev-parse", "--git-path=info/exclude"], True, id="s03-glued-git-path"),
    pytest.param("git", ["rev-parse", "--git-path", "--upload-pack=x"], False, id="dashed-path"),
    pytest.param("git", ["rev-parse", "--verify", "--end-of-options", SHA], True, id="s02-verify"),
    pytest.param(
        "git",
        ["archive", "--format=tar", "--prefix=r/", "--end-of-options", SHA, "--", "x"],
        False,
        id="s02-archive-second-marker",
    ),
    pytest.param(
        "git",
        ["archive", "--format=tar", "--prefix=r/", "--end-of-options", SHA],
        True,
        id="s02-archive-prefix",
    ),
    pytest.param("git", ["archive", "--remote=x", "--end-of-options", SHA], False, id="remote"),
    pytest.param(
        "gh",
        ["api", "--paginate", "--slurp", "--include", "--", "repos/o/r/pulls/1/reviews"],
        True,
        id="s02-h1-flags",
    ),
    pytest.param("gh", ["api", "--silent", "--jq", ".[]", "--", "repos/o/r"], True, id="jq"),
    pytest.param("gh", ["api", "--header", "x:y", "--", "repos/o/r"], False, id="header"),
    pytest.param("gh", ["api", "-f", "a=b", "--", "repos/o/r"], False, id="field"),
]
ROWS = sorted(ROW_CASES.items(), key=lambda row: row[0])
ROW_IDS = [" ".join(key) for key, _case in ROWS]


def test_every_row_added_for_the_plans_has_its_case() -> None:
    assert set(proc.ARGUMENT_RULES) - FIRST_ROUND_ROWS == set(ROW_CASES)
    assert set(proc.ARGUMENT_RULES) >= FIRST_ROUND_ROWS


@pytest.mark.parametrize(("key", "case"), ROWS, ids=ROW_IDS)
def test_the_call_a_plan_runs_passes(key: tuple[str, ...], case: Any, tmp_path: Path) -> None:
    good, _bad = case
    assert accepted(key[0], [*key[1:], *good], tmp_path)


@pytest.mark.parametrize(("key", "case"), ROWS, ids=ROW_IDS)
def test_the_dangerous_forms_of_a_row_are_refused(
    key: tuple[str, ...], case: Any, tmp_path: Path
) -> None:
    _good, bad = case
    for tail in bad:
        assert not accepted(key[0], [*key[1:], *tail], tmp_path), tail


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    ("key", "tail"),
    [
        pytest.param(key, bad, id=f"{' '.join(key)}-{index}")
        for key, (_good, cases) in ROWS
        for index, bad in enumerate(cases)
        if key == ("git", "push")
    ],
)
def test_a_refused_push_starts_nothing_through_any_entry_point(
    entry: Any, key: tuple[str, ...], tail: list[str], tmp_path: Path
) -> None:
    with pytest.raises(proc.ProcRefused):
        entry(key[0], [*key[1:], *tail], tmp_path)
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize(("program", "tail", "passes"), OPTION_CASES)
def test_the_options_added_to_the_first_rows(
    program: str, tail: list[str], passes: bool, tmp_path: Path
) -> None:
    assert accepted(program, tail, tmp_path) is passes


@pytest.mark.parametrize(("key", "case"), ROWS, ids=ROW_IDS)
def test_an_accepted_call_is_started_by_run(
    key: tuple[str, ...], case: Any, tmp_path: Path
) -> None:
    good, _bad = case
    assert via_run(key[0], [*key[1:], *good], tmp_path).returncode == 0
    assert (tmp_path / "marker").exists()


@pytest.mark.parametrize(("key", "case"), ROWS, ids=ROW_IDS)
def test_an_accepted_call_is_started_by_spawn_detached(
    key: tuple[str, ...], case: Any, tmp_path: Path
) -> None:
    good, _bad = case
    via_spawn(key[0], [*key[1:], *good], tmp_path)
    wait_until((tmp_path / "marker").exists, "the detached program to start")


@pytest.mark.parametrize(("key", "case"), ROWS, ids=ROW_IDS)
def test_an_accepted_call_reaches_the_exec_function(
    key: tuple[str, ...], case: Any, tmp_path: Path
) -> None:
    good, _bad = case
    with pytest.raises(AssertionError, match="about to be started"):
        via_exec(key[0], [*key[1:], *good], tmp_path)
