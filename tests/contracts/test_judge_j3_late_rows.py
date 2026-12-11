"""J3, item 1: the late row `LATE_TEST_EDITS` of `owner_approved_edits.py`.

The judge step of 12 December 2026. The owner answered `One judge step, all three (Recommended)` to
the question on a late allow-list row for `tests/contracts/test_docs_gap_scan_budget.py` (the docs
lane of the final review measured that a file of blank lines costs about 24 seconds per MiB, not
10, and corrected the sentence and the recorded figure in that wave-A test), the refusal of an
added or modified `conftest.py`, and the protection of `uv.lock`.

The row is NOT in `TEST_EDITS`: `test_owner_approved_edits.py` re-derives that list from RED-SET.md
and the plan and fails on a row with no source, and it must stay strict. `LATE_TEST_EDITS` holds the
rows that the owner approved AFTER the plan; each reason begins `OD7: owner-approved <date>`. What
is pinned here, on the real mappings and on throwaway repositories:

- the late rows are exactly the one row of 12 December 2026, a read-only mapping, pinned by a row
  count and a digest like the other lists; the reason of a row has the form of a late reason (the
  pattern is run on invented reasons too), and the module docstring of the data module records the
  owner's answer;
- `APPROVED_TEST_EDITS`, which the guards read, is the derived list and the late rows, and the two
  share no path; no late row is a workflow, a fixture, a support module, a helper of the judge, a
  protected file, a `conftest.py` or another file that configures the run, an absolute path or a
  path with `..` in it (the shape check is run on invented paths too);
- both guards (IC-20 and A2) accept the modification of the late row and nothing else beside it;
  the deletion of the file, its move to another name and its replacement by a link are blamed, and
  so is every other wave-A test.
"""

import os
from collections.abc import MutableMapping
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, cast

import pytest

from tests.contracts import guards_b as guards
from tests.contracts import owner_approved_edits as approved_module
from tests.contracts import test_ic_20_judge_not_weakened as ic_20
from tests.contracts import test_static_guards as static_guards
from tests.contracts.diff_base import TAG, DiffBase, resolve_diff_base
from tests.contracts.guards_b import (
    PROTECTED,
    commit_all,
    git,
    init_repo,
    tag_here,
    unexpected_changes,
)
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    LATE_DECISION,
    LATE_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    SRC_EDITS,
    TEST_EDITS,
)
from tests.contracts.test_ic_20_judge_not_weakened import guarded_changes, unapproved_changes
from tests.contracts.test_owner_approved_edits import digest

LATE_ROW: Final = "tests/contracts/test_docs_gap_scan_budget.py"
LATE_REASON: Final = (
    "OD7: owner-approved 12 December 2026, final review DOCS-3, "
    "the recorded cost of a file of blank lines"
)
OWNER_ANSWER: Final = "One judge step, all three (Recommended)"
# The digest of the one row as the owner approved it (sha256 of `path TAB reason NEWLINE`).
LATE_TEST_EDITS_DIGEST: Final = "82455638b5212dad00a4699cadc95b3da4a6e6df8a75ab9116e1e4e38096d308"
LATE_TEST_EDITS_ROWS: Final = 1
UNLISTED_TEST: Final = "tests/contracts/test_not_on_a_list.py"


def path_problems(path: str) -> list[str]:
    """What is wrong with `path` as the row of an allow-list of tests; empty when nothing is."""
    problems: list[str] = []
    posix = PurePosixPath(path)
    if posix.is_absolute():
        problems.append("absolute")
    if ".." in posix.parts:
        problems.append("traversal")
    if posix.as_posix() != path or "\\" in path or "//" in path:
        problems.append("not a clean relative path")
    if not path.startswith("tests/") or not path.endswith(".py"):
        problems.append("not a python file under tests/")
    if path.startswith(NEVER_ALLOWED_PREFIXES) or path in NEVER_ALLOWED_FILES:
        problems.append("a workflow, a fixture, a support module or a helper of the judge")
    if path.startswith(PROTECTED):
        problems.append("protected")
    if guards.is_judge_file(path):
        problems.append("a file that configures how the tests run")
    return problems


def test_the_late_rows_are_the_one_row_the_owner_approved_on_12_december_2026() -> None:
    assert dict(LATE_TEST_EDITS) == {LATE_ROW: LATE_REASON}
    assert len(LATE_TEST_EDITS) == LATE_TEST_EDITS_ROWS
    assert digest(LATE_TEST_EDITS) == LATE_TEST_EDITS_DIGEST


def test_the_late_rows_are_a_read_only_mapping() -> None:
    late = LATE_TEST_EDITS
    assert isinstance(late, MappingProxyType)
    assert not isinstance(late, dict)
    writable = cast(MutableMapping[str, str], late)
    with pytest.raises(TypeError):
        writable[UNLISTED_TEST] = LATE_REASON
    with pytest.raises(TypeError):
        del writable[LATE_ROW]
    assert not hasattr(late, "update")


def test_the_reason_of_every_late_row_names_the_owner_and_the_date_of_the_answer() -> None:
    assert LATE_TEST_EDITS
    bad = [path for path, why in LATE_TEST_EDITS.items() if not LATE_DECISION.search(why)]
    assert bad == []
    assert all(DECISION_ID.search(why) for why in LATE_TEST_EDITS.values())
    assert all("12 December 2026" in why for why in LATE_TEST_EDITS.values())


@pytest.mark.parametrize(
    "reason",
    [
        "OD7: owner-approved 12 December 2026, final review DOCS-3",
        "OD7: owner-approved 1 January 2027, a reason",
        "OD7: owner-approved 31 October 2026, a reason",
    ],
)
def test_a_late_reason_is_od7_owner_approved_a_date_and_a_reason(reason: str) -> None:
    assert LATE_DECISION.search(reason)


@pytest.mark.parametrize(
    "reason",
    [
        "OD7: the judge change approved by the owner",
        "OD1: owner-approved 12 December 2026, a reason",
        "OD7: owner-approved, a reason",
        "OD7: owner-approved 12 December 2026",
        "OD7: owner-approved 12 December 2026,",
        "OD7: owner-approved 12 December 2026, ",
        "OD7: owner-approved 12 Decembre 2026, a reason",
        "OD7: owner-approved 32 December 2026, a reason",
        "OD7: owner-approved 0 December 2026, a reason",
        "OD7: owner-approved 12 December 26, a reason",
        "OD7: Owner-approved 12 December 2026, a reason",
        "OD7:  owner-approved 12 December 2026, a reason",
        "the OD7: owner-approved 12 December 2026, a reason",
        "OD: owner-approved 12 December 2026, a reason",
        "",
    ],
)
def test_a_reason_that_is_not_of_that_form_is_not_a_late_reason(reason: str) -> None:
    assert not LATE_DECISION.search(reason)


MONTHS: Final = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


@pytest.mark.parametrize("month", MONTHS)
def test_each_month_may_date_a_late_reason(month: str) -> None:
    assert LATE_DECISION.search(f"OD7: owner-approved 12 {month} 2026, a reason")


@pytest.mark.parametrize("day", ["1", "9", "10", "19", "20", "29", "30", "31"])
def test_a_day_from_1_to_31_may_date_a_late_reason(day: str) -> None:
    assert LATE_DECISION.search(f"OD7: owner-approved {day} June 2026, a reason")


@pytest.mark.parametrize("day", ["0", "00", "05", "32", "39", "40", "99", "100"])
def test_a_day_outside_1_to_31_does_not_date_a_late_reason(day: str) -> None:
    assert not LATE_DECISION.search(f"OD7: owner-approved {day} June 2026, a reason")


@pytest.mark.parametrize("year", ["26", "202", "20260", "year"])
def test_a_year_that_is_not_four_digits_does_not_date_a_late_reason(year: str) -> None:
    assert not LATE_DECISION.search(f"OD7: owner-approved 12 June {year}, a reason")


def test_the_data_module_records_what_the_late_rows_are_and_the_words_of_the_answer() -> None:
    doc = " ".join((approved_module.__doc__ or "").split())  # the lines are wrapped
    assert "LATE_TEST_EDITS" in doc
    assert OWNER_ANSWER in doc
    assert "12 December 2026" in doc
    assert "APPROVED_TEST_EDITS" in doc


def test_the_guards_read_the_derived_list_and_the_late_rows_and_they_share_no_path() -> None:
    union = APPROVED_TEST_EDITS
    assert isinstance(union, MappingProxyType)
    assert dict(union) == {**TEST_EDITS, **LATE_TEST_EDITS}
    assert len(union) == len(TEST_EDITS) + len(LATE_TEST_EDITS)
    assert set(LATE_TEST_EDITS).isdisjoint(TEST_EDITS)
    assert set(LATE_TEST_EDITS).isdisjoint(SRC_EDITS)
    assert LATE_ROW not in TEST_EDITS, "the derivation must not see the late row"


def test_no_late_row_is_a_path_that_may_never_be_allowed() -> None:
    assert [(path, path_problems(path)) for path in LATE_TEST_EDITS] == [(LATE_ROW, [])]


@pytest.mark.parametrize(
    ("path", "problem"),
    [
        ("/etc/passwd.py", "absolute"),
        ("/tests/contracts/test_x.py", "absolute"),
        ("tests/../src/yakiire/x.py", "traversal"),
        ("tests/contracts/../../x.py", "traversal"),
        ("tests\\contracts\\test_x.py", "not a clean relative path"),
        ("tests//contracts/test_x.py", "not a clean relative path"),
        ("tests/contracts/./test_x.py", "not a clean relative path"),
        ("src/yakiire/security/text.py", "not a python file under tests/"),
        ("tests/contracts/data.txt", "not a python file under tests/"),
        (".github/workflows/ci.yml", "a workflow, a fixture, a support module or a helper"),
        ("tests/support/paths.py", "a workflow, a fixture, a support module or a helper"),
        ("tests/fixtures/sample.py", "a workflow, a fixture, a support module or a helper"),
        ("tests/contracts/ratio_b.py", "a workflow, a fixture, a support module or a helper"),
        ("tests/contracts/diff_base.py", "a workflow, a fixture, a support module or a helper"),
        ("tests/contracts/need_base.py", "a workflow, a fixture, a support module or a helper"),
        (
            "tests/contracts/diff_base_repos.py",
            "a workflow, a fixture, a support module or a helper",
        ),
        ("tests/conftest.py", "a file that configures how the tests run"),
        ("tests/security/Conftest.py", "a file that configures how the tests run"),
    ],
)
def test_a_row_that_is_absolute_climbs_out_or_names_a_judge_file_is_refused_by_the_shape_check(
    path: str, problem: str
) -> None:
    assert any(problem in found for found in path_problems(path)), path_problems(path)


def seed(tmp_path: Path) -> Path:
    """A repository holding every file of the real lists and one that is on none, tagged
    `wave-a-base`."""
    repo = init_repo(tmp_path / "repo")
    for name in (*APPROVED_TEST_EDITS, UNLISTED_TEST):
        target = repo / name  # an absolute row would replace `repo`: write nothing outside of it
        assert target.resolve().is_relative_to(repo.resolve()), (
            f"a row that leaves the repo: {name}"
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x = 1\n", encoding="utf-8")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def edit(repo: Path, *names: str) -> None:
    for name in names:
        (repo / name).write_text("x = 2\n", encoding="utf-8")


def blamed_by_ic_20(repo: Path) -> list[tuple[str, str]]:
    found = guarded_changes(repo, TAG)
    return unapproved_changes(found, APPROVED_TEST_EDITS)


def blamed_by_a2(repo: Path) -> list[tuple[str, str]]:
    found = unexpected_changes(repo, TAG, frozenset(), APPROVED_TEST_EDITS)
    return sorted((change.status, change.path) for change in found)


@pytest.mark.git
def test_both_guards_accept_the_late_row_modified_and_nothing_else_beside_it(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    edit(repo, LATE_ROW)
    commit_all(repo, "the corrected figure")
    assert blamed_by_ic_20(repo) == []
    assert blamed_by_a2(repo) == []


@pytest.mark.git
def test_every_other_wave_a_test_is_still_blamed_beside_the_late_row(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, LATE_ROW, UNLISTED_TEST)
    commit_all(repo, "two edits, one approved")
    assert blamed_by_ic_20(repo) == [("M", UNLISTED_TEST)]
    assert blamed_by_a2(repo) == [("M", UNLISTED_TEST)]


@pytest.mark.git
def test_the_late_row_is_blamed_without_the_approval(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, LATE_ROW)
    commit_all(repo, "the corrected figure")
    assert unapproved_changes(guarded_changes(repo, TAG), TEST_EDITS) == [("M", LATE_ROW)]
    found = unexpected_changes(repo, TAG, frozenset(), TEST_EDITS)
    assert [(change.status, change.path) for change in found] == [("M", LATE_ROW)]


@pytest.mark.git
def test_the_file_of_the_late_row_is_blamed_when_it_is_deleted(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", LATE_ROW)
    commit_all(repo, "drop it")
    assert blamed_by_ic_20(repo) == [("D", LATE_ROW)]
    assert blamed_by_a2(repo) == [("D", LATE_ROW)]


@pytest.mark.git
def test_the_file_of_the_late_row_is_blamed_when_it_left_under_another_name(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    git(repo, "mv", LATE_ROW, "tests/contracts/test_moved_away.py")
    commit_all(repo, "move it")
    assert blamed_by_ic_20(repo) == [("D", LATE_ROW)]
    assert blamed_by_a2(repo) == [("D", LATE_ROW)]


@pytest.mark.git
def test_the_file_of_the_late_row_is_blamed_when_it_became_a_link(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    (repo / LATE_ROW).unlink()
    os.symlink(UNLISTED_TEST.rsplit("/", 1)[-1], repo / LATE_ROW)
    commit_all(repo, "link it")
    assert blamed_by_a2(repo) == [("T", LATE_ROW)]


@pytest.mark.git
def test_a_late_row_that_names_a_workflow_does_not_excuse_it(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    flow = ".github/workflows/ci.yml"
    (repo / flow).parent.mkdir(parents=True, exist_ok=True)
    (repo / flow).write_text("name: ci\n", encoding="utf-8")
    commit_all(repo, "a workflow")
    git(repo, "tag", "-f", TAG)
    (repo / flow).write_text("name: other\n", encoding="utf-8")
    commit_all(repo, "change it")
    late = {flow: "OD7: owner-approved 12 December 2026, a workflow must never be listed"}
    assert unapproved_changes(guarded_changes(repo, TAG), late) == [("M", flow)]
    assert [c.path for c in unexpected_changes(repo, TAG, frozenset(), late)] == [flow]


def branch_off_main(tmp_path: Path) -> tuple[Path, DiffBase]:
    """`seed`, with `origin/main` at its commit and the work on a branch, so that the diff base is
    that commit whatever the branch does (the real guards read `origin/main`)."""
    repo = seed(tmp_path)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "switch", "-q", "-c", "work")
    base = resolve_diff_base(repo).base
    assert base is not None and base.is_main
    return repo, base


@pytest.mark.git
def test_the_guards_as_the_checkout_reads_them_accept_the_late_row_and_blame_another_test(
    tmp_path: Path,
) -> None:
    repo, base = branch_off_main(tmp_path)
    edit(repo, LATE_ROW)
    commit_all(repo, "the corrected figure")
    assert static_guards.unexpected_since(repo, base) == ()
    assert unapproved_changes(guarded_changes(repo, base.sha), ic_20.ALLOWED) == []
    edit(repo, UNLISTED_TEST)
    commit_all(repo, "and one that nobody approved")
    assert [c.path for c in static_guards.unexpected_since(repo, base)] == [UNLISTED_TEST]
    found = unapproved_changes(guarded_changes(repo, base.sha), ic_20.ALLOWED)
    assert found == [("M", UNLISTED_TEST)]


@pytest.mark.git
def test_the_guards_as_the_checkout_reads_them_blame_the_late_row_when_it_is_deleted(
    tmp_path: Path,
) -> None:
    repo, base = branch_off_main(tmp_path)
    git(repo, "rm", "-q", LATE_ROW)
    commit_all(repo, "drop it")
    assert [(c.status, c.path) for c in static_guards.unexpected_since(repo, base)] == [
        ("D", LATE_ROW)
    ]
    assert unapproved_changes(guarded_changes(repo, base.sha), ic_20.ALLOWED) == [("D", LATE_ROW)]
