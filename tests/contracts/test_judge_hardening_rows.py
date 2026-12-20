"""Judge steps of the hardening wave: the rows of `HARDENING_SRC_EDITS` and `HARDENING_TEST_EDITS`
and their pins.

`SRC_EDITS` is derived from the plan against the B1 merge, where the install files of wave 2 do not
exist, so it cannot allow an edit of one. `HARDENING_SRC_EDITS` is the owner's separate answer, row
by row (judge step J4); `allowed_modifications` of `test_static_guards.py` reads it beside
`SRC_EDITS`. The same holds for the three tests that judge step J5 changes (the owner's answer
`Apply J4 and J5`, 19 December 2026): they are wave-2 files, which `LATE_TEST_EDITS` cannot hold
(its pins want files of wave A), so `HARDENING_TEST_EDITS` is a third read-only mapping that IC-20
(`ALLOWED`) and A2 (`unexpected_since`) read beside `APPROVED_TEST_EDITS`.

The guard modules (IC-20 and A2) are imported inside the tests that need them, never at module
level: this file is not one of the four guard families that `test_judge_j3_ignored_modules.py`
keeps out of the collection, and a module-level import would run the import-time refusal of a guard
module in that run and stop it, where the test pins that it ends with 0.
"""

import hashlib
from collections.abc import Mapping, MutableMapping
from importlib import import_module
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, cast

import pytest

from tests.contracts.diff_base import TAG, resolve_diff_base
from tests.contracts.guards_b import (
    A2_ALLOWED_VS_MAIN,
    PROTECTED,
    commit_all,
    exists_at,
    git,
    init_repo,
    is_judge_file,
    tag_here,
    unexpected_changes,
)
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    HARDENING_SRC_EDITS,
    HARDENING_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    SRC_EDITS,
)
from tests.contracts.segment2_rows import SEGMENT2_TEST_EDITS
from tests.support.paths import REPO_ROOT

type Blamed = list[tuple[str, str]]
IC_20_MODULE: Final = "tests.contracts.test_ic_20_judge_not_weakened"
A2_MODULE: Final = "tests.contracts.test_static_guards"

# Main as the owner merged wave 2 (origin/main when the wave of hardening lanes started).
HARDENING_BASE: Final = "aff18946bdf05cc1d4c2e1e56fec705ad17cec77"
HARDENING_ROWS: Final = 7
HARDENING_DIGEST: Final = "93dc331ca5435461f53f15441ad24994c89f6517d9c39578ae70f7cb34978225"
# Judge step J5: the three existing tests, as the owner approved them.
J5_TESTS: Final = (
    "tests/install/skillstore/test_fsjail_trust.py",
    "tests/install/skillstore/test_gate.py",
    "tests/install/skillstore/test_gate_flow.py",
)
J5_DIGEST: Final = "54cc2081c0d1e93df02c0f064efe780872d728c4dc6117b2a09e2238e4c10f88"
UNLISTED_TEST: Final = "tests/install/skillstore/test_not_on_a_list.py"


def digest(listed: Mapping[str, str]) -> str:
    rows = "".join(f"{path}\t{reason}\n" for path, reason in sorted(listed.items()))
    return hashlib.sha256(rows.encode("utf-8")).hexdigest()


def test_the_rows_and_the_digest_are_the_ones_the_owner_approved() -> None:
    assert len(HARDENING_SRC_EDITS) == HARDENING_ROWS
    assert digest(HARDENING_SRC_EDITS) == HARDENING_DIGEST


def test_every_row_is_a_source_file_that_exists_in_the_hardening_base() -> None:
    assert all(path.startswith("src/yakiire/") for path in HARDENING_SRC_EDITS)
    missing = [p for p in HARDENING_SRC_EDITS if not exists_at(REPO_ROOT, HARDENING_BASE, p)]
    assert missing == []


def test_the_rows_name_a_decision_and_sit_on_no_other_list() -> None:
    assert all(DECISION_ID.search(why) for why in HARDENING_SRC_EDITS.values())
    others = A2_ALLOWED_VS_MAIN | set(SRC_EDITS) | set(APPROVED_TEST_EDITS)
    assert set(HARDENING_SRC_EDITS).isdisjoint(others)


# --- judge step J5: the three existing tests -----------------------------------------------------


def test_the_j5_rows_are_the_three_tests_and_the_digest_the_owner_approved() -> None:
    assert tuple(sorted(HARDENING_TEST_EDITS)) == J5_TESTS
    assert len(HARDENING_TEST_EDITS) == len(J5_TESTS)
    assert digest(HARDENING_TEST_EDITS) == J5_DIGEST


def test_the_j5_rows_are_a_read_only_mapping() -> None:
    assert isinstance(HARDENING_TEST_EDITS, MappingProxyType)
    writable = cast(MutableMapping[str, str], HARDENING_TEST_EDITS)
    with pytest.raises(TypeError):
        writable[UNLISTED_TEST] = "OD10: owner-approved 19 December 2026, a widening"
    with pytest.raises(TypeError):
        del writable[J5_TESTS[0]]
    assert not hasattr(HARDENING_TEST_EDITS, "update")


def test_every_j5_row_is_a_test_that_exists_in_the_hardening_base() -> None:
    missing = [p for p in HARDENING_TEST_EDITS if not exists_at(REPO_ROOT, HARDENING_BASE, p)]
    assert missing == [], "a row cannot allow a file that is new: only an edit is excused"


def test_the_j5_reasons_name_a_decision_the_owner_and_the_date_of_the_answer() -> None:
    assert all(DECISION_ID.search(why) for why in HARDENING_TEST_EDITS.values())
    assert all("owner-approved 19 December 2026" in why for why in HARDENING_TEST_EDITS.values())


def test_the_j5_rows_sit_on_no_other_list() -> None:
    others = set(APPROVED_TEST_EDITS) | set(SRC_EDITS) | set(HARDENING_SRC_EDITS)
    assert set(HARDENING_TEST_EDITS).isdisjoint(others | A2_ALLOWED_VS_MAIN)


def test_no_j5_row_is_a_path_that_may_never_be_allowed() -> None:
    for path in HARDENING_TEST_EDITS:
        posix = PurePosixPath(path)
        assert not posix.is_absolute() and ".." not in posix.parts, path
        assert posix.as_posix() == path and "\\" not in path and "//" not in path, path
        assert path.startswith("tests/") and path.endswith(".py"), path
        assert not path.startswith(NEVER_ALLOWED_PREFIXES), path
        assert path not in NEVER_ALLOWED_FILES, path
        assert not path.startswith(PROTECTED), path
        assert not is_judge_file(path), path


def test_the_guards_read_the_j5_rows_beside_the_approved_list() -> None:
    ic_20 = import_module(IC_20_MODULE)
    assert dict(ic_20.ALLOWED) == {
        **APPROVED_TEST_EDITS,
        **HARDENING_TEST_EDITS,
        **SEGMENT2_TEST_EDITS,
    }
    assert set(HARDENING_TEST_EDITS) <= set(ic_20.ALLOWED)
    assert not set(HARDENING_TEST_EDITS) & set(APPROVED_TEST_EDITS)


def seed(tmp_path: Path) -> Path:
    """A repository holding the three rows and a test that is on no list, tagged `wave-a-base`."""
    repo = init_repo(tmp_path / "repo")
    for name in (*HARDENING_TEST_EDITS, UNLISTED_TEST):
        target = repo / name
        assert target.resolve().is_relative_to(repo.resolve()), name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x = 1\n", encoding="utf-8")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def edit(repo: Path, *names: str) -> None:
    for name in names:
        (repo / name).write_text("x = 2\n", encoding="utf-8")


def blamed_by_ic_20(repo: Path) -> Blamed:
    ic_20 = import_module(IC_20_MODULE)
    return cast(Blamed, ic_20.unapproved_changes(ic_20.guarded_changes(repo, TAG), ic_20.ALLOWED))


def blamed_by_a2(repo: Path) -> Blamed:
    approved = {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS}
    found = unexpected_changes(repo, TAG, frozenset(), approved)
    return sorted((change.status, change.path) for change in found)


@pytest.mark.git
def test_both_guards_accept_the_three_j5_tests_modified_and_nothing_else_beside_them(
    tmp_path: Path,
) -> None:
    repo = seed(tmp_path)
    edit(repo, *J5_TESTS)
    commit_all(repo, "the J5 edits")
    assert blamed_by_ic_20(repo) == []
    assert blamed_by_a2(repo) == []


@pytest.mark.git
def test_every_other_test_is_still_blamed_beside_the_j5_tests(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, *J5_TESTS, UNLISTED_TEST)
    commit_all(repo, "three edits that the owner approved and one that nobody did")
    assert blamed_by_ic_20(repo) == [("M", UNLISTED_TEST)]
    assert blamed_by_a2(repo) == [("M", UNLISTED_TEST)]


@pytest.mark.git
def test_a_j5_test_is_blamed_without_its_row(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, J5_TESTS[0])
    commit_all(repo, "an edit")
    ic_20 = import_module(IC_20_MODULE)
    found = ic_20.unapproved_changes(ic_20.guarded_changes(repo, TAG), APPROVED_TEST_EDITS)
    assert found == [("M", J5_TESTS[0])]


@pytest.mark.git
@pytest.mark.parametrize("name", J5_TESTS)
def test_a_j5_test_is_blamed_when_it_is_deleted_or_moved_away(tmp_path: Path, name: str) -> None:
    repo = seed(tmp_path)
    git(repo, "rm", "-q", name)
    commit_all(repo, "drop it")
    assert blamed_by_ic_20(repo) == [("D", name)]
    assert blamed_by_a2(repo) == [("D", name)]


@pytest.mark.git
def test_the_guards_as_the_checkout_reads_them_accept_the_j5_tests_and_blame_another_test(
    tmp_path: Path,
) -> None:
    """`origin/main` at the seeded commit, the work on a branch: how the real guards read it."""
    repo = seed(tmp_path)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "switch", "-q", "-c", "work")
    base = resolve_diff_base(repo).base
    assert base is not None and base.is_main
    ic_20, a2 = import_module(IC_20_MODULE), import_module(A2_MODULE)
    edit(repo, *J5_TESTS)
    commit_all(repo, "the J5 edits")
    assert a2.unexpected_since(repo, base) == ()
    assert ic_20.unapproved_changes(ic_20.guarded_changes(repo, base.sha), ic_20.ALLOWED) == []
    edit(repo, UNLISTED_TEST)
    commit_all(repo, "and one that nobody approved")
    assert [c.path for c in a2.unexpected_since(repo, base)] == [UNLISTED_TEST]
    found = ic_20.unapproved_changes(ic_20.guarded_changes(repo, base.sha), ic_20.ALLOWED)
    assert found == [("M", UNLISTED_TEST)]
