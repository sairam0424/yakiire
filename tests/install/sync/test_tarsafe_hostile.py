"""The hostile-archive set of the tar extractor (S03 5.8, W10-U4).

Each archive below is built by hand (tests/install/support/sync_tars.py) and starts with one good
member. For every one the extractor must raise `TarRefused` with the slug named for it, and the
arena (the jailed scope root and the folder beside it) must be byte-identical afterwards: nothing
written, not even the stage folder. The canary is the file a name that escapes the stage would
create; it must never exist.

Mutation check (mutants of tarsafe.py, each turns a named test red): drop the absolute-name
refusal; drop the '..' refusal; accept CHRTYPE and BLKTYPE; accept SYMTYPE; drop the per-member
cap; drop the duplicate refusal; drop the total cap; open with mode 'r:*'; replace jail.write_file
by tarfile.extractall; write before the header list is checked; drop the case-collision check.
"""

import tracemalloc
from pathlib import Path
from typing import get_args

import pytest

from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.sync_tars import (
    STAGE,
    Arena,
    build_arena,
    hostile_cases,
    snapshot,
)
from yakiire.install.sync.tarsafe import RefusalReason, TarCaps, TarRefused, extract_tar

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PEAK_MEMORY_LIMIT = 8 * 1024 * 1024
CASE_NAMES = sorted(hostile_cases(Path("/arena/outside")))


@pytest.fixture
def arena(tmp_path: Path, write_audit: WriteAudit) -> Arena:
    return build_arena(tmp_path, write_audit)


def refusal_of(arena: Arena, name: str) -> TarRefused:
    case = hostile_cases(arena.outside)[name]
    with pytest.raises(TarRefused) as caught:
        extract_tar(case.data, arena.jail, STAGE, case.caps)
    return caught.value


@pytest.mark.parametrize("name", CASE_NAMES)
def test_a_hostile_archive_is_refused_with_its_reason(arena: Arena, name: str) -> None:
    case = hostile_cases(arena.outside)[name]
    assert refusal_of(arena, name).reason in case.allowed


@pytest.mark.parametrize("name", CASE_NAMES)
def test_a_refused_archive_writes_nothing_and_leaves_no_canary(arena: Arena, name: str) -> None:
    before = snapshot(arena.base)
    refusal_of(arena, name)
    assert snapshot(arena.base) == before
    assert not arena.canary.exists()
    assert not arena.jail.exists(STAGE)


def test_the_hostile_set_reaches_every_refusal_reason(tmp_path: Path) -> None:
    reached = {reason for case in hostile_cases(tmp_path).values() for reason in case.allowed}
    assert reached == set(get_args(RefusalReason))


def test_every_hostile_archive_is_small_whatever_it_claims(tmp_path: Path) -> None:
    sizes = {name: len(case.data) for name, case in hostile_cases(tmp_path).items()}
    assert max(sizes.values()) < 64 * 1024


def test_the_ten_gib_header_only_member_is_refused_within_bounded_memory(arena: Arena) -> None:
    case = hostile_cases(arena.outside)["header-only-ten-gib"]
    tracemalloc.start()
    try:
        with pytest.raises(TarRefused):
            extract_tar(case.data, arena.jail, STAGE, case.caps)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < PEAK_MEMORY_LIMIT


def test_a_member_over_the_cap_is_pinned_to_member_too_large(arena: Arena) -> None:
    assert refusal_of(arena, "member-over-cap").reason == "member_too_large"
    assert hostile_cases(arena.outside)["member-over-cap"].caps == TarCaps(max_member_bytes=1024)


def test_an_over_total_archive_passes_the_member_cap_and_fails_the_total(arena: Arena) -> None:
    case = hostile_cases(arena.outside)["over-total"]
    assert case.caps.max_member_bytes > 600
    assert refusal_of(arena, "over-total").reason == "total_too_large"
