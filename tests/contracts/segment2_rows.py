"""The segment-2 registry of owner-approved edits (judge step J7, 20 December 2026).

Segment 2 of wave 2 lands in about twenty small pull requests, and some of them must edit an
EXISTING file that the judge blames unless the owner's list names it (an existing test or an
existing source file). The lists of `owner_approved_edits.py` cannot take those rows: `TEST_EDITS`
and `SRC_EDITS` are DERIVED from the plan against the B1 merge, `LATE_TEST_EDITS` wants files of
wave A, and `HARDENING_*` are pinned to the hardening batch. This module is the answer of the J4
and J5 steps made general: rows come in TRANCHES, one per wave that needs any, each with the commit
at which its paths exist, and each pinned by its own row count and digest in
`test_judge_segment2_rows.py`.

How a tranche is added. A wave whose red run names an existing file with no row asks the owner;
the main loop (never a builder lane) then adds a tranche here and its pin there, as a separate
judge commit in that wave's pull request, and the pull request body shows the rows. The pins are
append-only: a tranche that is on `main` is never changed by a later pull request (the pin file
checks that against the diff base), and the base commit of a tranche must be a commit that is on
`main`. Nothing inside the test run can stop a pull request that edits the registry AND its pin
file (both are rows of tranche T1): the barrier is the owner's review of the pull request, which
lists every new row in its body (the same trust model as the OD9 rows of
`owner_approved_edits.py`). The owner's merge of the pull request is the approval. A row is the
owner's answer to one file, never a pattern: no wildcard, no folder, no `conftest.py`, no
workflow, no fixture, no support module and no helper of the judge (`NEVER_ALLOWED_*`).

The reason of a row begins `OD<n>: owner-approved <date>, tranche T<k>, ` and says what the answer
was for. The OD numbers are PROPOSALS until the owner issues them. `SEGMENT2_SRC_EDITS` and
`SEGMENT2_TEST_EDITS` are the read-only unions of all tranches: IC-20 (`ALLOWED`) and A2
(`allowed_modifications`, `unexpected_since`) read them beside the older lists.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final


@dataclass(frozen=True, slots=True)
class Tranche:
    """One answer of the owner: the commit its paths exist at and its rows, read-only."""

    name: str
    base: str
    src: Mapping[str, str]
    tests: Mapping[str, str]


def union(rows: tuple[Mapping[str, str], ...]) -> Mapping[str, str]:
    """The read-only union of `rows`; a path in two of them is an error, never a silent override."""
    merged: dict[str, str] = {}
    for mapping in rows:
        for path, reason in mapping.items():
            if path in merged:
                raise ValueError(f"segment 2: {path} is on two tranches")
            merged[path] = reason
    return MappingProxyType(merged)


# Tranche T1 (20 December 2026): the S03 acceptance manifests record a PENDING leg until the wave
# that builds it lands (waves W6, W8, W9 and W10 of the segment-2 plan), the one pin that reads the
# hardening rows beside the new ones, and the registry and its pin file themselves, so that a later
# tranche can be added in the pull request of its wave. The base is main as the owner merged the
# hardening batch (PR #32).
T1: Final = Tranche(
    name="T1",
    base="15424c39ad8eee399d4a5d7eae404aa2e18dafca",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/segment2_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the registry itself: a later "
                "tranche is added here in the pull request of its wave"
            ),
            "tests/contracts/test_judge_hardening_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the J5 pin reads the "
                "segment-2 rows beside the other lists"
            ),
            "tests/contracts/test_judge_segment2_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the pins of the registry: the "
                "pin of a later tranche is added here"
            ),
            "tests/install/acceptance/adapters.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the adapters lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/acceptance/sync.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the sync lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/acceptance/write.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the write lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/test_acceptance_inventory.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the inventory of the S03 "
                "acceptance legs (it counts the manifests above)"
            ),
        }
    ),
)

TRANCHES: Final[tuple[Tranche, ...]] = (T1,)

SEGMENT2_SRC_EDITS: Final[Mapping[str, str]] = union(tuple(t.src for t in TRANCHES))
SEGMENT2_TEST_EDITS: Final[Mapping[str, str]] = union(tuple(t.tests for t in TRANCHES))
