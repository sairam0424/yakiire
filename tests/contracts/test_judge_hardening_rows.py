"""Judge step of the hardening wave: the rows of `HARDENING_SRC_EDITS` and their pins.

`SRC_EDITS` is derived from the plan against the B1 merge, where the install files of wave 2 do not
exist, so it cannot allow an edit of one. `HARDENING_SRC_EDITS` is the owner's separate answer, row
by row; `allowed_modifications` of `test_static_guards.py` reads it beside `SRC_EDITS`.
"""

import hashlib
from collections.abc import Mapping
from typing import Final

from tests.contracts.guards_b import A2_ALLOWED_VS_MAIN, exists_at
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    HARDENING_SRC_EDITS,
    SRC_EDITS,
)
from tests.support.paths import REPO_ROOT

# Main as the owner merged wave 2 (origin/main when the wave of hardening lanes started).
HARDENING_BASE: Final = "aff18946bdf05cc1d4c2e1e56fec705ad17cec77"
HARDENING_ROWS: Final = 7
HARDENING_DIGEST: Final = "93dc331ca5435461f53f15441ad24994c89f6517d9c39578ae70f7cb34978225"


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
