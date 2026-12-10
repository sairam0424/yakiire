"""The table of hostile trees says which of them a scan may end in exit 2 (A-2, IC-14, D-S12-28).

Contract text (plan, hostile matrix of the L3 tests, and S12):

    "IC-14 ... FIFO named SKILL.md, SKILL.md symlink to /dev/zero, sparse 20 GiB SKILL.md all end
    within 10 s with a finding or exit 2."

    "scan per D-S12-28 ... usage and internal errors 2; precedence 2 > 1 > 3 > 0."

    "EXIT: ... 2 usage, bad PATH, internal error"

Reading. Exit 2 is for a path that cannot be scanned, a bad path or an internal error. A scan of a
folder that can be listed (every tree of the matrix but the four of IC-14, whose files cannot be
read and for which the contract itself allows 2) is none of those, so a run that ends in 2 there
is a crash that the protocol would let through: `scan_exits` (scan skill) and `plugin_exits` (scan
plugin) of every other row leave 2 out. The lint check keeps its own set: a chain of 500 folders is
a `cannot read`, exit 2, for the linter.
"""

import pytest

from tests.contracts.hostile_trees_b import CASES, HostileCase

USAGE_ERROR = 2
IC14_CASES = frozenset({"HT-01", "HT-02a", "HT-02b", "HT-04"})


@pytest.mark.parametrize("case", CASES, ids=[case.case_id for case in CASES])
def test_only_the_trees_of_ic_14_may_end_a_scan_in_exit_2(case: HostileCase) -> None:
    may_end_in_2 = case.case_id in IC14_CASES
    assert (USAGE_ERROR in case.expect.scan_exits) == may_end_in_2
    assert (USAGE_ERROR in case.expect.plugin_exits) == may_end_in_2
