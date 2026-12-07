"""Findings of one key that differ only in the surface they stand on merge the same in any order.

`merge_findings` promises that the merged finding does not depend on the order the findings come
in. The finding that gives the merged one its excerpt, digest and surface was chosen by severity,
confidence, the executable flag, the column, the excerpt and the digest, and the surface was not in
that list: two findings that tied on all of those and stood on different surfaces gave whichever
came first, so the same findings read in another order gave another report. The surface is now the
last thing a tie is broken by, and the name that sorts first wins.
"""

from itertools import combinations, permutations
from typing import Final, get_args

import pytest

from tests.security.score_helpers import raw
from yakiire.security.models import Surface
from yakiire.security.rules.view import line_digest
from yakiire.security.score import merge_findings, score_findings

SURFACES: Final[tuple[Surface, ...]] = ("asset", "code", "config", "instruction", "metadata")
PAIRS: Final = list(combinations(SURFACES, 2))


def test_the_surfaces_the_tests_range_over_are_all_of_the_scanner() -> None:
    assert tuple(sorted(get_args(Surface.__value__))) == SURFACES


@pytest.mark.parametrize(("first", "second"), PAIRS)
@pytest.mark.parametrize("executable", [True, False])
def test_two_findings_that_differ_only_in_surface_merge_alike_in_either_order(
    first: Surface, second: Surface, executable: bool
) -> None:
    one = raw(surface=first, executable=executable)
    other = raw(surface=second, executable=executable)
    (left,) = merge_findings([one, other])
    (right,) = merge_findings([other, one])
    assert left == right
    assert left.surface == min(first, second)


@pytest.mark.parametrize("order", list(permutations(SURFACES)))
def test_one_finding_on_each_surface_gives_the_same_score_and_report_in_every_order(
    order: tuple[Surface, ...],
) -> None:
    baseline = score_findings([raw(surface=surface) for surface in SURFACES])
    assert score_findings([raw(surface=surface) for surface in order]) == baseline
    assert [each.surface for each in baseline.findings] == ["asset"]


def test_the_surface_decides_only_what_the_column_the_excerpt_and_the_digest_leave_open() -> None:
    """The surface is the last tie-break: a finding on a surface that sorts first does not win
    against one with a lower column, a smaller excerpt or a smaller digest."""
    lower_column = raw(surface="instruction", col=1, excerpt="b")
    later_surface = raw(surface="asset", col=5, excerpt="a")
    for order in permutations([lower_column, later_surface]):
        (merged,) = merge_findings(order)
        assert (merged.surface, merged.excerpt, merged.col) == ("instruction", "b", 1)
    smaller_excerpt = raw(surface="instruction", excerpt="a")
    larger_excerpt = raw(surface="asset", excerpt="b")
    for order in permutations([smaller_excerpt, larger_excerpt]):
        (merged,) = merge_findings(order)
        assert (merged.surface, merged.excerpt) == ("instruction", "a")
    smaller_digest, larger_digest = sorted(("one", "two"), key=line_digest)
    first = raw(surface="instruction", text=smaller_digest)
    second = raw(surface="asset", text=larger_digest)
    for order in permutations([first, second]):
        (merged,) = merge_findings(order)
        assert (merged.surface, merged.line_digest) == ("instruction", line_digest(smaller_digest))
