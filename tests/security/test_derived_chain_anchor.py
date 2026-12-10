"""Which credential finding a CHAIN-001 finding is anchored at, when several are candidates.

The anchor lends the chain its line, column, surface, executable flag, digest and excerpt. The
first credential finding is the one that sorts first by (file, line, column, rule id, note,
excerpt, digest), so the result does not depend on the order the findings come in, and a tie in
one part is broken by the next. Each case below makes the part under test the only one that
decides, by giving the candidate that sorts first by that part the part that sorts last in every
part after it.
"""

import dataclasses
from itertools import permutations
from typing import Any

from tests.security.score_helpers import raw
from yakiire.security.models import RawFinding, Severity
from yakiire.security.rules.derived import chain_001
from yakiire.security.rules.view import line_digest

CRED_001 = "SCAN-CRED-001"
CRED_002 = "SCAN-CRED-002"
SEND = raw("SCAN-NET-001", Severity.MEDIUM, 0.6, file="a.sh", line=9)


def _credential(rule_id: str = CRED_001, **changes: Any) -> RawFinding:
    base = raw(rule_id, Severity.HIGH, 0.7, file="a.sh", line=3, col=2, text="base")
    return dataclasses.replace(base, **changes)


def _anchor_of(first: RawFinding, second: RawFinding) -> RawFinding:
    """The credential finding that the chain is made from, whatever order they are given in."""
    anchors = set()
    for order in permutations([first, second, SEND]):
        (chain,) = chain_001(order)
        anchors.add((chain.line, chain.col, chain.excerpt, chain.line_digest, chain.surface))
    assert len(anchors) == 1
    ((line, col, excerpt, digest, surface),) = anchors
    for each in (first, second):
        if (each.line, each.col, each.excerpt, each.line_digest, each.surface) == (
            line,
            col,
            excerpt,
            digest,
            surface,
        ):
            return each
    raise AssertionError("the chain was anchored at neither finding")


def test_the_earlier_line_anchors_the_chain_before_anything_else() -> None:
    early = _credential(line=2, col=9, excerpt="zz", note="zz")
    late = _credential(line=5, col=1, excerpt="aa", note="aa")
    assert _anchor_of(late, early) is early


def test_the_smaller_column_anchors_the_chain_on_one_line_before_the_rule_id() -> None:
    left = _credential(CRED_002, col=1, excerpt="zz")
    right = _credential(CRED_001, col=7, excerpt="aa")
    assert _anchor_of(right, left) is left


def test_the_smaller_rule_id_anchors_the_chain_before_the_note() -> None:
    first = _credential(CRED_001, note="b", excerpt="zz")
    second = _credential(CRED_002, note="a", excerpt="aa")
    assert _anchor_of(second, first) is first


def test_the_smaller_note_anchors_the_chain_before_the_excerpt() -> None:
    first = _credential(note="a", excerpt="zz")
    second = _credential(note="b", excerpt="aa")
    assert _anchor_of(second, first) is first


def test_the_smaller_excerpt_anchors_the_chain_before_the_digest() -> None:
    bigger_digest = max(line_digest("one"), line_digest("two"))
    smaller_digest = min(line_digest("one"), line_digest("two"))
    first = _credential(excerpt="a", line_digest=bigger_digest)
    second = _credential(excerpt="b", line_digest=smaller_digest)
    assert _anchor_of(second, first) is first


def test_the_smaller_digest_anchors_the_chain_when_everything_else_is_the_same() -> None:
    bigger = _credential(line_digest=max(line_digest("one"), line_digest("two")))
    smaller = _credential(line_digest=min(line_digest("one"), line_digest("two")))
    assert _anchor_of(bigger, smaller) is smaller
