"""`rules.spans.code_spans`: the inline code of one line, as CommonMark reads it.

A run of n backticks opens a code span that the next run of exactly n backticks closes; the span
includes both runs. A run with no partner of its width is plain text and cuts nothing, and a run of
another width inside a span is part of the span. The scan is linear in the length of the line, so a
line of nothing but backticks costs no more than any other.
"""

import random

import pytest

from yakiire.core.lint.rules.spans import code_spans, inside_code


@pytest.mark.parametrize(
    ("text", "spans"),
    [
        ("", []),
        ("no code here", []),
        ("`a`", [(0, 3)]),
        ("x `a` y `b` z", [(2, 5), (8, 11)]),
        ("``a`b``", [(0, 7)]),
        ("`a``b`", [(0, 6)]),
        ("``a`` and `b`", [(0, 5), (10, 13)]),
        ("`", []),
        ("``", []),
        ("`a", []),
        ("a` b", []),
        ("`a`` b", []),
        ("` `` `", [(0, 6)]),
        ("```a```", [(0, 7)]),
        ("`a` `", [(0, 3)]),
        ("``a`", []),
        ("`a``b``c`", [(0, 9)]),
        ("```a``b```", [(0, 10)]),
    ],
)
def test_a_run_closes_at_the_next_run_of_the_same_width(
    text: str, spans: list[tuple[int, int]]
) -> None:
    assert code_spans(text) == spans


def test_a_run_with_no_partner_is_text_and_the_scan_goes_on_after_it() -> None:
    assert code_spans("` one `` two `` three") == [(6, 15)]


def test_a_line_of_backticks_is_read_in_linear_time_and_paired_in_order() -> None:
    assert code_spans("`" * 10_000) == []
    spans = code_spans("` " * 4_000)
    assert len(spans) == 2_000
    assert spans[:2] == [(0, 3), (4, 7)]


def test_the_spans_are_the_ones_the_suppression_scan_reads() -> None:
    """The same function lives in `lint.suppress` (a rule module cannot import it: the module that
    holds it imports the rules package); the two must never read a line differently."""
    from yakiire.core.lint.suppress import _code_spans

    rng = random.Random(20261204)
    for _ in range(2_000):
        line = "".join(rng.choice("`` ab") for _ in range(rng.randrange(0, 40)))
        assert code_spans(line) == _code_spans(line), line


@pytest.mark.parametrize(
    ("position", "inside"),
    [
        (-1, False),
        (0, False),
        (1, True),
        (2, True),
        (3, False),
        (4, False),
        (5, True),
        (6, True),
        (7, False),
    ],
)
def test_a_position_is_inside_a_span_from_its_first_backtick_to_the_one_before_its_end(
    position: int, inside: bool
) -> None:
    assert inside_code([(1, 3), (5, 7)], position) is inside


def test_no_spans_hold_no_position() -> None:
    assert inside_code([], 0) is False
