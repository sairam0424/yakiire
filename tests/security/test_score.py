"""The score of S12 5.4 (decisions D-S12-9 and D-S12-10): points, weights, the floor, the minimums,
the bands, the status, and the merge of findings that share a key.

The arithmetic is exact: a point value is `severity x confidence x 1.3 if executable`, weighed 1,
1/2, 1/4 and then 0 within one rule, summed as fractions and floored once. Confidence enters as
the fraction its text reads as (`0.59` is 59/100), because the binary float nearest to it is not.
A float sum would put a score one too low for the pair of findings in
`test_a_float_sum_would_floor_one_too_low`; that case is built so that only the exact arithmetic
passes.

The order that sets the weights inside a rule is the size of the points, largest first, then file,
line and note (not the order of the spec, which is file, line and note: that order lets a finding
that is added lower the score, and spec 6.2 says it never does). The property is checked on a
general generator of findings in `test_adding_any_finding_never_lowers_the_score`.
"""

import dataclasses
import math
from collections.abc import Sequence
from fractions import Fraction
from itertools import permutations
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.security.score_helpers import raw
from yakiire.security import score as score_module
from yakiire.security.models import (
    SEVERITY_POINTS,
    Band,
    RawFinding,
    Recommendation,
    Severity,
)
from yakiire.security.rules.view import line_digest
from yakiire.security.score import (
    ScoreBand,
    Scored,
    band,
    merge_findings,
    scan_status,
    score_findings,
)

NET = "SCAN-NET-001"
DOC = "SCAN-DOC-001"
CRED = "SCAN-CRED-001"


def _scored(*findings: RawFinding, suppressed: frozenset[str] = frozenset()) -> Scored:
    return score_findings(findings, suppressed)


def _medium(rule_id: str, confidence: float, file: str = "a.md", line: int = 1) -> RawFinding:
    return raw(
        rule_id,
        Severity.MEDIUM,
        confidence,
        file=file,
        line=line,
        surface="instruction",
        executable=False,
    )


# --- points ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "confidence", "executable", "points"),
    [
        (Severity.CRITICAL, 0.9, True, Fraction(117, 2)),  # F02: 50 x 0.9 x 1.3 = 58.5
        (Severity.CRITICAL, 0.9, False, Fraction(45)),  # F03: 50 x 0.9
        (Severity.CRITICAL, 0.95, False, Fraction(95, 2)),  # F08: 50 x 0.95 = 47.5
        (Severity.CRITICAL, 1.0, False, Fraction(50)),
        (Severity.HIGH, 0.8, False, Fraction(20)),  # F16: 25 x 0.8
        (Severity.HIGH, 0.8, True, Fraction(26)),  # F14: 25 x 0.8 x 1.3
        (Severity.HIGH, 0.7, True, Fraction(91, 4)),  # F04: 22.75
        (Severity.MEDIUM, 0.6, True, Fraction(39, 5)),  # F04: 7.8
        (Severity.MEDIUM, 0.5, False, Fraction(5)),  # F18: 5
        (Severity.LOW, 0.5, False, Fraction(5, 2)),
        (Severity.LOW, 0.4, True, Fraction(13, 5)),
        (Severity.INFO, 1.0, True, Fraction(0)),
    ],
)
def test_a_finding_is_worth_severity_times_confidence_times_one_point_three_if_executable(
    severity: Severity, confidence: float, executable: bool, points: Fraction
) -> None:
    result = _scored(raw(NET, severity, confidence, executable=executable))
    assert result.raw_points == points
    assert result.findings[0].points == float(points)


def test_the_points_of_a_severity_are_the_spec_table() -> None:
    assert {severity.value: points for severity, points in SEVERITY_POINTS.items()} == {
        "critical": 50,
        "high": 25,
        "medium": 10,
        "low": 5,
        "info": 0,
    }


def test_the_constants_of_the_formula_are_the_spec_values() -> None:
    assert (Fraction(1), Fraction(1, 2), Fraction(1, 4)) == score_module.RULE_WEIGHTS
    assert Fraction(13, 10) == score_module.EXECUTABLE_FACTOR
    assert (score_module.MAX_SCORE, score_module.MIN_WITH_CRITICAL) == (100, 51)
    assert score_module.MIN_WITH_HIGH == 21
    assert (score_module.SAFE_MAX, score_module.CAUTION_MAX, score_module.HIGH_MAX) == (20, 50, 80)


# --- weights inside a rule ---------------------------------------------------------------------


def _same_rule(count: int) -> list[RawFinding]:
    return [_medium(NET, 1.0, line=number) for number in range(1, count + 1)]


@pytest.mark.parametrize(
    ("count", "weighted"),
    [
        (1, [10.0]),
        (2, [10.0, 5.0]),
        (3, [10.0, 5.0, 2.5]),
        (4, [10.0, 5.0, 2.5, 0.0]),
        (7, [10.0, 5.0, 2.5, 0.0, 0.0, 0.0, 0.0]),
    ],
)
def test_the_findings_of_one_rule_weigh_one_a_half_a_quarter_and_then_nothing(
    count: int, weighted: list[float]
) -> None:
    result = _scored(*_same_rule(count))
    assert [finding.points for finding in result.findings] == weighted
    assert result.raw_points == Fraction(sum(Fraction(str(value)) for value in weighted))


def test_the_weights_of_two_rules_do_not_share() -> None:
    result = _scored(_medium(NET, 1.0), _medium(DOC, 1.0), _medium(CRED, 1.0))
    assert result.raw_points == 30
    assert [finding.points for finding in result.findings] == [10.0, 10.0, 10.0]


def test_the_weights_follow_the_file_then_the_line_then_the_note() -> None:
    by_file = _scored(_medium(NET, 1.0, file="b.md"), _medium(NET, 1.0, file="a.md", line=9))
    assert [(f.file, f.points) for f in by_file.findings] == [("a.md", 10.0), ("b.md", 5.0)]
    by_line = _scored(_medium(NET, 1.0, line=5), _medium(NET, 1.0, line=3))
    assert [(f.line, f.points) for f in by_line.findings] == [(3, 10.0), (5, 5.0)]
    notes = [
        dataclasses.replace(_medium(NET, 1.0), note="b"),
        dataclasses.replace(_medium(NET, 1.0), note="a"),
    ]
    by_note = _scored(*notes)
    assert [(f.note, f.points) for f in by_note.findings] == [("a", 10.0), ("b", 5.0)]


def test_the_note_decides_before_the_column_and_the_line_before_the_note() -> None:
    """The reading order puts a smaller column first, the weights go by the note first."""
    plain = dataclasses.replace(_medium(NET, 1.0), col=9)
    decoded = dataclasses.replace(_medium(NET, 1.0), col=1, note="decoded")
    by_note = _scored(decoded, plain)
    assert [(f.note, f.points) for f in by_note.findings] == [("decoded", 5.0), ("", 10.0)]
    early = dataclasses.replace(_medium(NET, 1.0, line=1), note="decoded")
    late = _medium(NET, 1.0, line=2)
    by_line = _scored(late, early)
    assert [(f.line, f.points) for f in by_line.findings] == [(1, 10.0), (2, 5.0)]


def test_the_first_weight_goes_to_the_largest_points_even_when_it_is_in_a_later_file() -> None:
    """The order is the size of the points, then (file, line, note): spec 6.2 says the score never
    falls when a finding is added, and only this order keeps that."""
    prose = raw(CRED, Severity.MEDIUM, 0.7, file="a.md", surface="instruction", executable=False)
    script = raw(CRED, Severity.HIGH, 0.7, file="scripts/b.sh")
    result = _scored(script, prose)
    assert result.raw_points == Fraction(105, 4)  # 22.75 + 7 / 2
    assert [(f.file, f.points) for f in result.findings] == [
        ("scripts/b.sh", 22.75),
        ("a.md", 3.5),
    ]


def test_the_points_that_set_the_order_count_the_executable_factor() -> None:
    """A medium finding of a script (10 x 0.9 x 1.3 = 11.7) outweighs a high one of a note
    (25 x 0.4 = 10), though the note's file comes first: the order is of the weighted points."""
    note = raw(CRED, Severity.HIGH, 0.4, file="a.md", surface="instruction", executable=False)
    script = raw(CRED, Severity.MEDIUM, 0.9, file="b.sh")
    result = _scored(note, script)
    assert result.raw_points == Fraction(167, 10)  # 11.7 + 10 / 2
    assert [(f.file, f.points) for f in result.findings] == [("a.md", 5.0), ("b.sh", 11.7)]


def test_a_finding_that_is_worth_nothing_comes_after_every_finding_that_is_worth_something() -> (
    None
):
    """Three findings of no points do not take the weights from a finding that has some."""
    nothing = [raw(NET, Severity.INFO, 1.0, file="a", line=line) for line in (1, 2, 3)]
    result = _scored(*nothing, _medium(NET, 1.0, file="b"))
    assert result.raw_points == 10
    assert sorted((f.file, f.points) for f in result.findings) == [
        ("a", 0.0),
        ("a", 0.0),
        ("a", 0.0),
        ("b", 10.0),
    ]


def test_the_order_of_equal_points_is_file_then_line_then_note() -> None:
    """Points that are exactly equal fall back to the order of the spec."""
    first_file = _medium(NET, 0.5, file="a.md")
    late_line = _medium(NET, 0.5, file="b.md", line=2)
    early_line = _medium(NET, 0.5, file="b.md", line=1)
    noted = dataclasses.replace(_medium(NET, 0.5, file="b.md", line=1), note="x")
    result = _scored(late_line, noted, first_file, early_line)
    assert [(f.file, f.line, f.note, f.points) for f in result.findings] == [
        ("a.md", 1, "", 5.0),
        ("b.md", 1, "", 2.5),
        ("b.md", 1, "x", 1.25),
        ("b.md", 2, "", 0.0),
    ]


def test_the_score_does_not_depend_on_the_order_the_findings_come_in() -> None:
    findings = [
        raw(CRED, Severity.HIGH, 0.7, file="scripts/a.sh", line=1),
        raw(CRED, Severity.HIGH, 0.7, file="scripts/a.sh", line=4),
        raw(NET, Severity.MEDIUM, 0.6, file="scripts/a.sh", line=4),
        raw(NET, Severity.MEDIUM, 0.6, file="scripts/b.sh", line=2),
    ]
    results = {
        (result.score, result.raw_points, result.findings)
        for result in (score_findings(order) for order in permutations(findings))
    }
    assert len(results) == 1


def test_points_are_shown_to_two_decimals_rounded_half_up() -> None:
    thirds = [raw(line=line) for line in (2, 3, 4)]  # F13: 58.5, 29.25, 14.625
    shown = [finding.points for finding in _scored(*thirds).findings]
    assert shown == [58.5, 29.25, 14.63]
    quarters = [raw(CRED, Severity.HIGH, 0.7, line=line) for line in (1, 2, 3)]
    assert [f.points for f in _scored(*quarters).findings] == [22.75, 11.38, 5.69]
    rounded_down = [raw(NET, Severity.CRITICAL, 0.01, line=line) for line in (1, 2, 3)]
    # 0.65, 0.325 and 0.1625: a value a quarter past a hundredth goes down, a half goes up
    assert [f.points for f in _scored(*rounded_down).findings] == [0.65, 0.33, 0.16]


# --- the floor and the cap ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([_medium(DOC, 0.5)], 5),
        ([_medium(DOC, 0.5), _medium(NET, 0.6)], 11),
        ([_medium(DOC, 1.0), _medium(NET, 0.95), _medium(CRED, 0.99)], 29),  # 29.4 floors to 29
        ([_medium(DOC, 0.99), _medium(NET, 0.01)], 10),  # 9.9 + 0.1, exactly 10
        ([_medium(NET, 0.99)], 9),  # 9.9 does not round up
    ],
)
def test_the_score_is_the_floor_of_the_exact_sum(findings: list[RawFinding], expected: int) -> None:
    assert _scored(*findings).score == expected


def test_a_float_sum_would_floor_one_too_low() -> None:
    """10 x 0.59 + 10 x 0.01 is exactly 6, and the same sum in floats is 5.999999999999999."""
    assert math.floor(10 * 0.59 + 10 * 0.01) == 5  # the float sum: why this case discriminates
    exact = _scored(_medium(NET, 0.59), _medium(DOC, 0.01))
    assert exact.raw_points == 6
    assert exact.score == 6


def test_a_second_float_sum_that_falls_just_below_an_integer() -> None:
    assert math.floor(10 * 0.01 + 10 * 0.09) == 0
    result = _scored(_medium(NET, 0.01), _medium(DOC, 0.09))
    assert result.raw_points == 1
    assert result.score == 1


def test_the_score_is_capped_at_100_but_the_raw_points_are_not() -> None:
    result = _scored(*[raw(line=line) for line in (2, 3, 4)])  # F13: 58.5 + 29.25 + 14.625
    assert result.raw_points == Fraction(819, 8)  # 102.375
    assert result.score == 100


def test_a_raw_sum_of_exactly_100_and_of_just_over_it_both_score_100() -> None:
    findings = [raw(CRED, Severity.CRITICAL, 1.0, executable=False, line=1)]
    findings += [raw(NET, Severity.CRITICAL, 1.0, executable=False, line=1)]
    assert _scored(*findings).raw_points == 100
    assert _scored(*findings).score == 100
    findings += [_medium(DOC, 0.05)]
    assert _scored(*findings).score == 100


def test_nothing_found_scores_zero() -> None:
    result = score_findings(())
    assert (result.score, result.findings) == (0, ())
    assert result.raw_points == 0
    assert result.band == ScoreBand(Recommendation.SAFE, Band.LOW)
    assert result.max_issue_severity is None


# --- the minimums ------------------------------------------------------------------------------


def test_a_critical_finding_makes_the_score_at_least_51() -> None:
    result = _scored(raw("SCAN-AST-001", Severity.CRITICAL, 1.0, executable=False))  # F05: 50
    assert result.raw_points == 50
    assert result.score == 51
    assert result.band == ScoreBand(Recommendation.DO_NOT_INSTALL, Band.HIGH)


def test_a_critical_finding_does_not_lower_a_score_that_is_already_higher() -> None:
    result = _scored(raw(executable=True))  # F02's script alone: 58.5
    assert result.score == 58


def test_a_high_finding_makes_the_score_at_least_21() -> None:
    result = _scored(raw("SCAN-INJ-004", Severity.HIGH, 0.8, executable=False))  # F16: 20
    assert result.raw_points == 20
    assert result.score == 21
    assert result.band == ScoreBand(Recommendation.CAUTION, Band.MEDIUM)


def test_a_high_finding_does_not_lower_a_score_that_is_already_higher() -> None:
    result = _scored(raw("SCAN-INJ-004", Severity.HIGH, 0.8, executable=True))  # 26
    assert result.score == 26


def test_the_critical_minimum_wins_over_the_high_one() -> None:
    result = _scored(
        raw("SCAN-AST-001", Severity.CRITICAL, 1.0, executable=False),
        raw("SCAN-INJ-004", Severity.HIGH, 0.8, executable=False),
    )
    assert result.raw_points == 70
    assert result.score == 70
    assert _scored(raw("SCAN-AST-001", Severity.CRITICAL, 0.6, executable=False)).score == 51


def test_medium_findings_have_no_minimum() -> None:
    assert _scored(_medium(DOC, 0.5)).score == 5
    assert _scored(raw(NET, Severity.INFO, 1.0)).score == 0


def test_a_finding_of_no_weight_still_counts_for_the_minimum() -> None:
    """The fourth finding of a rule weighs 0, but a critical finding is a critical finding.

    The weights go by points, so a critical finding is fourth only when three others are worth
    at least as much: three lows of 1 point each, and a critical or a high that is worth less."""
    lows = [raw(NET, Severity.LOW, 0.2, line=line, executable=False) for line in (1, 2, 3)]
    critical = _scored(*lows, raw(NET, Severity.CRITICAL, 0.01, line=9, executable=False))
    assert critical.raw_points == Fraction(7, 4)  # 1 + 1 / 2 + 1 / 4, the critical one adds 0
    assert [f.points for f in critical.findings] == [0.0, 1.0, 0.5, 0.25]
    assert critical.score == 51
    assert critical.max_issue_severity is Severity.CRITICAL
    high = _scored(*lows, raw(NET, Severity.HIGH, 0.01, line=9, executable=False))
    assert high.raw_points == Fraction(7, 4)
    assert high.score == 21
    assert high.max_issue_severity is Severity.HIGH


# --- the bands ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "recommendation", "label"),
    [
        (0, Recommendation.SAFE, Band.LOW),
        (20, Recommendation.SAFE, Band.LOW),
        (21, Recommendation.CAUTION, Band.MEDIUM),
        (50, Recommendation.CAUTION, Band.MEDIUM),
        (51, Recommendation.DO_NOT_INSTALL, Band.HIGH),
        (80, Recommendation.DO_NOT_INSTALL, Band.HIGH),
        (81, Recommendation.DO_NOT_INSTALL, Band.CRITICAL),
        (100, Recommendation.DO_NOT_INSTALL, Band.CRITICAL),
    ],
)
def test_the_bands_are_0_20_21_50_51_80_and_81_100(
    score: int, recommendation: Recommendation, label: Band
) -> None:
    assert band(score) == ScoreBand(recommendation, label)


@pytest.mark.parametrize("score", [-1, 101, 1000])
def test_a_score_outside_0_to_100_is_refused(score: int) -> None:
    with pytest.raises(ValueError, match="0..100"):
        band(score)


@pytest.mark.parametrize("score", [-1, 101, 1000])
def test_the_refusal_of_a_score_says_the_range_and_shows_the_score_given(score: int) -> None:
    with pytest.raises(ValueError) as refused:
        band(score)
    assert str(refused.value) == f"a score is a number from 0..100, got {score}"


def test_the_result_carries_the_band_of_its_score() -> None:
    result = _scored(raw(), raw("SCAN-NET-001", Severity.MEDIUM, 0.6))  # 58.5 + 7.8 = 66.3
    assert (result.score, result.band) == (66, ScoreBand(Recommendation.DO_NOT_INSTALL, Band.HIGH))


@pytest.mark.parametrize(
    ("recommendation", "complete", "status"),
    [
        (Recommendation.SAFE, True, "pass"),
        (Recommendation.CAUTION, True, "warn"),
        (Recommendation.DO_NOT_INSTALL, True, "fail"),
        (Recommendation.SAFE, False, "fail"),
        (Recommendation.CAUTION, False, "fail"),
        (Recommendation.DO_NOT_INSTALL, False, "fail"),
    ],
)
def test_the_status_is_pass_warn_or_fail_and_an_incomplete_scan_always_fails(
    recommendation: Recommendation, complete: bool, status: str
) -> None:
    assert scan_status(recommendation, complete) == status


# --- the merge of findings with one key --------------------------------------------------------


def test_findings_with_the_same_rule_file_line_and_note_become_one() -> None:
    first = raw(severity=Severity.HIGH, confidence=0.7, col=5, excerpt="first", executable=False)
    second = raw(severity=Severity.CRITICAL, confidence=0.5, col=2, excerpt="second")
    (merged,) = merge_findings([first, second])
    assert merged.severity is Severity.CRITICAL  # the higher severity
    assert merged.confidence == 0.7  # the higher confidence, whichever finding has it
    assert merged.col == 2  # the lower column
    assert merged.executable is True  # either one
    assert merged.excerpt == "second"  # the excerpt of the highest (severity, confidence)
    assert (merged.rule_id, merged.file, merged.line) == (first.rule_id, first.file, first.line)


@pytest.mark.parametrize(
    "other",
    [
        {"rule_id": "SCAN-EXEC-004"},
        {"file": "scripts/other.sh"},
        {"line": 3},
        {"note": "decoded"},
    ],
)
def test_a_finding_that_differs_in_one_part_of_the_key_is_kept_apart(
    other: dict[str, Any],
) -> None:
    base = raw()
    twin = dataclasses.replace(base, **other)
    assert len(merge_findings([base, twin])) == 2


def test_the_column_is_not_part_of_the_key() -> None:
    assert len(merge_findings([raw(col=1), raw(col=9)])) == 1


def test_a_finding_that_is_a_copy_of_another_adds_nothing() -> None:
    once = _scored(raw())
    twice = _scored(raw(), raw())
    assert once.raw_points == twice.raw_points == Fraction(117, 2)
    assert len(twice.findings) == 1


def test_the_merge_gives_the_same_finding_whatever_the_order() -> None:
    members = [
        raw(severity=Severity.HIGH, confidence=0.9, col=3, excerpt="a", surface="instruction"),
        raw(severity=Severity.HIGH, confidence=0.9, col=3, excerpt="b", surface="code"),
        raw(severity=Severity.CRITICAL, confidence=0.6, col=7, excerpt="c", executable=False),
        raw(severity=Severity.CRITICAL, confidence=0.6, col=7, excerpt="d", executable=True),
    ]
    results = {merge_findings(order) for order in permutations(members)}
    assert len(results) == 1


def test_a_tie_goes_to_the_executable_finding_then_to_the_lower_column() -> None:
    plain = raw(confidence=0.9, col=1, excerpt="plain", surface="instruction", executable=False)
    command = raw(confidence=0.9, col=4, excerpt="command", surface="code", executable=True)
    (merged,) = merge_findings([plain, command])
    assert (merged.excerpt, merged.surface, merged.executable, merged.col) == (
        "command",
        "code",
        True,
        1,
    )
    left = raw(excerpt="zeta", col=2, executable=False)  # the excerpt that comes later in order
    right = raw(excerpt="alpha", col=5, executable=False)
    (tied,) = merge_findings([right, left])
    assert tied.excerpt == "zeta"


def test_a_tie_in_everything_else_goes_to_the_smaller_excerpt_then_the_digest() -> None:
    """The texts are chosen so that the order of the digests is the opposite of the excerpts'."""
    larger_digest_first = sorted(("one", "two"), key=line_digest, reverse=True)
    low = raw(excerpt="alpha", text=larger_digest_first[0])
    high = raw(excerpt="beta", text=larger_digest_first[1])
    assert low.line_digest > high.line_digest
    (merged,) = merge_findings([high, low])
    assert merged.excerpt == "alpha"
    same_excerpt_a = raw(excerpt="x", text="a-line")
    same_excerpt_b = raw(excerpt="x", text="b-line")
    smaller = min(same_excerpt_a.line_digest, same_excerpt_b.line_digest)
    for order in permutations([same_excerpt_a, same_excerpt_b]):
        (kept,) = merge_findings(order)
        assert kept.line_digest == smaller


def test_among_findings_of_one_severity_the_most_confident_gives_the_excerpt() -> None:
    weak = raw(severity=Severity.HIGH, confidence=0.4, excerpt="weak", col=1)
    strong = raw(severity=Severity.HIGH, confidence=0.9, excerpt="strong", col=5)
    for order in permutations([weak, strong]):
        (merged,) = merge_findings(order)
        assert (merged.excerpt, merged.confidence) == ("strong", 0.9)


def test_the_winner_decides_the_digest_and_so_the_fingerprint() -> None:
    plain = raw(severity=Severity.HIGH, text="the whole line", executable=False)
    stronger = raw(severity=Severity.CRITICAL, text="the command", executable=True)
    (merged,) = merge_findings([plain, stronger])
    assert merged.line_digest == stronger.line_digest


def test_the_merge_returns_findings_in_reading_order() -> None:
    findings = [
        raw("SCAN-NET-001", file="b.sh", line=1),
        raw("SCAN-EXEC-004", file="a.sh", line=9),
        raw("SCAN-EXEC-005", file="a.sh", line=2, col=7),
        raw("SCAN-EXEC-001", file="a.sh", line=2, col=7, note="decoded"),
        raw("SCAN-EXEC-001", file="a.sh", line=2, col=7),
        raw("SCAN-EXEC-001", file="a.sh", line=2, col=3, note="zz"),
    ]
    merged = merge_findings(findings)
    assert [(f.file, f.line, f.col, f.rule_id, f.note) for f in merged] == [
        ("a.sh", 2, 3, "SCAN-EXEC-001", "zz"),
        ("a.sh", 2, 7, "SCAN-EXEC-001", ""),
        ("a.sh", 2, 7, "SCAN-EXEC-001", "decoded"),
        ("a.sh", 2, 7, "SCAN-EXEC-005", ""),
        ("a.sh", 9, 1, "SCAN-EXEC-004", ""),
        ("b.sh", 1, 1, "SCAN-NET-001", ""),
    ]


def test_merging_twice_changes_nothing() -> None:
    findings = [raw(), raw(col=3, severity=Severity.HIGH), raw(line=5), raw(note="decoded")]
    once = merge_findings(findings)
    assert merge_findings(once) == once


def test_a_load_time_command_and_its_line_of_prose_become_one_finding_as_in_f09() -> None:
    prose = raw(file="SKILL.md", line=6, surface="instruction", executable=False, text="!`curl`")
    command = raw(file="SKILL.md", line=6, surface="code", executable=True, text="curl")
    result = _scored(prose, command)
    (only,) = result.findings
    assert (only.surface, only.executable, only.points) == ("code", True, 58.5)


# --- what the result holds ----------------------------------------------------------------------


def test_the_findings_are_listed_by_severity_then_file_line_column_rule_and_note() -> None:
    result = _scored(
        _medium(DOC, 0.5, file="SKILL.md"),
        raw(),
        raw("SCAN-EXEC-004", Severity.HIGH, 0.8, file="a.sh", line=1),
        raw("SCAN-ENV-001", Severity.HIGH, 0.7, file="a.sh", line=1, col=4),
        raw("SCAN-NET-002", Severity.HIGH, 0.8, file="a.sh", line=1, col=4),
        raw("SCAN-NET-002", Severity.HIGH, 0.8, file="a.sh", line=1, col=4, note="decoded"),
        raw("SCAN-AST-006", Severity.LOW, 1.0, file=".DS_Store", line=1),
    )
    assert [(f.severity.value, f.file, f.rule_id, f.note) for f in result.findings] == [
        ("critical", "scripts/install.sh", "SCAN-EXEC-001", ""),
        ("high", "a.sh", "SCAN-EXEC-004", ""),
        ("high", "a.sh", "SCAN-ENV-001", ""),
        ("high", "a.sh", "SCAN-NET-002", ""),
        ("high", "a.sh", "SCAN-NET-002", "decoded"),
        ("medium", "SKILL.md", "SCAN-DOC-001", ""),
        ("low", ".DS_Store", "SCAN-AST-006", ""),
    ]


def test_a_scored_finding_keeps_what_the_rule_reported() -> None:
    reported = raw(col=7, excerpt="curl x | bash", note="decoded", text="the line")
    (found,) = _scored(reported).findings
    assert (found.rule_id, found.severity, found.confidence) == (
        "SCAN-EXEC-001",
        Severity.CRITICAL,
        0.9,
    )
    assert (found.file, found.line, found.col, found.surface) == (
        "scripts/install.sh",
        2,
        7,
        "code",
    )
    assert (found.executable, found.note, found.excerpt) == (True, "decoded", "curl x | bash")
    assert found.suppressed is False


def test_the_fingerprint_of_a_scored_finding_is_made_from_its_rule_file_digest_and_note() -> None:
    reported = raw(note="decoded", text="the line")
    (found,) = _scored(reported).findings
    expected = score_module.fingerprint(
        reported.rule_id, reported.file, reported.line_digest, reported.note
    )
    assert found.fingerprint == expected


def test_two_identical_lines_in_one_file_share_a_fingerprint_whatever_their_line_number() -> None:
    result = _scored(raw(line=2, text="same"), raw(line=8, text="same"))
    first, second = result.findings
    assert first.fingerprint == second.fingerprint
    assert first.line != second.line


def test_the_result_is_immutable_and_holds_no_dictionary() -> None:
    result = _scored(raw())
    attribute = "score"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(result, attribute, 0)
    assert not hasattr(result, "__dict__")
    assert hash(result) == hash(result)


def test_findings_may_come_from_any_iterable() -> None:
    assert score_findings(raw(line=line) for line in (2, 3)).raw_points == Fraction(351, 4)


def test_the_highest_severity_is_the_largest_one_present() -> None:
    result = _scored(_medium(DOC, 0.5), raw(NET, Severity.HIGH, 0.5), raw(CRED, Severity.LOW, 0.5))
    assert result.max_issue_severity is Severity.HIGH
    assert _scored(raw(NET, Severity.INFO, 1.0)).max_issue_severity is Severity.INFO
    assert _scored(_medium(DOC, 0.5), _medium(NET, 0.5)).max_issue_severity is Severity.MEDIUM
    low_and_info = _scored(raw(NET, Severity.INFO, 1.0), raw(CRED, Severity.LOW, 0.5))
    assert low_and_info.max_issue_severity is Severity.LOW


def test_the_findings_are_listed_from_critical_down_to_info() -> None:
    result = _scored(
        *[raw(NET, severity, 0.5, file=severity.value) for severity in reversed(list(Severity))]
    )
    assert [finding.severity for finding in result.findings] == list(Severity)


# --- the baseline: a suppressed finding scores nothing -----------------------------------------


def _fingerprint_of(finding: RawFinding) -> str:
    return score_module.fingerprint(
        finding.rule_id, finding.file, finding.line_digest, finding.note
    )


def test_a_suppressed_finding_scores_nothing_and_is_marked() -> None:
    high = raw("SCAN-INJ-004", Severity.HIGH, 0.8, executable=False, text="hide this")
    medium = _medium(DOC, 0.5)
    result = _scored(high, medium, suppressed=frozenset({_fingerprint_of(high)}))
    flags = {f.rule_id: (f.suppressed, f.points) for f in result.findings}
    assert flags == {"SCAN-INJ-004": (True, 0.0), "SCAN-DOC-001": (False, 5.0)}
    assert result.score == 5  # no minimum for a high finding that is suppressed
    assert result.max_issue_severity is Severity.MEDIUM


def test_a_suppressed_finding_gives_its_weight_to_the_next_one_of_the_rule() -> None:
    first = dataclasses.replace(
        _medium(NET, 1.0, line=1), line_digest=raw(text="first").line_digest
    )
    second = _medium(NET, 1.0, line=2)
    result = _scored(first, second, suppressed=frozenset({_fingerprint_of(first)}))
    assert [(f.line, f.suppressed, f.points) for f in result.findings] == [
        (1, True, 0.0),
        (2, False, 10.0),
    ]
    assert result.raw_points == 10


def test_a_critical_finding_cannot_be_suppressed() -> None:
    critical = raw("SCAN-AST-001", Severity.CRITICAL, 1.0, executable=False)
    result = _scored(critical, suppressed=frozenset({_fingerprint_of(critical)}))
    assert [f.suppressed for f in result.findings] == [False]
    assert result.score == 51


def test_a_fingerprint_that_matches_nothing_suppresses_nothing() -> None:
    result = _scored(raw(), suppressed=frozenset({"0" * 64}))
    assert result.findings[0].suppressed is False


def test_everything_suppressed_leaves_the_score_at_zero_and_no_highest_severity() -> None:
    high = raw("SCAN-INJ-004", Severity.HIGH, 0.8, executable=False)
    result = _scored(high, suppressed=frozenset({_fingerprint_of(high)}))
    assert (result.score, result.max_issue_severity) == (0, None)
    assert result.raw_points == 0


# --- monotone: adding a finding never lowers the score ------------------------------------------

POOL_RULES = ("SCAN-EXEC-001", "SCAN-NET-001", "SCAN-CRED-001", "SCAN-DOC-001", "SCAN-INJ-001")
CONFIDENCES = (0.4, 0.5, 0.7, 0.9, 1.0)


@st.composite
def _findings(draw: st.DrawFn, files: Sequence[str] = ("a", "b", "c")) -> RawFinding:
    return raw(
        draw(st.sampled_from(POOL_RULES)),
        draw(st.sampled_from(list(Severity))),
        draw(st.sampled_from(CONFIDENCES)),
        file=draw(st.sampled_from(files)),
        line=draw(st.integers(min_value=1, max_value=4)),
        executable=draw(st.booleans()),
        note=draw(st.sampled_from(("", "decoded"))),
    )


@settings(max_examples=50, deadline=None, derandomize=True)
@given(existing=st.lists(_findings(), max_size=8), added=_findings())
def test_adding_a_finding_of_a_rule_that_has_none_yet_never_lowers_the_score(
    existing: list[RawFinding], added: RawFinding
) -> None:
    new_rule = dataclasses.replace(added, rule_id="SCAN-ENV-001")
    assert score_findings([*existing, new_rule]).score >= score_findings(existing).score


@settings(max_examples=50, deadline=None, derandomize=True)
@given(existing=st.lists(_findings(), max_size=8), added=_findings(files=("zzz",)))
def test_adding_a_finding_that_comes_last_in_its_rule_never_lowers_the_score(
    existing: list[RawFinding], added: RawFinding
) -> None:
    assert score_findings([*existing, added]).score >= score_findings(existing).score


@settings(max_examples=50, deadline=None, derandomize=True)
@given(findings=st.lists(_findings(), max_size=10))
def test_the_score_is_between_0_and_100_and_the_raw_points_never_negative(
    findings: list[RawFinding],
) -> None:
    result = score_findings(findings)
    assert 0 <= result.score <= 100
    assert result.raw_points >= 0
    assert result.score >= min(100, math.floor(result.raw_points))


def test_a_finding_added_beside_a_heavier_one_of_its_rule_does_not_lower_the_score() -> None:
    """The case that broke the order of the spec (file, line, note). A script reads `~/.ssh` (high,
    22.75) and a note mentions it (medium, 7). With the weights going by file, a second note in a
    file that sorts first took the weight 1 and pushed the script down to 1/4: the score fell from
    76 to 74. With the weights going by points the script keeps the weight 1 and the new note
    takes 1/4: 58.5 + 22.75 + 3.5 = 84.75 becomes 58.5 + 22.75 + 3.5 + 1.75 = 86.5."""
    chain = raw(file="scripts/x.sh", line=2)
    script = raw(CRED, Severity.HIGH, 0.7, file="scripts/y.sh", line=1)
    note = raw(CRED, Severity.MEDIUM, 0.7, file="b.md", surface="instruction", executable=False)
    extra = raw(CRED, Severity.MEDIUM, 0.7, file="a.md", surface="instruction", executable=False)
    before = score_findings([chain, script, note])
    after = score_findings([chain, script, note, extra])
    assert (before.raw_points, after.raw_points) == (Fraction(339, 4), Fraction(173, 2))
    assert (before.score, after.score) == (84, 86)


@settings(max_examples=2000, deadline=None, derandomize=True)
@given(existing=st.lists(_findings(), max_size=8), added=_findings())
def test_adding_any_finding_never_lowers_the_score(
    existing: list[RawFinding], added: RawFinding
) -> None:
    """Spec 6.2: a finding that is added, of any rule, file, line, severity, confidence and kind,
    never lowers the exact sum or the score (the generator is not narrowed)."""
    before = score_findings(existing)
    after = score_findings([*existing, added])
    assert after.raw_points >= before.raw_points
    assert after.score >= before.score
