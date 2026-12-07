"""The score of a scan (S12 5.4, decisions D-S12-9 and D-S12-10), and the fingerprint of a finding.

Findings that share a key `(rule, file, line, note)` become one (`merge_findings`): the highest
severity, the highest confidence, the lowest column, executable if any of them is, and the
excerpt, digest and surface of the finding that ranks highest by (severity, confidence), a tie
going to the executable one, then to the lowest column, then to the smaller excerpt, digest and
surface, so the result does not depend on the order they come in. The merge is what makes a
load-time command rescanned as code and the line of prose that holds it one finding (F09).

Points. A finding is worth `severity points x confidence`, times 1.3 when it is an executable
component. The findings of one rule weigh 1, 1/2, 1/4 and then nothing, in the order of their
points, largest first, a tie going to the earlier file, line and note.

Spec defect, decided by the lead of the build (the property wins over the sentence). Spec 6.2 says
"for each rule_id: sort its findings by (file, line, note); weights 1.0, 0.5, 0.25, then 0.0" and
also "adding a finding never lowers the score", and the two cannot both hold. EXEC-001 critical
script 58.5 + CRED-001 medium note 7.0 in b.md + CRED-001 high script 22.75 in scripts/y.sh is
76.875 (score 76); one more CRED-001 medium note in a.md sorts first, takes the weight 1 and pushes
the script to the weight 1/4: 74.6875 (score 74). Weighing by points keeps the weights on the
largest findings, so a finding that is added can only take a weight from a smaller one, and the
sum, and with it the score, never falls. No number of the F table of the spec changes
(tests/security/test_score_fixture_arithmetic.py holds them).

The sum is exact, in fractions: a confidence enters as the fraction its text reads as (0.59 is
59/100), because the nearest binary float is not, and a float sum puts a score one too low for
some sums that are whole numbers. The score is the floor of the sum, at most 100, and at least 51
with a critical finding or 21 with a high one. `Finding.points` is the weighted contribution of
the finding, shown to two decimals (half up, not to even), which is 0 for a suppressed finding and
for the fourth and later finding of a rule.

A suppressed finding (its fingerprint is in the baseline) scores nothing and gives its weight to
the next finding of its rule, and a critical finding is never suppressed, whatever the baseline
holds. The highest severity of the result is that of the findings that are not suppressed.

Bands: 0 to 20 `SAFE`/`LOW`, 21 to 50 `CAUTION`/`MEDIUM`, 51 to 80 `DO_NOT_INSTALL`/`HIGH`, 81 to
100 `DO_NOT_INSTALL`/`CRITICAL`. A scan that is not complete is `fail` whatever its band
(`scan_status`).

The fingerprint is `sha256(rule NUL file NUL line digest [NUL note])`: the note joins only when it
is not empty, which keeps the golden of the spec (EXEC-001 on `scripts/install.sh`) and keeps
apart two findings of one rule on one line that differ in their note. Standard library only.
"""

import hashlib
import math
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from typing import Final, NamedTuple

from yakiire.security.models import (
    SEVERITY_POINTS,
    Band,
    Finding,
    RawFinding,
    Recommendation,
    ScanStatus,
    Severity,
)

RULE_WEIGHTS: Final = (Fraction(1), Fraction(1, 2), Fraction(1, 4))  # the fourth finding weighs 0
EXECUTABLE_FACTOR: Final = Fraction(13, 10)
MAX_SCORE: Final = 100
MIN_WITH_CRITICAL: Final = 51
MIN_WITH_HIGH: Final = 21
SAFE_MAX: Final = 20
CAUTION_MAX: Final = 50
HIGH_MAX: Final = 80
POINTS_DECIMALS: Final = 2

_SEVERITY_ORDER: Final = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
_RANK: Final = {severity: rank for rank, severity in enumerate(_SEVERITY_ORDER)}
_NUL: Final = "\0"
_DIGEST_LENGTH: Final = 64
_HEX: Final = frozenset("0123456789abcdef")
_HALF: Final = Fraction(1, 2)
_POINTS_SCALE: Final = 10**POINTS_DECIMALS

type _MergeKey = tuple[str, str, int, str]


class ScoreBand(NamedTuple):
    """What a score means: the recommendation and the label of `risk_assessment.severity`."""

    recommendation: Recommendation
    severity: Band


@dataclass(frozen=True, slots=True)
class Scored:
    """The outcome of scoring: the merged findings in report order, the exact sum of the points,
    the score and its band, and the highest severity among the findings that are not suppressed
    (None when there are none)."""

    findings: tuple[Finding, ...]
    raw_points: Fraction
    score: int
    band: ScoreBand
    max_issue_severity: Severity | None


# --- the fingerprint -----------------------------------------------------------------------------


def fingerprint(rule_id: str, file: str, line_digest: str, note: str = "") -> str:
    """The identity of a finding that survives a change of its line number.

    `line_digest` is the sha256 of the stripped matched line (of the file's bytes for a finding on
    the file as a whole), 64 lowercase hex characters; a ValueError says when it is not. A file name
    with a lone surrogate (what `os.fsdecode` gives for a name that is not UTF-8) is encoded as it
    stands.
    """
    if len(line_digest) != _DIGEST_LENGTH or not set(line_digest) <= _HEX:
        raise ValueError(f"the line digest must be 64 lowercase hex characters: {line_digest!r}")
    parts = [rule_id, file, line_digest]
    if note:
        parts.append(note)
    return hashlib.sha256(_NUL.join(parts).encode("utf-8", errors="surrogatepass")).hexdigest()


# --- the merge -----------------------------------------------------------------------------------


def merge_findings(raw: Iterable[RawFinding]) -> tuple[RawFinding, ...]:
    """One finding for each key `(rule_id, file, line, note)`, in reading order.

    Reading order is (file, line, column, rule id, note). The merge does not depend on the order
    the findings are given in.
    """
    groups: dict[_MergeKey, list[RawFinding]] = {}
    for finding in raw:
        key = (finding.rule_id, finding.file, finding.line, finding.note)
        groups.setdefault(key, []).append(finding)
    merged = (_merge_group(group) for group in groups.values())
    return tuple(sorted(merged, key=_reading_order))


def _reading_order(finding: RawFinding) -> tuple[str, int, int, str, str]:
    return (finding.file, finding.line, finding.col, finding.rule_id, finding.note)


def _merge_group(group: list[RawFinding]) -> RawFinding:
    winner = min(group, key=_winner_order)
    return replace(
        winner,
        severity=min((finding.severity for finding in group), key=_RANK.__getitem__),
        confidence=max(finding.confidence for finding in group),
        col=min(finding.col for finding in group),
        executable=any(finding.executable for finding in group),
    )


def _winner_order(finding: RawFinding) -> tuple[int, float, bool, int, str, str, str]:
    """The member of a group that gives the merged finding its excerpt, digest and surface: the
    highest severity, then the highest confidence, then an executable one, then the lowest column;
    what is left is told apart by the excerpt, the digest and the surface (every part the merged
    finding takes from the winner) so that no order of input matters."""
    return (
        _RANK[finding.severity],
        -finding.confidence,
        not finding.executable,
        finding.col,
        finding.excerpt,
        finding.line_digest,
        finding.surface,
    )


# --- the score -----------------------------------------------------------------------------------


def score_findings(
    findings: Iterable[RawFinding], suppressed: Collection[str] = frozenset()
) -> Scored:
    """Merge `findings`, give each its points, its fingerprint and whether it is suppressed
    (`suppressed` holds fingerprints), and work out the score, the band and the highest severity.
    The findings of the result are in report order: severity first (critical first), then file,
    line, column, rule id and note."""
    merged = merge_findings(findings)
    prints = [fingerprint(each.rule_id, each.file, each.line_digest, each.note) for each in merged]
    flags = [
        each.severity is not Severity.CRITICAL and print_ in suppressed
        for each, print_ in zip(merged, prints, strict=True)
    ]
    shares = _shares(merged, flags)
    live = [each.severity for each, flag in zip(merged, flags, strict=True) if not flag]
    raw_points = sum(shares, Fraction(0))
    score = _score_of(raw_points, live)
    reported = sorted(
        (
            _reported(each, print_, flag, share)
            for each, print_, flag, share in zip(merged, prints, flags, shares, strict=True)
        ),
        key=_report_order,
    )
    return Scored(
        findings=tuple(reported),
        raw_points=raw_points,
        score=score,
        band=band(score),
        max_issue_severity=min(live, key=_RANK.__getitem__, default=None),
    )


def _reported(finding: RawFinding, print_: str, is_suppressed: bool, share: Fraction) -> Finding:
    return Finding(
        rule_id=finding.rule_id,
        severity=finding.severity,
        confidence=finding.confidence,
        file=finding.file,
        line=finding.line,
        col=finding.col,
        surface=finding.surface,
        executable=finding.executable,
        note=finding.note,
        excerpt=finding.excerpt,
        points=_shown(share),
        suppressed=is_suppressed,
        fingerprint=print_,
    )


def _report_order(finding: Finding) -> int:
    """Critical first. The sort is stable, so the findings of one severity stay in the reading
    order that `merge_findings` gave them: file, line, column, rule id and note."""
    return _RANK[finding.severity]


def _points_of(finding: RawFinding) -> Fraction:
    """What the finding is worth before its weight: exact, from the text of its confidence."""
    points = SEVERITY_POINTS[finding.severity] * Fraction(repr(finding.confidence))
    return points * EXECUTABLE_FACTOR if finding.executable else points


def _shares(findings: Sequence[RawFinding], suppressed: Sequence[bool]) -> list[Fraction]:
    """The weighted points of each finding, in the order of `findings`. The findings of a rule take
    the weights in the order of their points, largest first, then of their file, line and note
    (spec 6.2 sorts by file, line and note alone, which breaks its own property that adding a
    finding never lowers the score: see the module docstring); a suppressed one takes none."""
    by_rule: dict[str, list[int]] = {}
    for index, finding in enumerate(findings):
        if not suppressed[index]:
            by_rule.setdefault(finding.rule_id, []).append(index)
    worth = [_points_of(finding) for finding in findings]
    shares = [Fraction(0)] * len(findings)
    for indexes in by_rule.values():
        indexes.sort(key=lambda i: _weight_order(findings[i], worth[i]))
        for weight, index in zip(RULE_WEIGHTS, indexes, strict=False):
            shares[index] = worth[index] * weight
    return shares


def _weight_order(finding: RawFinding, points: Fraction) -> tuple[Fraction, str, int, str]:
    """Who takes the larger weight: the larger points, then the earlier file, line and note."""
    return (-points, finding.file, finding.line, finding.note)


def _score_of(raw_points: Fraction, live: Sequence[Severity]) -> int:
    """The floor of the exact sum, at most 100, raised to the minimum of the worst severity."""
    score = min(MAX_SCORE, math.floor(raw_points))
    if Severity.CRITICAL in live:
        return max(score, MIN_WITH_CRITICAL)
    if Severity.HIGH in live:
        return max(score, MIN_WITH_HIGH)
    return score


def _shown(share: Fraction) -> float:
    """`share` to `POINTS_DECIMALS` decimals, a tie going up (14.625 shows as 14.63)."""
    return math.floor(share * _POINTS_SCALE + _HALF) / _POINTS_SCALE


# --- bands and status ----------------------------------------------------------------------------


def band(score: int) -> ScoreBand:
    """The band of a score from 0 to 100. Raises ValueError for any other number."""
    if not 0 <= score <= MAX_SCORE:
        raise ValueError(f"a score is a number from 0..{MAX_SCORE}, got {score}")
    if score <= SAFE_MAX:
        return ScoreBand(Recommendation.SAFE, Band.LOW)
    if score <= CAUTION_MAX:
        return ScoreBand(Recommendation.CAUTION, Band.MEDIUM)
    if score <= HIGH_MAX:
        return ScoreBand(Recommendation.DO_NOT_INSTALL, Band.HIGH)
    return ScoreBand(Recommendation.DO_NOT_INSTALL, Band.CRITICAL)


def scan_status(recommendation: Recommendation, is_complete: bool) -> ScanStatus:
    """`pass` for a complete scan of band SAFE, `warn` for CAUTION, else `fail`. A scan that is not
    complete is treated as DO_NOT_INSTALL (D-S12-10), so it fails."""
    if not is_complete:
        return "fail"
    if recommendation is Recommendation.SAFE:
        return "pass"
    if recommendation is Recommendation.CAUTION:
        return "warn"
    return "fail"
