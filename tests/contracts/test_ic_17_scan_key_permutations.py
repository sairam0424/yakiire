"""IC-17, the stated key of the S12 issues holds whatever order the findings are given in.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-17 Determinism: two runs on the same tree with a fixed clock give byte-identical stdout;
    arrays have stated sort keys.

and the key the plan states for S12 (spec defects and ambiguities, number 13): `issues[]` by
`(severity rank, file, line, col, rule_id, note)`.

The scanner emits its findings in an order of its own, and the notes that tell two findings of one
rule at one place apart are emitted in their own order already, so a run of the program cannot tell
a key that ends in the note from a key that leaves it out. The scoring step is what gives the
order, so it is called here on the findings of a tree built to put every part of the key to the
test and given them in every rotation, in the reverse order and in two hundred seeded shuffles;
the result is the one order the key gives each time.

The eight findings are chosen so that each pair of neighbours differs first in one part of the key
and, in every part after it, is the other way round or the same:

- a critical finding in the file that sorts last and a medium one in the file that sorts first,
  so that the severity rank is the first part of the key;
- among the six findings of one severity, the first two differ in the file (the first stands on a
  later line), the next in the line (the first stands at a later column), the next in the column
  (the first has the later rule id), the next in the rule id (the first has the later note) and the
  last two in the note alone.
"""

import hashlib
import random
from dataclasses import dataclass
from typing import Final

from yakiire.security.models import RawFinding, Severity
from yakiire.security.score import score_findings

SHUFFLES: Final = 200
SEED: Final = 17
CONFIDENCE: Final = 0.8
DIGEST: Final = hashlib.sha256(b"one line of text").hexdigest()
NET: Final = "SCAN-NET-002"
ENV: Final = "SCAN-ENV-001"
EXEC: Final = "SCAN-EXEC-001"
DOC: Final = "SCAN-DOC-001"
KEY_PARTS: Final = ("file", "line", "col", "rule", "note")


@dataclass(frozen=True, slots=True)
class Place:
    """One finding: the severity and the five parts of the key that follow it."""

    severity: Severity
    file: str
    line: int
    col: int
    rule: str
    note: str

    def key(self) -> tuple[str | int, ...]:
        return (self.file, self.line, self.col, self.rule, self.note)

    def raw(self) -> RawFinding:
        return RawFinding(
            rule_id=self.rule,
            severity=self.severity,
            confidence=CONFIDENCE,
            file=self.file,
            line=self.line,
            col=self.col,
            surface="code",
            executable=False,
            line_digest=DIGEST,
            note=self.note,
        )


# The order the key gives, written out by hand: the critical finding, the six high ones, the
# medium one.
IN_ORDER: Final = (
    Place(Severity.CRITICAL, "z.md", 9, 9, EXEC, "z"),
    Place(Severity.HIGH, "a.md", 9, 9, NET, "c"),
    Place(Severity.HIGH, "b.md", 1, 9, NET, "c"),
    Place(Severity.HIGH, "b.md", 2, 1, NET, "c"),
    Place(Severity.HIGH, "b.md", 2, 2, ENV, "c"),
    Place(Severity.HIGH, "b.md", 2, 2, NET, "a"),
    Place(Severity.HIGH, "b.md", 2, 2, NET, "b"),
    Place(Severity.MEDIUM, "0.md", 1, 1, DOC, ""),
)
HIGH_PLACES: Final = IN_ORDER[1:-1]


def _reported(given: list[Place]) -> list[Place]:
    scored = score_findings([place.raw() for place in given])
    return [
        Place(each.severity, each.file, each.line, each.col, each.rule_id, each.note)
        for each in scored.findings
    ]


def test_the_findings_are_in_the_order_of_the_key_whatever_the_order_they_are_given_in() -> None:
    expected = list(IN_ORDER)
    assert len(_reported(expected)) == len(expected)
    for shift in range(len(IN_ORDER)):
        assert _reported(expected[shift:] + expected[:shift]) == expected
    assert _reported(expected[::-1]) == expected


def test_the_findings_are_in_the_order_of_the_key_in_seeded_shuffles() -> None:
    chooser = random.Random(SEED)
    expected = list(IN_ORDER)
    for _ in range(SHUFFLES):
        given = list(IN_ORDER)
        chooser.shuffle(given)
        assert _reported(given) == expected, given


def _compare(first: str | int, second: str | int) -> int:
    """-1, 0 or 1 as `first` is less than, equal to or greater than `second`, both of one type."""
    if isinstance(first, int) and isinstance(second, int):
        return (first > second) - (first < second)
    assert isinstance(first, str)
    assert isinstance(second, str)
    return (first > second) - (first < second)


def test_each_part_of_the_key_decides_where_the_parts_after_it_say_the_opposite() -> None:
    """The six findings of one severity put the five parts of the key apart: neighbours first
    differ in the file, the line, the column, the rule id and the note in turn; in the part that
    decides the first neighbour is the lesser and in no part after it is the first the lesser."""
    deciding: list[str] = []
    for first, second in zip(HIGH_PLACES, HIGH_PLACES[1:], strict=False):
        signs = [_compare(a, b) for a, b in zip(first.key(), second.key(), strict=True)]
        at = next(index for index, sign in enumerate(signs) if sign != 0)
        assert signs[at] < 0
        assert all(sign >= 0 for sign in signs[at + 1 :])
        deciding.append(KEY_PARTS[at])
    assert deciding == list(KEY_PARTS)
    assert IN_ORDER[0].file > IN_ORDER[-1].file
    assert IN_ORDER[0].severity is Severity.CRITICAL
    assert IN_ORDER[-1].severity is Severity.MEDIUM
