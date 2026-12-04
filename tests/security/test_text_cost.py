"""What the hidden-character scan reads of a line (S12 5.2 step 5), counted and not timed.

`test_a_huge_line_of_joiners_is_reported_quickly_...` in `test_text_pipeline` gates on the wall
clock, which a slow or busy machine can fail. The test here counts instead: the line is a string
that adds the length of every piece cut out of it (by an index or a slice) to a tally, so a scan
that looks at a fixed number of characters around each joiner passes on any machine and a scan that
copies part of the line for each joiner (the work then grows with the square of the line) fails.
"""

from typing import Final, SupportsIndex

from tests.security.test_text_pipeline import WOMAN, ZWJ
from yakiire.security.text import hidden_code_points

JOINERS: Final = 2_000
# A joiner looks at the character before it (one slice, to step over a selector, and the character
# found there) and at the one after it: three single characters. One more is allowed for.
CHARACTERS_READ_PER_JOINER: Final = 4


def counting(text: str, tally: list[int]) -> str:
    """`text` as a string that appends the length of each piece taken from it by an index or a
    slice to `tally`. The search itself (the regular expression) is not counted."""

    class Counting(str):
        def __getitem__(self, key: SupportsIndex | slice, /) -> str:
            piece = super().__getitem__(key)
            tally.append(len(piece))
            return piece

    return Counting(text)


def test_a_line_of_joiners_is_scanned_by_looking_at_a_few_characters_around_each() -> None:
    tally: list[int] = []
    line = counting(f"{WOMAN}{ZWJ}" * JOINERS, tally)
    assert hidden_code_points(line) == [0x200D]  # all but the last sit between two emoji
    assert sum(tally) <= CHARACTERS_READ_PER_JOINER * JOINERS
