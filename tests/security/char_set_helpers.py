"""What the character-set tests of SCAN-NET-003 and SCAN-EXEC-006 share (fix round 4 of step 15).

A class of characters inside a regex (`[abdf-z]`, `[ \\t;&|)`,\\]}>]`) is only pinned when a row
fails for every character that is added to it and for every one that is dropped. A table of sample
letters pins the letters it holds and nothing else: the verifier of round 4 dropped one letter of
the flag class of netcat (`-e`, `-c`) and one of the option class of `rm`, and no row failed.

A `Slot` is one place of a hit line where one character stands (`HOLE`) and the set of characters
that keep the line a hit. The test tries every printable ASCII character, the tab and the line break
in the hole. A character that is read and that the slot does not list, and a character that is
listed and not read, are both failures, so that adding or dropping any single character of a class
turns a row red. A `Count` is the same for a repeat: a piece repeated N times, and the numbers of
repeats that are read.

No file of these tests holds a whole attack line: each one is joined from parts at run time.
"""

import re
import string
from dataclasses import dataclass
from typing import Final

HOLE: Final = "\x00"
BLANKS: Final = " \t"
LOWER: Final = string.ascii_lowercase
UPPER: Final = string.ascii_uppercase
LETTERS: Final = LOWER + UPPER
DIGITS: Final = string.digits
NAME_CHARS: Final = LETTERS + DIGITS + "_"
PRINTABLE: Final = "".join(chr(code) for code in range(0x21, 0x7F)) + BLANKS
LINE_BREAK: Final = "\n"
# a line break is tried too: no gap of a command holds one, and where a word starts or ends it is
# a boundary like a blank (`$` and `\b` read it as one)
PROBES: Final = PRINTABLE + LINE_BREAK
EXTRA_REPEATS: Final = 2  # how many repeats beyond the largest one that is read are tried


@dataclass(frozen=True, slots=True)
class Slot:
    """A hit line with one character missing, and the characters that complete it."""

    form: int
    name: str
    template: str
    reads: str
    is_gap: bool = False  # the hole is a gap between two words, which a line break always ends


@dataclass(frozen=True, slots=True)
class Count:
    """A hit line with a piece repeated, and the numbers of repeats that are read."""

    form: int
    name: str
    template: str
    piece: str
    reads: tuple[int, ...]
    tried: int = 0  # for a repeat that has no upper bound: how many repeats are tried, at most


def without(chars: str, *removed: str) -> str:
    """`chars` with every character of the other arguments taken out."""
    return "".join(char for char in chars if not any(char in each for each in removed))


def difference(pattern: re.Pattern[str], slot: Slot) -> tuple[str, str]:
    """The characters that `pattern` reads in the hole of `slot` but the slot does not list, and
    the characters the slot lists that `pattern` does not read; both empty when they agree."""
    read = {char for char in PROBES if pattern.search(slot.template.replace(HOLE, char))}
    wanted = set(slot.reads)
    return "".join(sorted(read - wanted)), "".join(sorted(wanted - read))


def repeats_read(pattern: re.Pattern[str], count: Count) -> tuple[int, ...]:
    """The numbers of repeats of the piece, from none up to two beyond the largest one that is
    expected, that `pattern` reads."""
    largest = count.tried or max(count.reads) + EXTRA_REPEATS
    return tuple(
        number
        for number in range(largest + 1)
        if pattern.search(count.template.replace(HOLE, count.piece * number))
    )


def blanks_doubled(line: str) -> tuple[str, ...]:
    """The line with every blank doubled, with every blank a tab, and with every blank a run of
    a blank, a tab and a blank: a blank of a command is a run of blanks, and a tab is a blank."""
    return (line.replace(" ", "  "), line.replace(" ", "\t"), line.replace(" ", " \t "))
