"""What reads the documents for the two ledgers, and how a ledger is compared with them.

The first ledger holds every number of a document: the digits of `10,000` and `3.12`, the digits
inside a word (`base64`), and the number words that count something (`one`, `eight`, `half`, `a
third`). Each occurrence is listed once, in the order of the document, with the two words on each
side of it (the number between brackets) and either what it is tied to in the code (a constant or a
registry, evaluated in the test, the unit conversion shown in the expression) or a `prose` reason.
The second ledger holds every inline code token and every line of a code block that is not an
example output, by the line it is in (the first characters of the line name it) and by what kind of
thing it is, which decides how it is checked against the code (`test_docs_ledger_checks`).

A ledger that cannot fail is no ledger, so each comparison here is two-way: a number or a token in a
document that is not in the ledger fails, and so does a ledger entry that is no longer in the
document. The example outputs (a fenced block that starts with `$ yakiire `) are left out: the
tests of `test_docs_examples` compare them with the real output, byte for byte. A number inside an
inline code span is a part of its token and belongs to the second ledger.
"""

import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from fractions import Fraction
from itertools import chain
from typing import Final

import pytest

from tests.contracts.test_docs_support import FENCE, PROMPT

WINDOW_WORDS: Final = 2
ANCHOR_CHARS: Final = 28
MIN_REASON_CHARS: Final = 12
COMMENT_MARK: Final = " #"
SPAN: Final = re.compile(r"`[^`\n]*`")
SPAN_TEXT: Final = re.compile(r"`([^`\n]+)`")
NUMBER: Final = re.compile(r"\d+(?:[.,]\d+)*")
WORD: Final = re.compile(r"\S+")

_CARDINALS: Final = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
]
_TENS: Final = ["twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]
_ORDINALS: Final = [
    "first",
    "second",
    "third",
    "fourth",
    "fifth",
    "sixth",
    "seventh",
    "eighth",
    "ninth",
    "tenth",
]
_FRACTIONS: Final = {
    "half": 2,
    "halves": 2,
    "third": 3,
    "thirds": 3,
    "quarter": 4,
    "quarters": 4,
    "fifth": 5,
    "fifths": 5,
    "tenth": 10,
    "tenths": 10,
}
_TIMES: Final = {"once": 1, "twice": 2, "single": 1, "double": 2, "both": 2}
_SCALES: Final = {"hundred": 100, "thousand": 1_000, "million": 1_000_000}


def _word_meanings() -> dict[str, frozenset[Fraction]]:
    found: dict[str, set[Fraction]] = {}
    pairs = [
        *((word, value) for value, word in enumerate(_CARDINALS)),
        *((word, 20 + 10 * index) for index, word in enumerate(_TENS)),
        *((word, 1 + index) for index, word in enumerate(_ORDINALS)),
        *_SCALES.items(),
        *_TIMES.items(),
    ]
    for word, value in pairs:
        found.setdefault(word, set()).add(Fraction(value))
    for word, parts in _FRACTIONS.items():
        found.setdefault(word, set()).add(Fraction(1, parts))
    return {word: frozenset(values) for word, values in found.items()}


WORD_MEANINGS: Final = _word_meanings()
NUMBER_WORD: Final = re.compile(
    r"\b(?:" + "|".join(sorted(WORD_MEANINGS, key=len, reverse=True)) + r")\b", re.IGNORECASE
)

type Truth = int | float | str | Fraction


@dataclass(frozen=True, slots=True)
class Line:
    """One line of a document that is not part of an example output."""

    number: int
    text: str
    fenced: bool


@dataclass(frozen=True, slots=True)
class Occurrence:
    """A number or number word of a line, with the words around it."""

    token: str
    window: str
    line: int


@dataclass(frozen=True, slots=True)
class NumberEntry:
    """What the ledger says about one occurrence: tied to a value of the code, or prose."""

    window: str
    truth: Truth | None
    reason: str


@dataclass(frozen=True, slots=True)
class Block:
    """A line that holds code tokens, named by its first characters."""

    anchor: str
    line: int
    tokens: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Group:
    """Tokens of one kind, checked the same way against the code (see `test_docs_ledger_checks`)."""

    kind: str
    scope: str
    tokens: tuple[str, ...]
    allowed: frozenset[str] = frozenset()
    note: str = ""


@dataclass(frozen=True, slots=True)
class Entry:
    """What the second ledger says about the tokens of one block."""

    anchor: str
    groups: tuple[Group, ...]


def tie(window: str, truth: Truth) -> NumberEntry:
    """An occurrence whose value is `truth`, a value that the test read from the code."""
    return NumberEntry(window, truth, "")


def prose(window: str, reason: str) -> NumberEntry:
    """An occurrence that says nothing about the code, with the reason."""
    return NumberEntry(window, None, reason)


# --- reading a document -------------------------------------------------------------------------


def _closing(raw: Sequence[str], opened: int) -> int:
    for index in range(opened + 1, len(raw)):
        if raw[index].startswith(FENCE):
            return index
    pytest.fail(f"the fence opened on line {opened + 1} is never closed")


def scrub(text: str) -> tuple[Line, ...]:
    """The lines of `text` outside the fences and the example outputs, with their numbers.

    The lines of a fenced block that is not an example output stay (marked `fenced`); the fence
    lines and the blocks that start with the prompt `$ yakiire ` are left out.
    """
    raw = text.split("\n")
    kept: list[Line] = []
    index = 0
    while index < len(raw):
        if not raw[index].startswith(FENCE):
            kept.append(Line(index + 1, raw[index], False))
            index += 1
            continue
        close = _closing(raw, index)
        body = raw[index + 1 : close]
        if not (body and body[0].startswith(PROMPT)):
            kept.extend(Line(index + 2 + at, line, True) for at, line in enumerate(body))
        index = close + 1
    return tuple(kept)


def meanings(token: str) -> frozenset[Fraction]:
    """The values a number token can stand for (`third` is 3 and a third)."""
    known = WORD_MEANINGS.get(token.lower())
    if known is not None:
        return known
    try:
        return frozenset({Fraction(token.replace(",", ""))})
    except ValueError:
        return frozenset()


def matches(token: str, truth: Truth) -> bool:
    """Whether `token` of a document says `truth` (a string is compared as text)."""
    if isinstance(truth, str):
        return token == truth
    if isinstance(truth, Fraction):
        value = truth
    elif isinstance(truth, int):
        value = Fraction(int(truth))
    else:
        value = Fraction(str(truth))
    return value in meanings(token)


def _occurrences_in(line: Line) -> list[Occurrence]:
    text = line.text
    masked = SPAN.sub(lambda span: "\0" * len(span.group()), text)
    spots = sorted(
        (found.start(), found.end())
        for found in chain(NUMBER.finditer(masked), NUMBER_WORD.finditer(masked))
    )
    words = [(found.start(), found.end()) for found in WORD.finditer(text)]
    starts = [start for start, _ in words]
    found_here: list[Occurrence] = []
    for start, end in spots:
        at = bisect_right(starts, start) - 1
        word_start, word_end = words[at]
        glued = f"{text[word_start:start]}[{text[start:end]}]{text[end:word_end]}"
        left = [text[a:b] for a, b in words[max(0, at - WINDOW_WORDS) : at]]
        right = [text[a:b] for a, b in words[at + 1 : at + 1 + WINDOW_WORDS]]
        found_here.append(
            Occurrence(text[start:end], " ".join([*left, glued, *right]), line.number)
        )
    return found_here


def number_occurrences(lines: Sequence[Line]) -> tuple[Occurrence, ...]:
    """Every number and number word outside the code spans, in the order of the document."""
    return tuple(chain.from_iterable(_occurrences_in(line) for line in lines))


def _tokens_of(line: Line, code_part: str) -> tuple[str, ...]:
    if line.fenced:
        token = " ".join(code_part.split())
        return (token,) if token else ()
    if line.text.count("`") % 2:
        pytest.fail(f"line {line.number} has an odd number of backticks: {line.text[:60]!r}")
    return tuple(dict.fromkeys(" ".join(found.split()) for found in SPAN_TEXT.findall(line.text)))


def blocks(lines: Sequence[Line]) -> tuple[Block, ...]:
    """The lines that hold code tokens: an inline span, or a line of a code block."""
    seen: Counter[str] = Counter()
    found: list[Block] = []
    for line in lines:
        code_part = line.text.split(COMMENT_MARK)[0] if line.fenced else line.text
        tokens = _tokens_of(line, code_part)
        if not tokens:
            continue
        anchor = code_part[:ANCHOR_CHARS].rstrip()
        seen[anchor] += 1
        if seen[anchor] > 1:
            anchor = f"{anchor} #{seen[anchor]}"
        found.append(Block(anchor, line.number, tokens))
    return tuple(found)


# --- comparing a ledger with what was read ------------------------------------------------------


def _tie_problem(entry: NumberEntry, found: Occurrence) -> str | None:
    where = f"line {found.line}: {found.window}"
    if entry.truth is None:
        if len(entry.reason) < MIN_REASON_CHARS:
            return f"{where}: the reason of a prose entry is too short: {entry.reason!r}"
        return None
    if matches(found.token, entry.truth):
        return None
    return f"{where}: the document says {found.token}, the code says {entry.truth}"


def number_problems(entries: Sequence[NumberEntry], found: Sequence[Occurrence]) -> list[str]:
    """Every difference between the number ledger and the numbers of the document, both ways."""
    ledger = [entry.window for entry in entries]
    actual = [each.window for each in found]
    problems: list[str] = []
    matcher = SequenceMatcher(None, ledger, actual, autojunk=False)
    for tag, a_from, a_to, b_from, b_to in matcher.get_opcodes():
        if tag == "equal":
            checked = (
                _tie_problem(entries[a_from + at], found[b_from + at])
                for at in range(a_to - a_from)
            )
            problems.extend(problem for problem in checked if problem is not None)
            continue
        problems.extend(f"ledger entry no longer in the document: {w}" for w in ledger[a_from:a_to])
        problems.extend(
            f"line {each.line}: number not in the ledger: {each.window}"
            for each in found[b_from:b_to]
        )
    return problems


def block_problems(entries: Sequence[Entry], found: Sequence[Block]) -> list[str]:
    """Every difference between the token ledger and the blocks of the document, both ways."""
    by_anchor = {entry.anchor: entry for entry in entries}
    problems = [
        f"two ledger entries start with {anchor!r}"
        for anchor, count in Counter(entry.anchor for entry in entries).items()
        if count > 1
    ]
    present = {block.anchor for block in found}
    for block in found:
        entry = by_anchor.get(block.anchor)
        if entry is None:
            problems.append(f"line {block.line}: no entry for {block.anchor!r}: {block.tokens}")
            continue
        listed = {token for group in entry.groups for token in group.tokens}
        problems.extend(
            f"line {block.line}: {token!r} is not in the ledger entry of {block.anchor!r}"
            for token in block.tokens
            if token not in listed
        )
        problems.extend(
            f"{token!r} is no longer in the line {block.anchor!r}"
            for token in sorted(listed - set(block.tokens))
        )
    problems.extend(
        f"ledger entry no longer in the document: {anchor!r}"
        for anchor in by_anchor
        if anchor not in present
    )
    return problems
