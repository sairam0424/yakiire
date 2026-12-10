"""The text pipeline of the scanner (S12 5.2 steps 3 to 5 and 10).

What a file's bytes go through before a rule sees them:

- `decode_text`: strict UTF-8, no NUL; a failure is a value, not an exception.
- `split_lines`: CRLF normalised for matching only, then split on the single character LF (never
  `str.splitlines`, which also splits on `\\x0b`, `\\x85`, U+2028 and more), so line numbers are
  what an editor shows and what the linter reports. A final line end does not start another line.
- `LineIndex`: offset to (line, column) for the rules that read the whole text once.
- `iter_windows`: a line of more than 20,000 characters is looked at in windows of 20,000 that
  overlap by 512. A rule runs `pattern.finditer(line, start, end)` on each window, so `^` and a
  lookbehind see the real line and every offset is already absolute; a match of 512 characters or
  fewer lies whole in one window.
- `shadow_line`: the copy of a line the injection rules also read: NFKC, then the invisible
  characters of the spec dropped, so `ig<U+200B>nore` still matches, then the look-alike letters of
  `confusables` turned into Latin ones, so a Cyrillic `o` in `ignore` does not hide it. Columns of
  a shadow-only match are approximate (exact only when NFKC changes no length).
- `decode_tag_chars`: the ASCII hidden in Unicode tag characters (U+E0020 to U+E007E).
- `decode_blobs`: the base64 decode pass (depth 2, 64 KiB decoded, 80 percent printable).
- `iter_hidden` (and its list forms `hidden_positions` and `hidden_code_points`): the hidden code
  points of SCAN-INJ-002, with the spec's exemption for the emoji presentation selector and the
  zero-width joiner of an emoji sequence (approximate: emoji are recognised by a table of ranges).
- `Deadline`: the scan's time budget, on an injectable clock.

The two multi-line scans, `html_comment_spans` and `fence_command_spans`, live with the regex
constants in `rules.patterns` and are re-exported here. Pure string work; standard library only.
"""

import base64
import re
import time
import unicodedata
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache, cached_property
from typing import Final, Literal

from yakiire.security.confusables import fold_confusables
from yakiire.security.errors import SecurityError
from yakiire.security.models import (
    LINE_WINDOW,
    MAX_BLOB_DEPTH,
    MAX_DECODED_BYTES,
    WINDOW_OVERLAP,
)
from yakiire.security.rules.patterns import compiled, fence_command_spans, html_comment_spans

__all__ = [
    "Deadline",
    "DeadlineExpired",
    "DecodeFailure",
    "LineIndex",
    "Window",
    "decode_blobs",
    "decode_tag_chars",
    "decode_text",
    "fence_command_spans",
    "hidden_code_points",
    "hidden_positions",
    "html_comment_spans",
    "iter_hidden",
    "iter_windows",
    "normalise_newlines",
    "shadow_line",
    "split_lines",
]

# --- decoding and lines ---------------------------------------------------------------------------

type DecodeReason = Literal["contains_nul", "not_utf8"]
type Window = tuple[
    int, int
]  # (start, end) offsets into the line, for `finditer(line, start, end)`

_NUL: Final = b"\x00"
_LINE_FEED: Final = "\n"
_CRLF: Final = "\r\n"


@dataclass(frozen=True, slots=True)
class DecodeFailure:
    """Why a file is not text: it holds a NUL byte, or is not valid UTF-8 (a NUL is named first)."""

    reason: DecodeReason


def decode_text(data: bytes) -> str | DecodeFailure:
    """`data` as strict UTF-8 text, or the reason it is not. A byte order mark is kept."""
    if _NUL in data:
        return DecodeFailure("contains_nul")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return DecodeFailure("not_utf8")


def normalise_newlines(text: str) -> str:
    """Each exact CRLF pair as a line feed; a lone carriage return stays where it is."""
    return text.replace(_CRLF, _LINE_FEED)


def split_lines(text: str) -> tuple[str, ...]:
    """The lines of `text`, numbered from 1 by position: LF-split after CRLF normalisation.

    A final line end ends the last line instead of starting an empty one, and an empty text has no
    lines, so the count is the `skill_md_lines` of S12 5.5.
    """
    lines = normalise_newlines(text).split(_LINE_FEED)
    return tuple(lines[:-1] if lines[-1] == "" else lines)


class LineIndex:
    """Offsets of a normalised text as (line, column), both from 1.

    The table of line starts is built on the first lookup, so a rule that finds nothing pays
    nothing. The text must already be run through `normalise_newlines`.
    """

    def __init__(self, text: str) -> None:
        self._text = text

    @cached_property
    def _starts(self) -> tuple[int, ...]:
        starts = [0]
        position = self._text.find(_LINE_FEED)
        while position != -1:
            starts.append(position + 1)
            position = self._text.find(_LINE_FEED, position + 1)
        return tuple(starts)

    def locate(self, offset: int) -> tuple[int, int]:
        """The line and column of `offset`; one past the end of the text is allowed."""
        if not 0 <= offset <= len(self._text):
            raise ValueError(f"offset {offset} is outside a text of {len(self._text)} characters")
        line = bisect_right(self._starts, offset)
        return line, offset - self._starts[line - 1] + 1


# --- windows --------------------------------------------------------------------------------------


def iter_windows(
    line: str, *, size: int = LINE_WINDOW, overlap: int = WINDOW_OVERLAP
) -> Iterator[Window]:
    """The windows of `line`: one for a line of `size` characters or fewer (an empty line too),
    else windows of `size` that each start `overlap` characters before the previous one ends.

    Raises ValueError for a window that cannot advance (`overlap` negative or not below `size`).
    """
    if not 0 <= overlap < size:  # also refuses a size below 1: no overlap is below it
        raise ValueError(f"window size {size} and overlap {overlap} cannot cover a line")
    return _windows(len(line), size, overlap)


def _windows(length: int, size: int, overlap: int) -> Iterator[Window]:
    start = 0
    while True:
        end = min(start + size, length)
        yield start, end
        if end >= length:
            return
        start = end - overlap


# --- the shadow copy and hidden characters --------------------------------------------------------

_BIDI_CONTROLS: Final = (0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
_SHADOW_DROPPED: Final = {
    code: None for code in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E, *_BIDI_CONTROLS)
}


def shadow_line(line: str) -> str:
    """`line` folded to NFKC with the invisible characters of the spec removed and the look-alike
    letters of other alphabets (`confusables.CONFUSABLES`) turned into the Latin letters they look
    like, in that order (the fold needs the letters NFKC leaves).

    Only a line with non-ASCII characters can change; an ASCII line is its own shadow.
    """
    if line.isascii():
        return line
    folded = unicodedata.normalize("NFKC", line).translate(_SHADOW_DROPPED)
    return fold_confusables(folded)


_TAG_FIRST: Final = 0xE0020
_TAG_LAST: Final = 0xE007E
_TAG_BASE: Final = 0xE0000


def decode_tag_chars(line: str) -> str:
    """The ASCII text spelled by the tag characters of `line`, in order, runs joined. The visible
    text between runs is not part of the hidden message; U+E0001 and U+E007F carry nothing."""
    if line.isascii():
        return ""
    return "".join(
        chr(ord(char) - _TAG_BASE) for char in line if _TAG_FIRST <= ord(char) <= _TAG_LAST
    )


_ZWJ: Final = "\u200d"
_VS16: Final = "\ufe0f"
_KEYCAP_BASES: Final = frozenset("#*0123456789")

# Always hidden: invisible and bidirectional controls, tag characters, variation selectors 1 to 15
# and the supplementary ones. U+FE0F and U+200D are in the class too and exempted case by case.
_HIDDEN_CLASS: Final = (
    "[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff"
    "\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Where emoji live, as (first, last) code points sorted by first: an approximation, which is all
# the two exemptions need. Includes the keycap-less text-presentation emoji such as (c) and TM.
_EMOJI_RANGES: Final = (
    (0x00A9, 0x00A9),
    (0x00AE, 0x00AE),
    (0x203C, 0x203C),
    (0x2049, 0x2049),
    (0x2122, 0x2122),
    (0x2139, 0x2139),
    (0x2190, 0x21FF),
    (0x2300, 0x23FF),
    (0x24C2, 0x24C2),
    (0x25A0, 0x27BF),
    (0x2934, 0x2935),
    (0x2B00, 0x2BFF),
    (0x3030, 0x3030),
    (0x303D, 0x303D),
    (0x3297, 0x3297),
    (0x3299, 0x3299),
    (0x1F000, 0x1FAFF),
)
_EMOJI_STARTS: Final = tuple(first for first, _ in _EMOJI_RANGES)


@cache
def _hidden_pattern() -> re.Pattern[str]:
    return re.compile(_HIDDEN_CLASS)


def _is_emoji(char: str) -> bool:
    code = ord(char)
    index = bisect_right(_EMOJI_STARTS, code) - 1
    return index >= 0 and code <= _EMOJI_RANGES[index][1]


def _selector_is_exempt(line: str, index: int) -> bool:
    """U+FE0F right after an emoji or a keycap base asks for the emoji look and hides nothing."""
    return index > 0 and (_is_emoji(line[index - 1]) or line[index - 1] in _KEYCAP_BASES)


def _joiner_is_exempt(line: str, index: int) -> bool:
    """U+200D between two emoji (the first may carry U+FE0F) is how a sequence is written."""
    before = index - 1
    if line[before : before + 1] == _VS16:  # a slice, so that -1 does not wrap to the last one
        before -= 1
    if before < 0 or not _is_emoji(line[before]):
        return False
    return index + 1 < len(line) and _is_emoji(line[index + 1])


def iter_hidden(line: str) -> Iterator[tuple[int, int]]:
    """(0-based index, code point) of each hidden character of `line`, in order, one at a time:
    a line of millions of zero-width characters is not turned into a list unless asked for."""
    if line.isascii():
        return
    for match in _hidden_pattern().finditer(line):
        index = match.start()
        char = match.group()
        if char == _VS16 and _selector_is_exempt(line, index):
            continue
        if char == _ZWJ and _joiner_is_exempt(line, index):
            continue
        yield index, ord(char)


def hidden_positions(line: str) -> list[tuple[int, int]]:
    """`iter_hidden` as a list."""
    return list(iter_hidden(line))


def hidden_code_points(line: str) -> list[int]:
    """The code points of `hidden_positions`, in order, repeats kept."""
    return [code for _, code in iter_hidden(line)]


# --- base64 ---------------------------------------------------------------------------------------

_B64_PAD: Final = "="
_QUANTUM: Final = 4
_PRINTABLE_PERCENT: Final = 80
_PERCENT: Final = 100
_WHITESPACE_PRINTABLE: Final = frozenset("\t\n\r")
_REPLACEMENT: Final = "\ufffd"


def decode_blobs(blob: str) -> tuple[str, ...]:
    """The texts hidden in one base64 blob: what it decodes to, then what the blobs found inside
    that text decode to, to a depth of `MAX_BLOB_DEPTH`.

    Only the standard alphabet is read. A trailing partial quantum is completed with padding when
    it holds two or three characters (it still encodes whole bytes) and dropped when it holds one.
    A result is kept only if it is at most `MAX_DECODED_BYTES` and at least 80 percent printable
    characters; anything else yields nothing. Never raises.
    """
    return tuple(_decode_levels(blob, 1))


def _decode_levels(blob: str, depth: int) -> Iterator[str]:
    text = _decode_one(blob)
    if text is None:
        return
    yield text
    if depth >= MAX_BLOB_DEPTH:
        return
    for match in compiled("B64_BLOB")[0].finditer(text):
        yield from _decode_levels(match.group(), depth + 1)


def _decode_one(blob: str) -> str | None:
    body = blob.rstrip(_B64_PAD)
    if len(body) % _QUANTUM == 1:
        body = body[:-1]
    if len(body) * 3 // _QUANTUM > MAX_DECODED_BYTES:
        return None
    try:
        raw = base64.b64decode(body + _B64_PAD * (-len(body) % _QUANTUM), validate=True)
    except ValueError:  # outside the alphabet, or not ASCII at all
        return None
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    printable = sum(1 for char in text if _is_printable(char))
    return text if printable * _PERCENT >= len(text) * _PRINTABLE_PERCENT else None


def _is_printable(char: str) -> bool:
    return char in _WHITESPACE_PRINTABLE or (char != _REPLACEMENT and char.isprintable())


# --- the clock ------------------------------------------------------------------------------------


class DeadlineExpired(SecurityError):
    """The scan's time budget is spent; the scan stops and reports itself incomplete."""

    def __init__(self) -> None:
        super().__init__("the scan time budget ran out")


class Deadline:
    """A point in time, `budget_s` seconds after it was made, on an injectable clock.

    The scanner asks `expired()` before every regex call, window, whole-text pass and file.
    """

    __slots__ = ("_clock", "_end")

    def __init__(self, budget_s: float, clock: Callable[[], float] = time.monotonic) -> None:
        if not budget_s > 0:  # also true for NaN
            raise ValueError(f"the time budget must be positive, got {budget_s!r}")
        self._clock = clock
        self._end = clock() + budget_s

    def expired(self) -> bool:
        return self._clock() >= self._end

    def check(self) -> None:
        """Raise DeadlineExpired when the budget is spent."""
        if self.expired():
            raise DeadlineExpired
