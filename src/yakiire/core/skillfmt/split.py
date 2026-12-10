"""Where the frontmatter of a SKILL.md ends and the body starts.

The one splitter: the lint parser builds on it and the scanner's reader uses it, so both report the
same line numbers and a finding's fingerprint is stable. Pure string work, standard library only.

The file must open with a line that is exactly `---`. The block ends at the first later line that
equals `---` once trailing spaces are removed (the asymmetry is the spec's: an opening line with a
trailing space is not an opening). CRLF is turned into LF first, which does not change the number
of lines; nothing else is normalised, and lines are split on `\\n` only (not on the other Unicode
line separators), so line numbers match what an editor shows.

When the block cannot be found (`status` is not `ok` or `too_large`) both texts are empty and the
line numbers are None: nothing in a file that failed to open or close is handed on. `too_large`
means the block was found but is longer than the limit; the texts and numbers are still set so the
body can be checked.
"""

from dataclasses import dataclass
from typing import Final, Literal

type Status = Literal[
    "ok",
    "bom",
    "leading_blank_line",
    "leading_whitespace",
    "no_opening_delimiter",
    "unclosed",
    "too_large",
]

DEFAULT_MAX_FRONTMATTER_BYTES: Final = 65_536
FM_FIRST_LINE: Final = 2  # the line after the opening `---`, 1-based

_DELIMITER: Final = "---"
_BYTE_ORDER_MARK: Final = "\ufeff"


@dataclass(frozen=True, slots=True)
class FrontmatterSplit:
    """The result of `split_frontmatter`.

    `fm_text` is the lines between the delimiters, each ending in a newline (so its UTF-8 length is
    the size checked against the limit); `body_text` is everything after the closing line.
    `fm_last_line` is `closing_line - 1`, which is one less than `fm_first_line` for an empty block.
    """

    status: Status
    fm_text: str
    body_text: str
    fm_first_line: int
    fm_last_line: int | None
    closing_line: int | None
    body_first_line: int | None


def split_frontmatter(
    text: str, *, max_frontmatter_bytes: int = DEFAULT_MAX_FRONTMATTER_BYTES
) -> FrontmatterSplit:
    """Split `text` (a whole SKILL.md, already decoded) into frontmatter block and body.

    Never raises, whatever the text holds.
    """
    lines = text.replace("\r\n", "\n").split("\n")
    if lines[0] != _DELIMITER:
        return _refused(_opening_status(lines[0]))
    closing_index = _closing_index(lines)
    if closing_index is None:
        return _refused("unclosed")
    fm_text = "".join(f"{line}\n" for line in lines[1:closing_index])
    size = len(fm_text.encode("utf-8", "surrogatepass"))
    closing_line = closing_index + 1
    return FrontmatterSplit(
        status="too_large" if size > max_frontmatter_bytes else "ok",
        fm_text=fm_text,
        body_text="\n".join(lines[closing_index + 1 :]),
        fm_first_line=FM_FIRST_LINE,
        fm_last_line=closing_line - 1,
        closing_line=closing_line,
        body_first_line=closing_line + 1,
    )


def _refused(status: Status) -> FrontmatterSplit:
    return FrontmatterSplit(status, "", "", FM_FIRST_LINE, None, None, None)


def _opening_status(first_line: str) -> Status:
    """Why `first_line` is not the opening delimiter."""
    if first_line.startswith(_BYTE_ORDER_MARK):
        return "bom"
    if first_line == "":
        return "leading_blank_line"
    if first_line.lstrip(" \t") == _DELIMITER:
        return "leading_whitespace"
    return "no_opening_delimiter"


def _closing_index(lines: list[str]) -> int | None:
    """The 0-based index of the first line after the opening one that closes the block."""
    for index in range(1, len(lines)):
        if lines[index].rstrip(" ") == _DELIMITER:
            return index
    return None
