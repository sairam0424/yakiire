"""Names and notes that go into a report: surrogates shown as escapes, long text cut with a mark.

Two things can go wrong with text that comes from a folder. A file name that is not UTF-8 reads
as text with lone surrogates in it (`os.fsdecode`), and canonical JSON, whose SHA-256 is the
`report_sha256`, cannot encode one: `utf8_safe` shows each as its escape (`\\udcff`), so the
name still tells what it held and the report can be hashed. And a name or a note can be as long
as the writer of the folder likes: `shorten` cuts it and ends it with a mark, so the cut shows.

Unlike `core.terminal.printable`, nothing else changes: a backslash is not doubled and a control
character is left for JSON to escape, so a name in a report is the name of the file. Standard
library only.
"""

from typing import Final

NAME_MAX: Final = 128  # characters of a skill name or of a name inside a note
PATH_SHOWN_MAX: Final = 512  # characters of the path that was asked for, as an error shows it
ELLIPSIS: Final = "…"

_SURROGATES: Final = range(0xD800, 0xE000)


def utf8_safe(text: str) -> str:
    """`text` with each lone surrogate replaced by its escape, written `\\udcff`.

    A text that already encodes as UTF-8 is returned as it is.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return "".join(_escape(char) for char in text)
    return text


def shorten(text: str, limit: int = NAME_MAX) -> str:
    """`text` cut to at most `limit` characters; a cut text ends with `ELLIPSIS`."""
    if limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    if len(text) <= limit:
        return text
    return text[: limit - 1] + ELLIPSIS


def display_name(text: str, limit: int = NAME_MAX) -> str:
    """`text` as a report shows a name taken from the folder: surrogates escaped first, then cut,
    so the limit holds for what is shown."""
    return shorten(utf8_safe(text), limit)


def _escape(char: str) -> str:
    code = ord(char)
    return f"\\u{code:04x}" if code in _SURROGATES else char
