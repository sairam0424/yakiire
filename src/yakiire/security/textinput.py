"""The input of `scan text`: a stream or one file, read at most as far as the cap allows.

A text of `max_chars` characters is at most `4 * max_chars` bytes of UTF-8, so no more than
`4 * max_chars + 4` bytes are ever read. When a read fills that limit the input is over the cap
(valid UTF-8 of that many bytes holds more than `max_chars` characters) and it is not decoded: the
last character may have been cut in half, and the answer, `over_max_chars`, does not depend on it.
A text over the cap is never scanned in part (S12 5.12), and bytes that are not UTF-8 are never
repaired: both are an incomplete result with a reason of their own.

A file is read through `core.safeio` (a pipe, a device or a folder is refused, a link is followed
only because the user named it, once, before the file is opened); a stream in chunks, so a limit as
large as the user likes costs nothing until the bytes are there.
"""

import os
from typing import BinaryIO, Final

from yakiire.core.safeio import UnsafeFile, read_untrusted_prefix
from yakiire.security.models import Surface, TextScanResult
from yakiire.security.names import PATH_SHOWN_MAX, shorten
from yakiire.security.scanner import REASON_OVER_MAX_CHARS, TEXT_LABEL, scan_text

BYTES_PER_CHAR: Final = 4  # the longest UTF-8 sequence
LIMIT_SLACK_BYTES: Final = 4
READ_CHUNK_BYTES: Final = 64 * 1024
REASON_NOT_UTF8: Final = "not_utf8"
STDIN_LABEL: Final = TEXT_LABEL  # the file of a finding in a text that came from standard input


def read_limit(max_chars: int) -> int:
    """The most bytes `scan text` reads for a cap of `max_chars` characters."""
    return BYTES_PER_CHAR * max_chars + LIMIT_SLACK_BYTES


def read_up_to(stream: BinaryIO, limit: int) -> bytes:
    """At most `limit` bytes of `stream`, read in chunks; fewer if the stream ends first."""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = stream.read(min(remaining, READ_CHUNK_BYTES))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_file(path: str, max_chars: int) -> bytes:
    """The first `read_limit(max_chars)` bytes of the regular file `path`.

    Raises `core.safeio.UnsafeFile` when it is not a regular file or cannot be read: it names the
    path as it was given, cut to `PATH_SHOWN_MAX` characters, not the one it was resolved to.
    """
    try:
        return read_untrusted_prefix(os.path.realpath(path), n=read_limit(max_chars))
    except UnsafeFile as error:
        raise UnsafeFile(error.reason, shorten(path, PATH_SHOWN_MAX)) from error


def scan_text_bytes(
    data: bytes,
    *,
    max_chars: int,
    surface: Surface = "instruction",
    label: str = STDIN_LABEL,
) -> TextScanResult:
    """The text rules on `data`, which is what `read_up_to` or `read_file` returned.

    Incomplete, with no finding and a reason, when `data` fills the read limit (`over_max_chars`),
    is not strict UTF-8 (`not_utf8`) or decodes to more than `max_chars` characters
    (`over_max_chars`, from `scan_text`).
    """
    if len(data) >= read_limit(max_chars):
        return TextScanResult((), False, (REASON_OVER_MAX_CHARS,))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return TextScanResult((), False, (REASON_NOT_UTF8,))
    return scan_text(text, surface=surface, max_chars=max_chars, label=label)
