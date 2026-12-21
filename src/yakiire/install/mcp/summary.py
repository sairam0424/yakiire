"""The summary of a tool result: its shape, a `--select` path and a short redacted preview.

Everything here is pure. `shape_of` says what a value is without quoting it (the first
`SUMMARY_KEY_LIMIT` key names of an object, the length of an array, the length of a text).
`select_path` walks a dotted path into a result. `preview_of` makes the short human line: the
text is cut to `PREVIEW_WINDOW_CHARS` first (so a 32 MiB result costs a bounded amount of work),
its whitespace is collapsed, `core.redact` runs over at most `PREVIEW_SCAN_CHARS` characters, and
only then is the text cut to the wanted length, so a secret that straddles the final cut is
masked whole and no fragment of it reaches the preview.

A refusal is `E_GATEWAY_BAD_ARGS` (exit 2) with details `{"reason": <slug>}`; the message never
carries the path or the value.
"""

import heapq
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.core.redact import redact_text
from yakiire.install.errors import InstallError, install_error

__all__ = [
    "DEFAULT_PREVIEW_CHARS",
    "PREVIEW_MAX_CHARS",
    "PREVIEW_SCAN_CHARS",
    "PREVIEW_WINDOW_CHARS",
    "SUMMARY_KEY_LIMIT",
    "Shape",
    "preview_of",
    "select_path",
    "shape_of",
]

SUMMARY_KEY_LIMIT: Final = 20
DEFAULT_PREVIEW_CHARS: Final = 240
PREVIEW_MAX_CHARS: Final = 4096
PREVIEW_SCAN_CHARS: Final = 65536
PREVIEW_WINDOW_CHARS: Final = 4 * PREVIEW_SCAN_CHARS

_CODE: Final = "E_GATEWAY_BAD_ARGS"
_MESSAGES: Final[Mapping[str, str]] = {
    "select_not_found": "the --select path does not exist in the result",
    "bad_preview_chars": "the preview length must be between 0 and 4096 characters",
}
_SPACE: Final = " "


def _refusal(reason: str) -> InstallError:
    return install_error(_CODE, _MESSAGES[reason], {"reason": reason})


@dataclass(frozen=True, slots=True)
class Shape:
    """What a result is, without its content: `to_json` gives the one member set of its type."""

    type: Literal["object", "array", "text"]
    keys: tuple[str, ...] = ()
    length: int | None = None
    chars: int | None = None

    def to_json(self) -> dict[str, object]:
        if self.type == "object":
            return {"type": "object", "keys": list(self.keys)}
        if self.type == "array":
            return {"type": "array", "length": self.length}
        return {"type": "text", "chars": self.chars}


def _canonical_text(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_prefix(value: object, limit: int) -> tuple[str, bool]:
    """The first `limit` characters of the canonical JSON of `value` and whether there was more.
    The encoder is lazy, so a huge result is not written out in full."""
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    parts: list[str] = []
    size = 0
    for chunk in encoder.iterencode(value):
        parts.append(chunk)
        size += len(chunk)
        if size > limit:
            return "".join(parts)[:limit], True
    return "".join(parts), False


def shape_of(value: object) -> Shape:
    """The shape of `value`. Anything that is not an object or an array is text: a string as it
    is, `None`, a number or a bool as its JSON text. Lengths count code points, not bytes."""
    if isinstance(value, dict):
        keys = heapq.nsmallest(SUMMARY_KEY_LIMIT, (str(key) for key in value))
        return Shape("object", keys=tuple(keys))
    if isinstance(value, (list, tuple)):
        return Shape("array", length=len(value))
    text = value if isinstance(value, str) else _canonical_text(value)
    return Shape("text", chars=len(text))


def _list_index(segment: str, size: int) -> int | None:
    """The index `segment` names in a list of `size` items: canonical decimal digits only (no
    sign, no leading zero), so the length test below cannot meet a number too big to parse."""
    if not (segment.isascii() and segment.isdigit()):
        return None
    if len(segment) > 1 and segment[0] == "0":
        return None
    if len(segment) > len(str(size)):
        return None
    index = int(segment)
    return index if index < size else None


def _step(current: object, segment: str) -> object:
    if segment:
        if isinstance(current, dict):
            if segment in current:
                return current[segment]
        elif isinstance(current, list):
            index = _list_index(segment, len(current))
            if index is not None:
                return current[index]
    raise _refusal("select_not_found")


def select_path(value: object, path: str) -> object:
    """The part of `value` at the dotted `path` (`a.b.0.c`): dict keys and list indices. A key
    that holds a dot cannot be named (documented limit). An empty segment, a missing key and an
    index out of range are `select_not_found`."""
    current = value
    for segment in path.split("."):
        current = _step(current, segment)
    return current


def _source_window(value: object) -> tuple[str, bool]:
    """The source text of `value`, cut to the window, and whether the cut dropped anything."""
    if isinstance(value, str):
        return value[:PREVIEW_WINDOW_CHARS], len(value) > PREVIEW_WINDOW_CHARS
    return _canonical_prefix(value, PREVIEW_WINDOW_CHARS)


def _scanned(collapsed: str, chars: int) -> tuple[str, bool]:
    """The redacted text and whether the scan limit hid part of `collapsed`. When it did and the
    redacted text is shorter than `chars`, its last word may be a secret cut in half that no rule
    can match, so that word is dropped."""
    scan = collapsed[:PREVIEW_SCAN_CHARS]
    redacted = redact_text(scan)
    if len(collapsed) <= PREVIEW_SCAN_CHARS:
        return redacted, False
    if len(redacted) <= chars:
        cut = redacted.rfind(_SPACE)
        redacted = redacted[:cut] if cut >= 0 else redacted
    return redacted, True


def preview_of(value: object, chars: int = DEFAULT_PREVIEW_CHARS) -> tuple[str, bool]:
    """The preview of `value` (at most `chars` code points) and whether it was cut short.

    The text is `value` itself when it is a string, else its canonical JSON. `chars` must be
    0..`PREVIEW_MAX_CHARS`; 0 gives an empty preview, flagged as cut when there was any text.
    """
    if not 0 <= chars <= PREVIEW_MAX_CHARS:
        raise _refusal("bad_preview_chars")
    window, clipped = _source_window(value)
    if chars == 0:
        return "", bool(window)
    collapsed = _SPACE.join(window.split())
    redacted, scan_clipped = _scanned(collapsed, chars)
    return redacted[:chars], clipped or scan_clipped or len(redacted) > chars
