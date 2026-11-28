"""Making text safe to print: a file name or a stored value can carry terminal control codes.

A name that holds an escape sequence can clear the screen, retitle the window or forge a line of a
table; a newline in it can fake a whole extra row. Anything printed that did not come from a
validated name goes through `printable`, which shows such characters as visible escapes.
"""

import unicodedata

# Unicode categories that act on a display rather than showing a glyph: controls (Cc), format
# characters such as the bidirectional overrides (Cf), surrogates (Cs) and the line and paragraph
# separators (Zl, Zp).
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def printable(text: str) -> str:
    """`text` with each character that could drive a terminal shown as a visible escape."""
    return "".join(_escape(char) for char in text)


def _escape(char: str) -> str:
    if char == "\\":
        return "\\\\"  # a real backslash is doubled, so a name cannot pose as an escape
    if unicodedata.category(char) not in _UNSAFE_CATEGORIES:
        return char
    if char in _NAMED:
        return _NAMED[char]
    code = ord(char)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
