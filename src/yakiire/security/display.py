"""Excerpt hygiene: what a finding may show of a line an attacker wrote (S12 7).

`clean_excerpt` makes the text safe to print and to embed in an HTML or Markdown view: NFKC
folded, controls, zero-width, bidirectional, tag and private-use code points deleted, whitespace
collapsed, secrets redacted by `core.redact` before any cut, `<` and `>` escaped, and the result
at most `limit` characters without cutting an escape in half.

Deviation from the spec's wording, kept on purpose: names and paths are not cleaned here. They
are printed through `core.terminal.printable`, which shows a hidden character as a visible
escape instead of deleting it, so a name cannot hide what it contains. Standard library only.
"""

import unicodedata

from yakiire.core.redact import redact_text
from yakiire.security.models import EXCERPT_MAX

# General categories deleted from an excerpt: controls (Cc), format characters such as zero-width,
# bidirectional and tag code points (Cf), private use (Co) and surrogates (Cs).
_DELETED_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs"})
_ESCAPES = {"<": "&lt;", ">": "&gt;"}


def clean_excerpt(text: str, limit: int = EXCERPT_MAX) -> str:
    """`text` as a short, inert, redacted excerpt of at most `limit` characters."""
    if limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    visible = _collapse_blanks(unicodedata.normalize("NFKC", text))
    return _escape_and_cut(redact_text(visible, limit), limit)


def _collapse_blanks(text: str) -> str:
    """Each run of whitespace becomes one space; other deleted categories vanish; trimmed."""
    kept: list[str] = []
    for char in text:
        if char.isspace():
            if kept and kept[-1] != " ":
                kept.append(" ")
        elif unicodedata.category(char) not in _DELETED_CATEGORIES:
            kept.append(char)
    return "".join(kept).strip()


def _escape_and_cut(text: str, limit: int) -> str:
    """Escape `<` and `>`, stopping before the escaped text would pass `limit`."""
    shown: list[str] = []
    length = 0
    for char in text:
        unit = _ESCAPES.get(char, char)
        if length + len(unit) > limit:
            break
        shown.append(unit)
        length += len(unit)
    return "".join(shown).rstrip()
