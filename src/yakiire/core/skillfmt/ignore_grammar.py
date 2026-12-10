"""The suppression comment, spelled once.

`<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->` silences one lint rule
on a warn finding, with a reason of 3 to 200 characters. The lint engine reads it to suppress, and
the scanner must allow-list exactly this grammar when it flags HTML comments as hidden text: both
import these two patterns, so the grammar cannot drift between them.

The patterns are the spec's, verbatim. They are case-sensitive, and `\\s` and `\\d` are Python's
Unicode classes (so a no-break space or a non-ASCII digit passes where the spec says space and
digit). Standard library only.
"""

import re
from typing import Final

IGNORE_RE: Final = re.compile(
    r'<!--\s*yakiire:ignore\s+(SK-[A-Z]+-\d{3})\s+reason="([^"]{3,200})"\s*-->'
)
# The same grammar for a caller that has already seen the opening `<!--`.
IGNORE_TAIL_RE: Final = re.compile(
    r'\s*yakiire:ignore\s+SK-[A-Z]+-\d{3}\s+reason="[^"]{3,200}"\s*-->'
)


def is_ignore_comment(text: str) -> bool:
    """True if `text` is, as a whole, one suppression comment."""
    return IGNORE_RE.fullmatch(text) is not None


def is_ignore_tail(text: str, pos_after_open: int) -> bool:
    """True if the text at `pos_after_open` (just after a `<!--`) continues as a suppression
    comment through its `-->`; what follows the `-->` does not matter."""
    if pos_after_open < 0:
        raise ValueError(f"position must not be negative, got {pos_after_open}")
    return IGNORE_TAIL_RE.match(text, pos_after_open) is not None
