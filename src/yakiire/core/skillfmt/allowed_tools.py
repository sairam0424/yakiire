"""The `allowed-tools` value of a skill: tokens, and the two questions the rules ask of a token.

A tool can carry a pattern with a space in it, `Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *)`, so
splitting on whitespace breaks it. Tokens are separated by whitespace or commas that sit outside
every pair of parentheses. Unbalanced parentheses never raise: an unclosed `(` makes the rest of
the value one token, and a stray `)` is an ordinary character. Used by the lint rule SK-SEC-002
and the scan rule SCAN-PERM-001. Standard library only.
"""

import re
from collections.abc import Iterator, Sequence
from typing import Final

_OPEN: Final = "("
_CLOSE: Final = ")"
_COMMA: Final = ","

# `Bash` alone, or `Bash(*)` with optional blanks around the star: Bash with no restriction.
_BARE_BASH_RE: Final = re.compile(r"Bash(?:\([ \t]*\*[ \t]*\))?")
# `Bash(curl *)`, `Bash(curl:*)` and `Bash(curl)`; the command may not carry anything more.
_PREFIX_RE: Final = re.compile(r"Bash\([ \t]*([A-Za-z0-9_.+-]+)(?:[ \t]+\*|:\*)?[ \t]*\)")


def split_allowed_tools(value: str | Sequence[str]) -> tuple[str, ...]:
    """The tokens of an `allowed-tools` value, in order.

    A string is tokenised as it stands; a list is tokenised item by item (an item cannot close
    the parenthesis of another). An item that is not a string is skipped: the wrong type is the
    frontmatter rule's finding, not an error here.
    """
    items = (value,) if isinstance(value, str) else value
    return tuple(token for item in items if isinstance(item, str) for token in _tokenise(item))


def is_bare_bash(token: str) -> bool:
    """True for `Bash` and `Bash(*)`: the shell with no command restriction."""
    return _BARE_BASH_RE.fullmatch(token) is not None


def bash_prefix_tool(token: str) -> str | None:
    """The command named by `Bash(curl *)`, `Bash(curl:*)` or `Bash(curl)` (`curl`), else None."""
    match = _PREFIX_RE.fullmatch(token)
    return None if match is None else match.group(1)


def _tokenise(text: str) -> Iterator[str]:
    depth = 0
    start: int | None = None
    for index, char in enumerate(text):
        if depth == 0 and (char.isspace() or char == _COMMA):
            if start is not None:
                yield text[start:index]
                start = None
            continue
        if start is None:
            start = index
        if char == _OPEN:
            depth += 1
        elif char == _CLOSE and depth > 0:
            depth -= 1
    if start is not None:
        yield text[start:].rstrip()  # an unclosed `(` runs to the end; its trailing blanks do not
