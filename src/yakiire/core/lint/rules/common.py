"""The helpers every family of rules shares (S01 3 and 5.4 notes).

A rule builds its findings with `finding`, reads the body through `body_lines` (CRLF folded, a line
over `MAX_REGEX_LINE_CHARS` left out so that a pattern never meets it, the numbers of the other
lines unchanged), asks `fence_line_ranges` which lines are code, reads Markdown through the cached
`markdown_tokens`, anchors a frontmatter finding with `key_position` and cuts the quoted spans out
of a text with `strip_quoted`. `skill_rule` and `plugin_rule` take the metadata of a rule from the
catalog, so that a check never restates it. The Markdown library is imported inside the function
that needs it.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Final

from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.models import (
    Finding,
    Needs,
    PluginCheck,
    PluginRule,
    Rule,
    RuleSpec,
    SkillCheck,
)
from yakiire.core.skillfmt.constants import MAX_REGEX_LINE_CHARS, Severity
from yakiire.core.skillfmt.models import ParsedSkill

if TYPE_CHECKING:
    from markdown_it import MarkdownIt
    from markdown_it.token import Token

_TOKEN_CACHE_SIZE: Final = 32
_FENCE_CHARS: Final = "`~"
_MIN_FENCE: Final = 3
# A quoted span: backticks, straight or curly double quotes, or single quotes that do not sit
# inside a word (`it's` is not a quote). A quote that is never closed cuts nothing.
_QUOTED_RE: Final = re.compile(r"`[^`]*`|\"[^\"]*\"|“[^”]*”|(?<!\w)'[^']*'(?!\w)")


@dataclass(frozen=True, slots=True)
class BodyLine:
    """One line of a body with its number in the file (1-based)."""

    line: int
    text: str


# --- findings and rules ------------------------------------------------------------------------


def finding(
    rule_id: str,
    severity: Severity,
    message: str,
    *,
    file: str = "SKILL.md",
    line: int = 1,
    col: int = 1,
    hint: str | None = None,
    data: Mapping[str, object] | None = None,
    span: tuple[int, int] | None = None,
) -> Finding:
    """A finding at `file:line:col`; with no position it is a file-level finding at 1:1."""
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file=file,
        line=line,
        col=col,
        hint=hint,
        data={} if data is None else data,
        span=span,
    )


def _spec_of(rule_id: str) -> RuleSpec:
    spec = BY_ID.get(rule_id)
    if spec is None:
        raise ValueError(f"{rule_id} is not a rule of the catalog")
    return spec


def skill_rule(
    rule_id: str,
    check: SkillCheck,
    *,
    needs: Needs = "none",
    plugin_check: PluginCheck | None = None,
) -> Rule:
    """The rule `rule_id` of the catalog, run by `check` on a skill (and by `plugin_check` on a
    plugin root when its scope is `both`)."""
    return Rule(_spec_of(rule_id), check, needs, plugin_check)


def plugin_rule(rule_id: str, check: PluginCheck) -> PluginRule:
    """The plugin-scope rule `rule_id` of the catalog, run by `check` on a plugin root."""
    return PluginRule(_spec_of(rule_id), check)


# --- lines and fences --------------------------------------------------------------------------


def _split(text: str) -> list[str]:
    """The lines of `text` with CRLF folded and no phantom line after a final newline."""
    lines = text.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines


def body_lines(body: str, first_line: int) -> tuple[BodyLine, ...]:
    """The lines of `body` numbered from `first_line`, without the lines over the regex limit."""
    return tuple(
        BodyLine(first_line + index, text)
        for index, text in enumerate(_split(body))
        if len(text) <= MAX_REGEX_LINE_CHARS
    )


def long_line_count(text: str) -> int:
    """How many lines of `text` are over the regex limit (the regex rules skip them)."""
    return sum(len(line) > MAX_REGEX_LINE_CHARS for line in _split(text))


def _fence_run(line: str) -> tuple[str, int, str]:
    """The fence character, its run length and what follows the run, for a line that starts (after
    any indent) with a fence character; an empty character for any other line."""
    stripped = line.lstrip()
    if not stripped or stripped[0] not in _FENCE_CHARS:
        return "", 0, ""
    char = stripped[0]
    run = len(stripped) - len(stripped.lstrip(char))
    return char, run, stripped[run:]


def _opens_fence(line: str) -> tuple[str, int] | None:
    char, run, rest = _fence_run(line)
    if run < _MIN_FENCE or (char == "`" and "`" in rest):
        return None
    return char, run


def _closes_fence(line: str, char: str, width: int) -> bool:
    found, run, rest = _fence_run(line)
    return found == char and run >= width and not rest.strip()


def fence_line_ranges(body: str, first_line: int) -> tuple[tuple[int, int], ...]:
    """The fenced blocks of `body` as inclusive ranges of file lines, delimiters included.

    A fence is closed by a line of the same character at least as long as the opening one; one
    that is never closed runs to the last line.
    """
    lines = _split(body)
    ranges: list[tuple[int, int]] = []
    index = 0
    while index < len(lines):
        opening = _opens_fence(lines[index])
        if opening is None:
            index += 1
            continue
        end = _closing_index(lines, index + 1, *opening)
        ranges.append((first_line + index, first_line + end))
        index = end + 1
    return tuple(ranges)


def _closing_index(lines: list[str], start: int, char: str, width: int) -> int:
    for index in range(start, len(lines)):
        if _closes_fence(lines[index], char, width):
            return index
    return len(lines) - 1


# --- Markdown, positions and quotes ------------------------------------------------------------


@lru_cache(maxsize=1)
def _parser() -> "MarkdownIt":
    from markdown_it import MarkdownIt

    return MarkdownIt("commonmark").enable("table")


@lru_cache(maxsize=_TOKEN_CACHE_SIZE)
def markdown_tokens(body: str) -> "tuple[Token, ...]":
    """The CommonMark tokens (with tables) of `body`; the same body is parsed once. The tokens are
    shared between the rules of a run: read them, never change them."""
    return tuple(_parser().parse(body))


def key_position(parsed: ParsedSkill, key: str) -> tuple[int, int]:
    """Where the frontmatter key starts, as the parser saw it; the first frontmatter line when the
    file has no such key (or no frontmatter), so that a missing key still has a place."""
    found = parsed.key_pos.get(key)
    if found is None:
        return parsed.fm_first_line, 1
    return found.line, found.col


def strip_quoted(text: str) -> str:
    """`text` with each quoted span (`code`, "double", curly or 'single' quotes) replaced by one
    space, so that the words of an example are not mistaken for the words of the author."""
    return _QUOTED_RE.sub(" ", text)
