"""What a rule is given, and the helpers every rule builds its findings with (S12 5.2).

A `FileView` is one file as the rules see it: the decoded text with each CRLF turned into LF, its
lines numbered by position as an editor numbers them (the same split as `text.split_lines`), the
surface its findings belong to, whether the file is an executable component and a note that is
added to every finding made from it (`decoded` for the text found inside a base64 blob). A
`ScanContext` is the options of the scan, the one deadline it runs under and whether a skill or a
plugin is scanned. Both are immutable, so a rule cannot change what the next rule sees.

A rule is a function `(view, ctx) -> tuple[RawFinding, ...]`. It is pure: it reads the view, asks
the deadline before each regex call, window and whole-text pass, and never raises because of what
the text holds (it can raise `DeadlineExpired`, which the scan turns into an incomplete result).

The digest of a finding is the sha256 of the stripped matched line; a fingerprint is made from it,
so it is checked against the spec's own fingerprint golden. An excerpt starts a few characters
before the match, is cleaned (`display.clean_excerpt`: redacted, hidden characters dropped, `<` and
`>` escaped) and is at most `EXCERPT_MAX` characters. On a longer line a secret of a known shape
is replaced before the line is cut, and so is a random-looking run that the cut goes through.
Standard library only.
"""

import hashlib
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from yakiire.security.display import clean_excerpt
from yakiire.security.models import (
    EXCERPT_MAX,
    RawFinding,
    ScanOptions,
    Severity,
    Surface,
    TargetKind,
)
from yakiire.security.text import Deadline, normalise_newlines, split_lines

EXCERPT_LEAD: Final = 20  # characters of the line shown before the match
EXCERPT_SPAN: Final = 4 * EXCERPT_MAX  # characters read before cleaning, so blanks cannot eat it
MASK_MARGIN: Final = 4096  # characters also read on each side of that span

_MARKDOWN_SUFFIX: Final = ".md"
_SKILL_FILE: Final = "skill.md"
_NOTE_SEPARATOR: Final = ","
_UNSHOWN: Final = frozenset({"Cc", "Cf", "Co", "Cs"})  # general categories no excerpt shows
# The redactor's one rule with no shape to know a secret by. Over the wider read it is used only
# on a run that an end of the part read cuts through; a run that lies inside that part is seen
# whole when the excerpt is cleaned.
_SHAPELESS_RULE: Final = "R8-entropy"


@dataclass(frozen=True, slots=True)
class FileView:
    """One text file as the rules see it. `text` has LF line ends; `lines` is `text` split on LF."""

    rel: str
    text: str
    lines: tuple[str, ...]
    surface: Surface
    executable: bool
    note: str

    @classmethod
    def of(
        cls,
        rel: str,
        text: str,
        *,
        surface: Surface = "instruction",
        executable: bool = False,
        note: str = "",
    ) -> "FileView":
        """The view of `text` (any line ends) found at `rel`, a forward-slash path."""
        return cls(rel, normalise_newlines(text), split_lines(text), surface, executable, note)

    @property
    def is_markdown(self) -> bool:
        """A Markdown file: the name ends in `.md` in any letter case."""
        return self.rel.casefold().endswith(_MARKDOWN_SUFFIX)

    @property
    def is_skill_md(self) -> bool:
        """A `SKILL.md` at any depth, in any letter case (a case-insensitive disk loads it)."""
        return self.rel.rsplit("/", 1)[-1].casefold() == _SKILL_FILE


@dataclass(frozen=True, slots=True, eq=False)
class ScanContext:
    """The options of one scan, its deadline and the kind of target (`skill` or `plugin`)."""

    opts: ScanOptions
    deadline: Deadline
    kind: TargetKind

    @classmethod
    def start(cls, opts: ScanOptions, kind: TargetKind = "skill") -> "ScanContext":
        """A context whose deadline starts now, on the clock and with the budget of `opts`."""
        return cls(opts, Deadline(opts.time_budget_s, opts.clock), kind)


type RuleFn = Callable[[FileView, ScanContext], tuple[RawFinding, ...]]


def line_digest(line: str) -> str:
    """The sha256 (64 lowercase hex) of the stripped `line`, the part of a fingerprint that
    stands for what was matched. A lone surrogate (only a string given to `scan_text` can hold
    one) is encoded as it stands rather than refused."""
    return hashlib.sha256(line.strip().encode("utf-8", errors="surrogatepass")).hexdigest()


def join_notes(*notes: str) -> str:
    """The notes that are not empty, each once, in the order given, joined by commas."""
    return _NOTE_SEPARATOR.join(dict.fromkeys(note for note in notes if note))


def excerpt_at(text: str, start: int) -> str:
    """A clean excerpt of `text` that begins `EXCERPT_LEAD` characters before offset `start`."""
    begin = max(0, start - EXCERPT_LEAD)
    end = begin + EXCERPT_SPAN
    if begin == 0 and end >= len(text):
        return clean_excerpt(text)  # nothing is cut off, so the redactor sees all of it
    return clean_excerpt(_masked_span(text, begin, end))


def _masked_span(text: str, begin: int, end: int) -> str:
    """`text[begin:end]` with each secret of a known shape replaced, also one that starts before
    `begin` or ends after `end`, and each random-looking run that `begin` or `end` cuts through.

    The redactor knows a secret by its whole shape, so it is given `MASK_MARGIN` characters more
    on each side, read as the excerpt will show them. Without the redaction layer the span is
    returned as it is; the scan then reports itself incomplete.
    """
    try:
        from yakiire.core.redact import REDACTED, RULES, _fold
    except ImportError:
        return text[begin:end]
    low = max(0, begin - MASK_MARGIN)
    seen: list[str] = []
    origin: list[int] = []  # the offset in `text` of each character of `seen`
    for offset, char in enumerate(text[low : end + MASK_MARGIN], low):
        if char.isspace():
            piece = "" if seen[-1:] == [" "] else " "
        elif unicodedata.category(char) in _UNSHOWN:
            piece = ""
        else:
            piece = _fold(char)
        seen.extend(piece)
        origin.extend([offset] * len(piece))
    shadow = "".join(seen)
    found = (
        (rule.name, origin[first], origin[last - 1] + 1)
        for rule in RULES
        for first, last in rule.find(shadow)
        if last > first
    )
    spans = sorted(
        (first, last)
        for name, first, last in found
        if name != _SHAPELESS_RULE or first < begin < last or first < end < last
    )
    parts: list[str] = []
    cursor = begin
    for first, last in spans:
        if last <= cursor or first >= end:
            continue
        if not parts or first > cursor:  # else it overlaps the secret already replaced
            parts.extend((text[cursor:first], REDACTED))
        cursor = last
    return "".join((*parts, text[cursor:end]))


def make_finding(
    view: FileView,
    rule_id: str,
    severity: Severity,
    confidence: float,
    *,
    line: int,
    col: int,
    digest_of: str,
    excerpt: str,
    note: str = "",
    surface: Surface | None = None,
) -> RawFinding:
    """A finding in `view` at `line` and `col` (both from 1).

    `digest_of` is the text whose stripped sha256 stands for the match (the line, or for a block
    the whole of it); `excerpt` is shown as given, so the caller cleans it. The note of the
    finding is `note` followed by the note of the view. `surface` overrides the one of the view.
    Raises ValueError for an unknown rule id, a confidence of more than two decimals, or a line
    or column below 1: those are bugs in a rule.
    """
    return RawFinding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=view.rel,
        line=line,
        col=col,
        surface=view.surface if surface is None else surface,
        executable=view.executable,
        line_digest=line_digest(digest_of),
        note=join_notes(note, view.note),
        excerpt=excerpt,
    )
