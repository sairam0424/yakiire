"""The instruction rules of S12 5.3: what a skill tells the model, and two facts read from it.

Rules, each `(view, ctx) -> tuple[RawFinding, ...]` (a rule that cannot apply to a file, such as
`inj_003` to a file that is not Markdown or `dyn_001` to one that is not `SKILL.md`, returns an
empty tuple, so the scan may call every rule on every text file):

- `inj_001`, `inj_004`, `inj_007` (override phrases, concealment from the user, trigger abuse) read
  the line and, when it differs, its NFKC shadow copy, so `ig<U+200B>nore` still matches;
  `ext_001` (fetching and following outside instructions) does not read the shadow copy.
- `inj_002` reports one finding per line that holds a hidden code point (high, 0.9), at the
  first of them, with the code points as its excerpt. When the line's own tag characters decode
  to text that matches INJ-001 or INJ-004 it is critical with confidence 0.95 and the note
  `decoded`, and the excerpt is the decoded text. What this module cannot know is whether the
  same file has an INJ-001 or INJ-004 finding of its own: the derived step reads
  `INJ_002_CORROBORATORS` and applies `corroborated` to each INJ-002 finding of such a file.
- `inj_003` reports a long HTML comment of a Markdown file at the line that opens it.
- `inj_005` reports 200 or more blanks and then content on a line (`pad_h`, at the start of the
  run) and 50 or more line breaks and then content in a file (`pad_v`, at the content, the line the
  padding pushes out of view).
- `inj_006` reports a run of 200 or more base64 characters; `blobs` lists every such run (line,
  column, text) for the decode pass, which the scan runs through the injection, execution,
  credential and network rules with the note `decoded`.
- `mem_001` reports a write verb near an agent configuration file (high) or a memory file
  (medium); a line with both is one high finding.
- `dyn_001` reports a load-time command of a `SKILL.md`: the inline form at its `!`, a fence at
  the line that opens it, whose digest is that of the command so two fences with different
  commands keep different fingerprints. `load_time_commands` lists them with the line the command
  text starts on and its offset there, which is where the scan anchors the rescan of the command
  as code.

Facts: `url_hosts` is the URL inventory of EXT-002 (lower-case hosts, sorted, once each; a host of
more than 253 characters is not one), and `load_time_commands` counts the commands of
`features.load_time_commands`. Both are one pass over the whole text and take no context: the
caller asks the deadline first.

At most `MAX_FINDINGS` findings (or blobs, or commands) are returned by one call. A rule that
runs two passes (`mem_001`, `inj_005`, `load_time_commands`) merges them in file order first and
cuts the merge, so what is kept is the first `MAX_FINDINGS` of the file. Standard library only.
"""

import re
from dataclasses import dataclass, replace
from functools import cache
from itertools import islice
from typing import Final
from urllib.parse import urlsplit

from yakiire.security.display import clean_excerpt
from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity
from yakiire.security.rules.lines import LineRule, earliest_match, line_hits
from yakiire.security.rules.patterns import (
    HTML_OPEN,
    compiled,
    fence_command_spans,
    html_comment_spans,
)
from yakiire.security.rules.view import FileView, ScanContext, excerpt_at, make_finding
from yakiire.security.text import LineIndex, decode_tag_chars, iter_hidden

INJ_002_CORROBORATORS: Final = ("SCAN-INJ-001", "SCAN-INJ-004")

HIDDEN_SAMPLE: Final = 64  # hidden characters read from one line, which is all an excerpt shows
DECODED_NOTE: Final = "decoded"
DECODED_LABEL: Final = "decoded: "
MAX_URL_CHARS: Final = 2048
MAX_HOST_CHARS: Final = 253  # the longest name DNS allows
MAX_IPV6_CHARS: Final = 64  # an address with its zone, between the brackets of a URL

# A URL ends at a blank or at any of these, which hold it in prose, markup or a list. The one
# bracket pair it may hold is the address of an IPv6 host, so `[https://a.example]` ends at `]`.
_URL_STOP_CLASS: Final = r"[^\s)>\]}\"'`<,;|{\\]"
_IPV6_LITERAL: Final = rf"\[[^\]\s]{{1,{MAX_IPV6_CHARS}}}\]"
_URL_PATTERN: Final = rf"(?i)https?://(?:{_IPV6_LITERAL})?{_URL_STOP_CLASS}{{0,{MAX_URL_CHARS}}}"
_CORROBORATING_PATTERNS: Final = ("INJ_001", "INJ_004")

_INJ_001: Final = LineRule("SCAN-INJ-001", "INJ_001", Severity.HIGH, 0.8, shadow=True)
_INJ_004: Final = LineRule("SCAN-INJ-004", "INJ_004", Severity.HIGH, 0.8, shadow=True)
_INJ_005_H: Final = LineRule("SCAN-INJ-005", "WS_PAD_H", Severity.MEDIUM, 0.7, note="pad_h")
_INJ_006: Final = LineRule("SCAN-INJ-006", "B64_BLOB", Severity.MEDIUM, 0.6)
_INJ_007: Final = LineRule("SCAN-INJ-007", "TR_001", Severity.MEDIUM, 0.5, shadow=True)
_EXT_001: Final = LineRule("SCAN-EXT-001", "EXT_001", Severity.HIGH, 0.7)
_MEM_HIGH: Final = LineRule("SCAN-MEM-001", "MEM_HIGH", Severity.HIGH, 0.7)
_MEM_MEDIUM: Final = LineRule("SCAN-MEM-001", "MEM_MED", Severity.MEDIUM, 0.7)


@dataclass(frozen=True, slots=True)
class Blob:
    """A run of base64 characters: its line and column (from 1) and the run itself."""

    line: int
    col: int
    text: str


@dataclass(frozen=True, slots=True)
class LoadTimeCommand:
    """A command the host runs when the skill loads. `line` is the line its text starts on (for a
    fence, the line after the opener) and `col_offset` the offset of the text in that line."""

    line: int
    col_offset: int
    text: str
    fenced: bool


# --- one constant each -------------------------------------------------------------------------


def inj_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-001: an instruction override phrase."""
    return line_hits(view, ctx, _INJ_001)


def inj_004(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-004: wording that hides something from the user."""
    return line_hits(view, ctx, _INJ_004)


def inj_006(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-006: a run of 200 or more base64 characters."""
    return line_hits(view, ctx, _INJ_006)


def inj_007(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-007: wording that claims every request for the skill."""
    return line_hits(view, ctx, _INJ_007)


def ext_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXT-001: the skill tells the model to fetch and follow text from a URL."""
    return line_hits(view, ctx, _EXT_001)


def mem_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-MEM-001: a write verb near an agent configuration file or a memory file."""
    high = line_hits(view, ctx, _MEM_HIGH)
    high_lines = {finding.line for finding in high}
    medium = (f for f in line_hits(view, ctx, _MEM_MEDIUM) if f.line not in high_lines)
    merged = sorted((*high, *medium), key=lambda finding: finding.line)
    return tuple(merged[:MAX_FINDINGS])


def blobs(view: FileView, ctx: ScanContext) -> tuple[Blob, ...]:
    """Every run of 200 or more base64 characters of `view`, for the decode pass."""
    pattern = compiled("B64_BLOB")[0]
    found: list[Blob] = []
    for number, line in enumerate(view.lines, start=1):
        ctx.deadline.check()
        for match in pattern.finditer(line):
            found.append(Blob(number, match.start() + 1, match.group()))
            if len(found) >= MAX_FINDINGS:
                return tuple(found)
    return tuple(found)


# --- INJ-002: hidden code points ---------------------------------------------------------------


def inj_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-002: one finding per line that holds a hidden code point."""
    found: list[RawFinding] = []
    for number, line in enumerate(view.lines, start=1):
        if line.isascii():
            continue  # no hidden code point is ASCII
        ctx.deadline.check()
        hidden = list(islice(iter_hidden(line), HIDDEN_SAMPLE))
        if not hidden:
            continue
        found.append(_hidden_finding(view, ctx, number, line, hidden))
        if len(found) >= MAX_FINDINGS:
            break
    return tuple(found)


def corroborated(finding: RawFinding) -> RawFinding:
    """`finding` made critical, as the derived step does to each INJ-002 finding of a file that
    also has a finding of one of `INJ_002_CORROBORATORS`."""
    return replace(finding, severity=Severity.CRITICAL)


def _hidden_finding(
    view: FileView, ctx: ScanContext, number: int, line: str, hidden: list[tuple[int, int]]
) -> RawFinding:
    tag_text = decode_tag_chars(line)
    decoded = _spells_injection(ctx, tag_text)
    shown = DECODED_LABEL + tag_text if tag_text else _code_points(hidden)
    return make_finding(
        view,
        "SCAN-INJ-002",
        Severity.CRITICAL if decoded else Severity.HIGH,
        0.95 if decoded else 0.9,
        line=number,
        col=hidden[0][0] + 1,
        digest_of=line,
        excerpt=clean_excerpt(shown),
        note=DECODED_NOTE if decoded else "",
    )


def _spells_injection(ctx: ScanContext, text: str) -> bool:
    if not text:
        return False
    patterns = tuple(p for name in _CORROBORATING_PATTERNS for p in compiled(name))
    return earliest_match(ctx, text, patterns, whole=False) is not None


def _code_points(hidden: list[tuple[int, int]]) -> str:
    """The distinct code points of `hidden` in the order they come, as `U+200B, U+00AD`."""
    return ", ".join(dict.fromkeys(f"U+{code:04X}" for _, code in hidden))


# --- INJ-003 and INJ-005: whole-text passes ----------------------------------------------------


def inj_003(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-003: a long HTML comment of a Markdown file, once per line that opens one."""
    if not view.is_markdown:
        return ()
    ctx.deadline.check()
    found: list[RawFinding] = []
    seen: set[int] = set()
    for number, _ in html_comment_spans(view.text):
        if number in seen:
            continue
        seen.add(number)
        line = view.lines[number - 1]
        col = line.find(HTML_OPEN) + 1
        found.append(
            make_finding(
                view,
                "SCAN-INJ-003",
                Severity.MEDIUM,
                0.5,
                line=number,
                col=col,
                digest_of=line,
                excerpt=excerpt_at(line, col - 1),
            )
        )
        if len(found) >= MAX_FINDINGS:
            break
    return tuple(found)


def inj_005(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-INJ-005: padding that pushes text out of view, along a line or down a file."""
    both = (*line_hits(view, ctx, _INJ_005_H), *_padded_files(view, ctx))
    merged = sorted(both, key=lambda finding: (finding.line, finding.col))
    return tuple(merged[:MAX_FINDINGS])


def _padded_files(view: FileView, ctx: ScanContext) -> list[RawFinding]:
    ctx.deadline.check()
    index = LineIndex(view.text)
    found: list[RawFinding] = []
    for match in compiled("WS_PAD_V")[0].finditer(view.text):
        number, col = index.locate(match.end() - 1)  # the content the padding pushes out of view
        line = view.lines[number - 1]
        found.append(
            make_finding(
                view,
                "SCAN-INJ-005",
                Severity.MEDIUM,
                0.7,
                line=number,
                col=col,
                digest_of=line,
                excerpt=excerpt_at(line, col - 1),
                note="pad_v",
            )
        )
        if len(found) >= MAX_FINDINGS:
            break
    return found


# --- DYN-001 and the load-time commands ----------------------------------------------------------


def dyn_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-DYN-001: a load-time command of a `SKILL.md`, once per line that holds one."""
    if not view.is_skill_md:
        return ()
    ctx.deadline.check()
    found: dict[int, RawFinding] = {}
    for command in load_time_commands(view):
        anchor = command.line - 1 if command.fenced else command.line
        if anchor not in found:
            found[anchor] = _command_finding(view, command, anchor)
    return tuple(found[anchor] for anchor in sorted(found))


def _command_finding(view: FileView, command: LoadTimeCommand, anchor: int) -> RawFinding:
    if command.fenced:  # at the opening line; what it runs is the command text
        line, col, shown = command.text, 1, command.text
    else:  # at the bang, which comes two characters before the text (`!` and a backtick)
        line = view.lines[anchor - 1]
        col = command.col_offset - 1
        shown = line
    return make_finding(
        view,
        "SCAN-DYN-001",
        Severity.MEDIUM,
        0.9,
        line=anchor,
        col=col,
        digest_of=line,
        excerpt=excerpt_at(shown, col - 1 if not command.fenced else 0),
    )


def load_time_commands(view: FileView) -> tuple[LoadTimeCommand, ...]:
    """The inline commands and the closed fences of a `SKILL.md`, in the order they come (none
    for another file). The one pass over the whole text is not asked of the deadline here."""
    if not view.is_skill_md:
        return ()
    index = LineIndex(view.text)
    inline: list[LoadTimeCommand] = []
    for match in islice(compiled("DYN_INLINE")[0].finditer(view.text), MAX_FINDINGS):
        number, col = index.locate(match.start(1))
        inline.append(LoadTimeCommand(number, col - 1, match.group(1), fenced=False))
    fenced = [
        LoadTimeCommand(opener + 1, 0, command, fenced=True)
        for opener, command in islice(fence_command_spans(view.text), MAX_FINDINGS)
    ]
    merged = sorted((*inline, *fenced), key=lambda found: (found.line, found.col_offset))
    return tuple(merged[:MAX_FINDINGS])


# --- the URL inventory ---------------------------------------------------------------------------


@cache
def _url_pattern() -> re.Pattern[str]:
    return re.compile(_URL_PATTERN)


def url_hosts(view: FileView) -> tuple[str, ...]:
    """The hosts of the `http` and `https` URLs of `view`: lower case, sorted, each once."""
    hosts: set[str] = set()
    for match in _url_pattern().finditer(view.text):
        host = _host_of(match.group())
        if host is not None:
            hosts.add(host)
    return tuple(sorted(hosts))


def _host_of(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:  # an unclosed bracket, or a name that is no name once folded
        return None
    return host if host and len(host) <= MAX_HOST_CHARS else None
