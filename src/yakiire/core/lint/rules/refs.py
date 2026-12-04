"""SK-REF-001 to SK-REF-004: the files a skill names (S01 5.4, oracles 19, 20 and 21).

REF-001 wants every file the body names to be there: a `PATH_REF_RE` match, or the target of a link,
an image or a link definition (see `rules.links`). A missing file is an error. One that leads
outside the skill folder is a warning that never blocks; a path that leaves the folder by its text
is never looked up (see `rules.paths`). REF-002 wants one level of references: a Markdown file that
the body names must not link another Markdown file of the skill (itself excluded), because a model
that reads the first often reads the second only in part. REF-003 wants a reference of more than 100
lines to open, in its first 20 lines, with a Contents heading or three list items. REF-004 flags a
path written with backslashes; it is an error when the file is there under the slash spelling.

REF-001, REF-002 and REF-004 read the body and need a folder to look in (REF-004 only to tell an
error from a warning). REF-002 and REF-003 read other files of the folder through the shared read
budget, and give no verdict when the folder was listed in part or the budget refused a file
(`rules.bounded`). Every finding about another file than the skill file sits in that file, so a
comment anywhere in the body suppresses it.
"""

import posixpath
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.bounded import capped, read_optional, whole_folder
from yakiire.core.lint.rules.common import (
    BodyLine,
    body_lines,
    fence_line_ranges,
    finding,
    skill_rule,
)
from yakiire.core.lint.rules.fields import shown, skill_file
from yakiire.core.lint.rules.links import Reference, references
from yakiire.core.lint.rules.paths import Presence, locate, resolve
from yakiire.core.skillfmt.constants import BACKSLASH_RE, REF_TOC_MIN_LINES
from yakiire.core.skillfmt.models import ParsedSkill, ResourceFile

CONTENTS_WINDOW_LINES: Final = 20  # a long reference shows its contents in its first 20 lines (OWN)
CONTENTS_MIN_ITEMS: Final = 3  # or opens with a list of this many items (OWN)
_MARKDOWN_SUFFIX: Final = ".md"
_REFERENCES_KIND: Final = "references"
_SLASH: Final = "/"
_BACKSLASH: Final = "\\"
_CONTENTS_HEADING_RE: Final = re.compile(
    r"^ {0,3}#{1,6}[ \t]+(?:table of )?contents[ \t]*:?[ \t]*(?:#+[ \t]*)?$", re.IGNORECASE
)
_LIST_ITEM_RE: Final = re.compile(r"^[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+\S")


# --- SK-REF-001: the files the body names ------------------------------------------------------


def ref_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-REF-001: every file the body names exists in the skill folder."""
    parsed = facts.parsed
    if parsed.root is None or parsed.body is None or parsed.body_first_line is None:
        # there is no folder to look in, or no body to read
        raise RuleSkipped
    return capped(_named_findings(parsed, parsed.root, parsed.body, parsed.body_first_line))


def _named_findings(
    parsed: ParsedSkill, root: Path, body: str, first_line: int
) -> Iterator[Finding]:
    seen: set[tuple[int, str]] = set()
    looked: dict[str, Presence] = {}
    for item in references(body, first_line):
        key = (item.line, item.resolved.rel)
        if key in seen:
            continue
        seen.add(key)
        verdict = looked.get(item.resolved.rel)
        if verdict is None:
            verdict = looked[item.resolved.rel] = locate(root, item.resolved)
        if verdict == "absent":
            yield _missing(parsed, item)
        elif verdict == "outside":
            yield _outside(parsed, item)


def _missing(parsed: ParsedSkill, item: Reference) -> Finding:
    return finding(
        "SK-REF-001",
        "error",
        f"{shown(item.written)} does not exist in the skill folder",
        file=skill_file(parsed),
        line=item.line,
        col=item.col,
        hint="create the file, or correct the path",
        data={"reason": "missing_target", "ref": shown(item.written)},
    )


def _outside(parsed: ParsedSkill, item: Reference) -> Finding:
    return finding(
        "SK-REF-001",
        "warn",
        f"{shown(item.written)} leads outside the skill folder",
        file=skill_file(parsed),
        line=item.line,
        col=item.col,
        hint="keep the files the skill uses inside its folder",
        data={"reason": "outside_root", "ref": shown(item.written)},
    )


# --- SK-REF-002: one level of references -------------------------------------------------------


def ref_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-REF-002: a Markdown file the body names links no other Markdown file of the skill."""
    parsed = facts.parsed
    if parsed.root is None or parsed.body is None or parsed.body_first_line is None:
        # there is no folder to look in, or no body to read
        raise RuleSkipped
    whole_folder(facts)
    found = capped(_nested_findings(facts, parsed.body, parsed.body_first_line))
    whole_folder(facts)
    return found


def _nested_findings(facts: SkillFacts, body: str, first_line: int) -> Iterator[Finding]:
    for rel in _reached(facts, body, first_line):
        text = read_optional(facts, rel)
        if text is not None:
            yield from _links_in(facts, rel, text)


def _reached(facts: SkillFacts, body: str, first_line: int) -> tuple[str, ...]:
    """The Markdown files of the skill the body names, other than the skill file, in order."""
    own = skill_file(facts.parsed)
    named = {
        item.resolved.rel
        for item in references(body, first_line)
        if _is_file_of_skill(facts, item.resolved.rel, item.resolved.outside)
        and item.resolved.rel != own
    }
    return tuple(sorted(named))


def _is_file_of_skill(facts: SkillFacts, rel: str, outside: bool) -> bool:
    return not outside and _is_markdown(rel) and facts.tree.has_file(rel)


def _links_in(facts: SkillFacts, rel: str, text: str) -> Iterator[Finding]:
    linked: set[str] = set()
    for item in references(text, 1, base=posixpath.dirname(rel)):
        target = item.resolved
        if target.rel == rel or target.rel in linked:
            continue
        if not _is_file_of_skill(facts, target.rel, target.outside):
            continue
        linked.add(target.rel)
        yield finding(
            "SK-REF-002",
            "warn",
            f"{shown(rel)} links {shown(target.rel)}, a second level of references",
            file=rel,
            line=item.line,
            col=item.col,
            hint="link every reference from SKILL.md itself",
            data={"reason": "nested_reference", "ref": shown(target.rel)},
        )


def _is_markdown(rel: str) -> bool:
    return rel.casefold().endswith(_MARKDOWN_SUFFIX)


# --- SK-REF-003: a long reference opens with its contents --------------------------------------


def ref_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-REF-003: a Markdown file below `references/` of more than 100 lines opens, in its first
    20 lines, with a Contents heading or three list items."""
    whole_folder(facts)
    found = capped(_contents_findings(facts))
    whole_folder(facts)
    return found


def _contents_findings(facts: SkillFacts) -> Iterator[Finding]:
    for resource in facts.stages.stage3.files:
        lines = _long_reference_lines(resource)
        if lines is None:
            continue
        text = read_optional(facts, resource.path)
        if text is None or _opens_with_contents(text):
            continue
        yield finding(
            "SK-REF-003",
            "warn",
            f"{shown(resource.path)} has {lines:,} lines and does not open with a contents list",
            file=resource.path,
            hint="start the file with a Contents heading or a list of its sections",
            data={"reason": "no_contents", "lines": lines, "limit": REF_TOC_MIN_LINES},
        )


def _long_reference_lines(resource: ResourceFile) -> int | None:
    """The lines of a Markdown file below `references/` that is longer than 100 lines, else None."""
    if resource.kind != _REFERENCES_KIND or not _is_markdown(resource.path):
        return None
    if resource.lines is None or resource.lines <= REF_TOC_MIN_LINES:
        return None
    return resource.lines


def _opens_with_contents(text: str) -> bool:
    window = text.replace("\r\n", "\n").split("\n")[:CONTENTS_WINDOW_LINES]
    fenced = {
        number
        for start, end in fence_line_ranges("\n".join(window), 1)
        for number in range(start, end + 1)
    }
    items = 0
    for number, line in enumerate(window, start=1):
        if number in fenced:
            continue
        if _CONTENTS_HEADING_RE.match(line) is not None:
            return True
        items += _LIST_ITEM_RE.match(line) is not None
    return items >= CONTENTS_MIN_ITEMS


# --- SK-REF-004: paths use forward slashes -----------------------------------------------------


def ref_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-REF-004: no path of the body is written with backslashes."""
    parsed = facts.parsed
    if parsed.body is None or parsed.body_first_line is None:
        # the body could not be located
        raise RuleSkipped
    lines = body_lines(parsed.body, parsed.body_first_line)
    return capped(_backslash_findings(parsed, lines))


def _backslash_findings(parsed: ParsedSkill, lines: Iterable[BodyLine]) -> Iterator[Finding]:
    for line in lines:
        for match in BACKSLASH_RE.finditer(line.text):
            written = match.group()
            fixed = written.replace(_BACKSLASH, _SLASH)
            there = _is_there(parsed.root, fixed)
            yield finding(
                "SK-REF-004",
                "error" if there else "warn",
                f"{shown(written)} uses backslashes; write {shown(fixed)}",
                file=skill_file(parsed),
                line=line.line,
                col=match.start() + 1,
                hint="write the path with forward slashes",
                data={"reason": "backslash_path", "path": shown(written)},
            )


def _is_there(root: Path | None, path: str) -> bool:
    return root is not None and locate(root, resolve(path)) == "present"


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-REF-001", ref_001, needs="body"),
    skill_rule("SK-REF-002", ref_002, needs="body"),
    skill_rule("SK-REF-003", ref_003),
    skill_rule("SK-REF-004", ref_004, needs="body"),
)
