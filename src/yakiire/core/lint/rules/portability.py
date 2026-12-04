"""SK-PORT-001 to SK-PORT-004 and SK-SCRIPT-001: what only holds on one machine (S01 5.4, oracle 9).

PORT-001 gives one finding for each frontmatter key that a selected target does not accept (the
`TARGET_FIELDS` of the target), naming the targets that refuse it in the order of the run. Its
severity is the highest of the selected targets (S01 5.6): a warning, and an error as soon as
claude.ai, which refuses an upload with such a key, is one of the targets of the run. PORT-002 reads
the whole decoded file, frontmatter included, line by line with real line numbers: a path of a user
is a warning and a `~/` an info. PORT-003 reads the lines of fenced and indented code in the body
(four spaces or a tab) and gives an info for a command of one operating system at the start of a
line. PORT-004 reads the body outside `<details>` blocks and an Old patterns section and warns about
words that go out of date. SCRIPT-001 reads every text file below `scripts/` through the shared read
budget and warns about a prompt that waits for a terminal.

Every regex runs on one physical line, never on a block: a pattern that starts with `\\s*` under
`re.M` is quadratic (2.8 seconds at 10,000 newlines, measured), so PORT-003 uses `OS_CMD_RE` with
`[ \\t]` where it has `\\s` (a line cannot hold a newline, so nothing else changes but the Unicode
blanks), and a line over `MAX_REGEX_LINE_CHARS` is not read at all. Each rule is capped
(`rules.bounded`), so a file of a million matches costs no more than the cap.
"""

import re
from collections.abc import Iterable, Iterator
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
from yakiire.core.lint.rules.fields import escalated, key_finding, shown, skill_file
from yakiire.core.lint.rules.spans import code_spans
from yakiire.core.skillfmt.constants import (
    ABS_PATH_RE,
    HOME_RE,
    INTERACTIVE_RE,
    OS_CMD_RE,
    TARGET_FIELDS,
    TIME_RE,
    Target,
)
from yakiire.core.skillfmt.models import ParsedSkill

# One physical line holds no newline, so `\s` is a space or a tab here.
_OS_LINE_RE: Final = re.compile(OS_CMD_RE.pattern.replace(r"\s", r"[ \t]"))
_INDENT_PREFIXES: Final = ("    ", "\t")
_BLANKS: Final = " \t"
_PROMPT: Final = "$"
_SCRIPTS_KIND: Final = "scripts"
_DETAILS_OPEN_RE: Final = re.compile(r"<details(?:[ \t][^>]*)?>", re.IGNORECASE)
_DETAILS_CLOSE_RE: Final = re.compile(r"</details[ \t]*>", re.IGNORECASE)
_HEADING_RE: Final = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]|$)")
_OLD_PATTERNS_RE: Final = re.compile(
    r"^ {0,3}#{1,6}[ \t]+old[ \t]+patterns[ \t]*:?[ \t]*(?:#+[ \t]*)?$", re.IGNORECASE
)


def _fenced(body: str, first_line: int) -> set[int]:
    return {
        number
        for start, end in fence_line_ranges(body, first_line)
        for number in range(start, end + 1)
    }


# --- SK-PORT-001: keys every target accepts ----------------------------------------------------


def port_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-PORT-001: every frontmatter key is accepted by every selected target."""
    parsed = facts.parsed
    return capped(
        _refused_key(parsed, key, refusing, ctx.targets)
        for key in (parsed.frontmatter or {})
        if (refusing := _refusing(key, ctx.targets))
    )


def _refusing(key: str, targets: Iterable[Target]) -> tuple[Target, ...]:
    """The targets, in the order of the run and each once, that do not accept `key`."""
    return tuple(dict.fromkeys(target for target in targets if key not in TARGET_FIELDS[target]))


def _refused_key(
    parsed: ParsedSkill, key: str, refusing: tuple[Target, ...], targets: tuple[Target, ...]
) -> Finding:
    return key_finding(
        parsed,
        key,
        "SK-PORT-001",
        escalated("SK-PORT-001", "warn", targets),
        f'the key "{shown(key)}" is not accepted by {", ".join(refusing)}',
        "key_not_allowed",
        hint="remove the key, or move it under metadata",
        extra={"key": shown(key), "targets": refusing},
    )


# --- SK-PORT-002: paths of one user ------------------------------------------------------------


def port_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-PORT-002: no path that names a user (a warning) and no `~/` (an info) in the file."""
    parsed = facts.parsed
    return capped(_user_path_findings(parsed, body_lines(parsed.text, 1)))


def _user_path_findings(parsed: ParsedSkill, lines: Iterable[BodyLine]) -> Iterator[Finding]:
    name = skill_file(parsed)
    for line in lines:
        for match in ABS_PATH_RE.finditer(line.text):
            yield finding(
                "SK-PORT-002",
                "warn",
                f"{shown(match.group())} is an absolute path of one user",
                file=name,
                line=line.line,
                col=match.start() + 1,
                hint="use a path relative to the skill, or ${CLAUDE_SKILL_DIR}",
                data={"reason": "absolute_path", "path": shown(match.group())},
            )
        for match in HOME_RE.finditer(line.text):
            yield finding(
                "SK-PORT-002",
                "info",
                "~/ is the home folder of one user",
                file=name,
                line=line.line,
                col=match.start() + 1,
                hint="use a path relative to the skill folder",
                data={"reason": "home_path"},
            )


# --- SK-PORT-003: commands of one operating system ---------------------------------------------


def port_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-PORT-003: no line of code starts with a command of one operating system."""
    parsed = facts.parsed
    if parsed.body is None or parsed.body_first_line is None:
        # the body could not be located
        raise RuleSkipped
    return capped(_os_findings(parsed, parsed.body, parsed.body_first_line))


def _os_findings(parsed: ParsedSkill, body: str, first_line: int) -> Iterator[Finding]:
    fenced = _fenced(body, first_line)
    for line in body_lines(body, first_line):
        if line.line not in fenced and not line.text.startswith(_INDENT_PREFIXES):
            continue
        match = _OS_LINE_RE.match(line.text)
        if match is None:
            continue
        command = _command(match.group())
        yield finding(
            "SK-PORT-003",
            "info",
            f"{command} runs on one operating system only",
            file=skill_file(parsed),
            line=line.line,
            col=len(line.text) - len(line.text.lstrip(_BLANKS)) + 1,
            hint="name the tool and let the model pick the platform's own command",
            data={"reason": "os_command", "command": command},
        )


def _command(matched: str) -> str:
    """The command a match names, without its prompt and with one space between its words."""
    words = matched.split()
    return " ".join(words[1:] if words[0] == _PROMPT else words)


# --- SK-PORT-004: words that go out of date ----------------------------------------------------


def port_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-PORT-004: no phrase that goes out of date outside a `<details>` block or an Old
    patterns section."""
    parsed = facts.parsed
    if parsed.body is None or parsed.body_first_line is None:
        # the body could not be located
        raise RuleSkipped
    return capped(_time_findings(parsed, parsed.body, parsed.body_first_line))


def _time_findings(parsed: ParsedSkill, body: str, first_line: int) -> Iterator[Finding]:
    lines = body_lines(body, first_line)
    skipped = _skipped_lines(lines, _fenced(body, first_line))
    for line in lines:
        if line.line in skipped:
            continue
        for match in TIME_RE.finditer(line.text):
            yield finding(
                "SK-PORT-004",
                "warn",
                f"{shown(match.group())} will go out of date",
                file=skill_file(parsed),
                line=line.line,
                col=match.start() + 1,
                hint="state the version, or move the old pattern into an Old patterns section",
                data={"reason": "time_sensitive", "text": shown(match.group())},
            )


def _skipped_lines(lines: Iterable[BodyLine], fenced: set[int]) -> set[int]:
    """The lines inside a `<details>` block or an Old patterns section, which end the section
    only where a heading of its own level or above begins (a heading inside a `<details>` block
    or a fenced block does not)."""
    skipped: set[int] = set()
    depth = 0
    section: int | None = None  # the level of the open Old patterns heading
    for line in lines:
        if line.line in fenced:
            if depth or section is not None:
                skipped.add(line.line)
            continue
        opens, closes = _details_tags(line.text)
        if depth or opens:
            skipped.add(line.line)
            depth = max(0, depth + opens - closes)
            continue
        section = _section_after(line.text, section)
        if section is not None:
            skipped.add(line.line)
    return skipped


def _details_tags(text: str) -> tuple[int, int]:
    """How many `<details>` tags open and close in `text`, outside inline code."""
    spans = code_spans(text)

    def outside(pattern: re.Pattern[str]) -> int:
        return sum(
            not any(start <= match.start() < end for start, end in spans)
            for match in pattern.finditer(text)
        )

    return outside(_DETAILS_OPEN_RE), outside(_DETAILS_CLOSE_RE)


def _section_after(text: str, section: int | None) -> int | None:
    """The level of the open Old patterns section after the line `text`, None when none is open."""
    heading = _HEADING_RE.match(text)
    if heading is None:
        return section
    level = len(heading.group(1))
    if _OLD_PATTERNS_RE.match(text) is not None:
        return level
    return None if section is not None and level <= section else section


# --- SK-SCRIPT-001: scripts that wait for input -----------------------------------------------


def script_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-SCRIPT-001: no file below `scripts/` calls for input from a terminal."""
    whole_folder(facts)
    found = capped(_prompt_findings(facts))
    whole_folder(facts)
    return found


def _prompt_findings(facts: SkillFacts) -> Iterator[Finding]:
    for resource in facts.stages.stage3.files:
        if resource.kind != _SCRIPTS_KIND or resource.lines is None:
            continue
        text = read_optional(facts, resource.path)
        if text is None:
            continue
        for line in body_lines(text, 1):
            for match in INTERACTIVE_RE.finditer(line.text):
                yield finding(
                    "SK-SCRIPT-001",
                    "warn",
                    f"{shown(match.group())} waits for input from a terminal",
                    file=resource.path,
                    line=line.line,
                    col=match.start() + 1,
                    hint="take the value from an argument or an environment variable",
                    data={
                        "reason": "interactive_input",
                        "file": shown(resource.path),
                        "text": shown(match.group()),
                    },
                )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-PORT-001", port_001, needs="fm"),
    skill_rule("SK-PORT-002", port_002, needs="text"),
    skill_rule("SK-PORT-003", port_003, needs="body"),
    skill_rule("SK-PORT-004", port_004, needs="body"),
    skill_rule("SK-SCRIPT-001", script_001),
)
