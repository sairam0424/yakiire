"""SK-DESC-001 to SK-DESC-007: the `description` of a skill (S01 5.4, oracles 5, 6 and 8).

Every rule needs a `description` that is text; one that is missing, empty of value or of another
type is SK-FM-004's or SK-FM-006's to report, so the rule is skipped. Findings sit at the line of
the `description` key. DESC-001 and DESC-002 hold the text to 1 to 1,024 characters (of the parsed
string, not of its lines); DESC-003 to the 1,536 characters Claude Code keeps of description and
`when_to_use` together; DESC-004 wants a phrase that says when to use the skill, in either field;
DESC-005 wants the third person outside quotes and backticks; DESC-006 emits `too_short` and then
`vague`; DESC-007 refuses angle brackets (an error for the `claude-ai` target).

DESC-005 is the one rule that reads the text twice over (it cuts the quoted spans out first), and
that cut is quadratic when a text opens many curly quotes it never closes, so a description over
`MAX_REGEX_LINE_CHARS` characters is not read by it (SK-DESC-002 has already failed it) and the
rule is skipped.
"""

from collections.abc import Iterable, Mapping
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.common import skill_rule, strip_quoted
from yakiire.core.lint.rules.fields import escalated, key_finding, required_text
from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    MAX_DESC_CHARS,
    MAX_REGEX_LINE_CHARS,
    MIN_DESC_CHARS,
    PRONOUN_RE,
    TRIGGER_RE,
    VAGUE_RE,
    Severity,
)
from yakiire.core.skillfmt.models import ParsedSkill

_KEY: Final = "description"
_WHEN_TO_USE: Final = "when_to_use"
_SPECIFIC_HINT: Final = "name the input, the output and the situation"


def _at_description(
    parsed: ParsedSkill,
    rule_id: str,
    severity: Severity,
    message: str,
    reason: str,
    hint: str,
    extra: Mapping[str, object] | None = None,
) -> Finding:
    return key_finding(parsed, _KEY, rule_id, severity, message, reason, hint=hint, extra=extra)


def _when_to_use(parsed: ParsedSkill) -> str:
    """The `when_to_use` of the skill; empty when it has none or it is not text."""
    value = (parsed.frontmatter or {}).get(_WHEN_TO_USE)
    return value if isinstance(value, str) else ""


def desc_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-001: the description is not empty once its blanks are stripped."""
    parsed = facts.parsed
    if required_text(parsed, _KEY).strip():
        return ()
    return (
        _at_description(
            parsed,
            "SK-DESC-001",
            "error",
            "description is empty",
            "empty",
            "write one or two sentences that say what the skill does and when to use it",
        ),
    )


def desc_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-002: the description is at most 1,024 characters."""
    parsed = facts.parsed
    length = len(required_text(parsed, _KEY))
    if length <= MAX_DESC_CHARS:
        return ()
    return (
        _at_description(
            parsed,
            "SK-DESC-002",
            "error",
            f"description is {length:,} characters long; the limit is {MAX_DESC_CHARS:,}",
            "too_long",
            "cut the description down and move detail into the body",
            {"length": length, "limit": MAX_DESC_CHARS},
        ),
    )


def desc_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-003: description and `when_to_use` fit the 1,536 characters of the listing."""
    parsed = facts.parsed
    when_to_use = _when_to_use(parsed)
    length = len(required_text(parsed, _KEY)) + (1 + len(when_to_use) if when_to_use else 0)
    if length <= CC_LISTING_DESC_CAP:
        return ()
    return (
        _at_description(
            parsed,
            "SK-DESC-003",
            "warn",
            f"description and when_to_use are {length:,} characters together; "
            f"Claude Code cuts the listing at {CC_LISTING_DESC_CAP:,}",
            "listing_truncated",
            "shorten them, or move detail into the body",
            {"length": length, "limit": CC_LISTING_DESC_CAP},
        ),
    )


def desc_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-004: description and `when_to_use` hold a phrase that says when to use the skill."""
    parsed = facts.parsed
    text = f"{required_text(parsed, _KEY)} {_when_to_use(parsed)}"
    if TRIGGER_RE.search(text) is not None:
        return ()
    return (
        _at_description(
            parsed,
            "SK-DESC-004",
            "warn",
            "description has no trigger phrase",
            "no_trigger",
            'add a sentence such as "Use when the user asks for ..."',
        ),
    )


def desc_005(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-005: the description has no I, we or you outside quotes and backticks."""
    parsed = facts.parsed
    description = required_text(parsed, _KEY)
    if len(description) > MAX_REGEX_LINE_CHARS:
        # the description is too long for the pattern
        raise RuleSkipped
    match = PRONOUN_RE.search(strip_quoted(description))
    if match is None:
        return ()
    word = match.group()
    return (
        _at_description(
            parsed,
            "SK-DESC-005",
            "warn",
            f'description uses the first or second person ("{word}")',
            "first_or_second_person",
            "rewrite it in the third person, without I, we or you",
            {"word": word},
        ),
    )


def desc_006(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-006: the description is at least 40 characters and not a vague opening."""
    parsed = facts.parsed
    description = required_text(parsed, _KEY)
    length = len(description.strip())
    found: list[Finding] = []
    if length < MIN_DESC_CHARS:
        found.append(
            _at_description(
                parsed,
                "SK-DESC-006",
                "warn",
                f"description is {length:,} characters long; "
                f"at least {MIN_DESC_CHARS} are expected",
                "too_short",
                _SPECIFIC_HINT,
                {"length": length, "minimum": MIN_DESC_CHARS},
            )
        )
    if VAGUE_RE.match(description) is not None:
        found.append(
            _at_description(
                parsed,
                "SK-DESC-006",
                "warn",
                "description only says that the skill helps with something",
                "vague",
                _SPECIFIC_HINT,
            )
        )
    return tuple(found)


def desc_007(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-DESC-007: the description has no angle bracket (an error for the claude-ai target)."""
    parsed = facts.parsed
    description = required_text(parsed, _KEY)
    if "<" not in description and ">" not in description:
        return ()
    return (
        _at_description(
            parsed,
            "SK-DESC-007",
            escalated("SK-DESC-007", "warn", ctx.targets),
            "description contains an angle bracket",
            "angle_brackets",
            "write the placeholder in words, without angle brackets",
        ),
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-DESC-001", desc_001, needs="fm"),
    skill_rule("SK-DESC-002", desc_002, needs="fm"),
    skill_rule("SK-DESC-003", desc_003, needs="fm"),
    skill_rule("SK-DESC-004", desc_004, needs="fm"),
    skill_rule("SK-DESC-005", desc_005, needs="fm"),
    skill_rule("SK-DESC-006", desc_006, needs="fm"),
    skill_rule("SK-DESC-007", desc_007, needs="fm"),
)
