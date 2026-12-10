"""SK-NAME-001 to SK-NAME-005: the `name` of a skill (S01 5.4, oracles 1 to 4).

Every rule needs a `name` that is text; one that is missing, empty of value or of another type is
SK-FM-004's or SK-FM-006's to report, so the rule is skipped. SK-NAME-001 explains why a name is not
`a-z0-9` words joined by single hyphens, with the reasons in a fixed order (`empty`, `non_ascii`,
`uppercase`, `leading_hyphen`, `trailing_hyphen`, `double_hyphen`, `invalid_char`): `data.reason` is
the first and `data.reasons` is all of them. The name pattern of the spec (`NAME_RE`) and these
reasons say the same thing, and a test holds them to it. SK-NAME-004 makes the reserved words
errors for the `claude-ai` target and warnings elsewhere.
"""

from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, SkillFacts
from yakiire.core.lint.rules.common import skill_rule
from yakiire.core.lint.rules.fields import escalated, key_finding, required_text, shown
from yakiire.core.skillfmt.constants import (
    GENERIC_NAME_SEGMENTS,
    MAX_NAME_LEN,
    RESERVED_NAMES,
    RESERVED_SUBSTRINGS,
    Severity,
)
from yakiire.core.skillfmt.models import ParsedSkill

_KEY: Final = "name"
_HYPHEN: Final = "-"
_MIN_LEN: Final = 1
_NAME_HINT: Final = "use lowercase letters, digits and single hyphens, like my-skill"
_RESERVATION_HINTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "reserved": "pick another name",
        "xml_tag": "remove the angle brackets",
        "reserved_substring": "pick a name without anthropic or claude",
    }
)

type Cause = tuple[str, str, Callable[[str], bool]]

# The reasons a name is not valid, in the order they are listed: reason, why, and the test.
_CAUSES: Final[tuple[Cause, ...]] = (
    ("empty", "it is empty", lambda name: not name),
    ("non_ascii", "it has a character outside ASCII", lambda name: not name.isascii()),
    ("uppercase", "it has an uppercase letter", lambda name: any(c.isupper() for c in name)),
    ("leading_hyphen", "it starts with a hyphen", lambda name: name.startswith(_HYPHEN)),
    ("trailing_hyphen", "it ends with a hyphen", lambda name: name.endswith(_HYPHEN)),
    ("double_hyphen", "it has two hyphens in a row", lambda name: _HYPHEN * 2 in name),
    (
        "invalid_char",
        "it has a character other than a-z, 0-9 and -",
        lambda name: any(c.isascii() and not c.isalnum() and c != _HYPHEN for c in name),
    ),
)


def name_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-NAME-001: the name is lowercase ASCII letters and digits in words joined by one hyphen."""
    parsed = facts.parsed
    name = required_text(parsed, _KEY)
    causes = [(reason, why) for reason, why, found in _CAUSES if found(name)]
    if not causes:
        return ()
    (first, why), reasons = causes[0], tuple(reason for reason, _ in causes)
    return (
        key_finding(
            parsed,
            _KEY,
            "SK-NAME-001",
            "error",
            f'name "{shown(name)}" is not valid: {why}',
            first,
            hint=_NAME_HINT,
            extra={"reasons": reasons},
        ),
    )


def name_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-NAME-002: the name is 1 to 64 characters long."""
    parsed = facts.parsed
    name = required_text(parsed, _KEY)
    if len(name) < _MIN_LEN:
        return (
            key_finding(
                parsed,
                _KEY,
                "SK-NAME-002",
                "error",
                "name is empty",
                "too_short",
                hint="give the skill a name of 1 to 64 characters",
                extra={"length": len(name), "minimum": _MIN_LEN},
            ),
        )
    if len(name) > MAX_NAME_LEN:
        return (
            key_finding(
                parsed,
                _KEY,
                "SK-NAME-002",
                "error",
                f"name is {len(name):,} characters long; the limit is {MAX_NAME_LEN}",
                "too_long",
                hint="shorten the name",
                extra={"length": len(name), "limit": MAX_NAME_LEN},
            ),
        )
    return ()


def name_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-NAME-003: the name is the name of the skill folder."""
    parsed = facts.parsed
    name = required_text(parsed, _KEY)
    if name == parsed.dir_name:
        return ()
    return (
        key_finding(
            parsed,
            _KEY,
            "SK-NAME-003",
            "error",
            f'name "{shown(name)}" does not match the folder "{shown(parsed.dir_name)}"',
            "mismatch",
            hint="rename the folder or the name so that they are the same",
            extra={"name": shown(name), "dir": shown(parsed.dir_name)},
        ),
    )


def name_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-NAME-004: the name is not reserved, has no angle bracket and no reserved word."""
    parsed = facts.parsed
    name = required_text(parsed, _KEY)
    found: list[Finding] = []
    if name in RESERVED_NAMES:
        found.append(
            _reservation(parsed, "error", f'name "{name}" is reserved', "reserved", name=name)
        )
    if "<" in name or ">" in name:
        found.append(_reservation(parsed, "error", "name must not contain < or >", "xml_tag"))
    words = tuple(word for word in RESERVED_SUBSTRINGS if word in name.casefold())
    if words:
        severity = escalated("SK-NAME-004", "warn", ctx.targets)
        message = f"name contains a reserved word: {', '.join(words)}"
        found.append(_reservation(parsed, severity, message, "reserved_substring", words=words))
    return tuple(found)


def _reservation(
    parsed: ParsedSkill, severity: Severity, message: str, reason: str, **extra: object
) -> Finding:
    return key_finding(
        parsed,
        _KEY,
        "SK-NAME-004",
        severity,
        message,
        reason,
        hint=_RESERVATION_HINTS[reason],
        extra=extra,
    )


def name_005(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-NAME-005: no word of the name is a generic one."""
    parsed = facts.parsed
    segments = tuple(
        dict.fromkeys(
            part
            for part in required_text(parsed, _KEY).split(_HYPHEN)
            if part in GENERIC_NAME_SEGMENTS
        )
    )
    if not segments:
        return ()
    return (
        key_finding(
            parsed,
            _KEY,
            "SK-NAME-005",
            "warn",
            f"name uses generic words: {', '.join(segments)}",
            "generic_segment",
            hint="name the task, not the kind of thing",
            extra={"segments": segments},
        ),
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-NAME-001", name_001, needs="fm"),
    skill_rule("SK-NAME-002", name_002, needs="fm"),
    skill_rule("SK-NAME-003", name_003, needs="fm"),
    skill_rule("SK-NAME-004", name_004, needs="fm"),
    skill_rule("SK-NAME-005", name_005, needs="fm"),
)
