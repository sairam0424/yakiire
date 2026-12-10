"""SK-FM-001 to SK-FM-005 and SK-FM-007: the frontmatter block and its keys (S01 5.4).

SK-FM-001 (the file opens with `---` on its first line), SK-FM-002 (the block is closed) and
SK-FM-003 (the block is a safe YAML 1.2 mapping) report what the parser found, word for word and
at the position it found it. The others read the loaded mapping: SK-FM-004 wants `name` and
`description`, SK-FM-005 flags a key outside the 20 fields of Claude Code (with the closest field
as a hint), SK-FM-007 holds `compatibility` to 1 to 500 characters. SK-FM-006, the value types, is
in `fm_types`.

SK-FM-001 needs no text from the engine, unlike the plan's table: an empty file has no text and is
exactly what it reports (`leading_blank_line`). It is skipped by itself when the file could not be
read at all (no text and no diagnostic of its own), which is what `needs="text"` would have done.
"""

import difflib
from collections.abc import Iterable, Mapping
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.common import skill_rule
from yakiire.core.lint.rules.fields import (
    diagnostic_findings,
    found_text,
    key_finding,
    shown,
)
from yakiire.core.skillfmt.constants import CLAUDE_CODE_FIELDS, MAX_COMPAT_CHARS
from yakiire.core.skillfmt.models import ParsedSkill

REQUIRED_KEYS: Final = ("name", "description")
SUGGESTION_CUTOFF: Final = 0.8  # the closest field is suggested from this similarity (OWN)
_FIELDS: Final = tuple(sorted(CLAUDE_CODE_FIELDS))
_COMPATIBILITY: Final = "compatibility"
_NO_SUGGESTION: Final = (
    "Claude Code ignores a key it does not know; keep custom values under metadata"
)


# --- SK-FM-001 to SK-FM-003: what the parser found --------------------------------------------


def fm_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-001: the file opens with a `---` line."""
    found = diagnostic_findings(facts.parsed, "SK-FM-001")
    if not found and not facts.parsed.text:
        # the file could not be read
        raise RuleSkipped
    return found


def fm_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-002: the frontmatter block is closed by a `---` line."""
    return diagnostic_findings(facts.parsed, "SK-FM-002")


def fm_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-003: the frontmatter block loads as a YAML 1.2 mapping within the guards."""
    return diagnostic_findings(facts.parsed, "SK-FM-003")


# --- SK-FM-004: name and description ----------------------------------------------------------


def fm_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-004: `name` and `description` are present and not null (one finding per key)."""
    parsed = facts.parsed
    values = parsed.frontmatter or {}
    return tuple(
        _required_key_finding(parsed, key, present=key in values)
        for key in REQUIRED_KEYS
        if key not in values or values[key] is None
    )


def _required_key_finding(parsed: ParsedSkill, key: str, *, present: bool) -> Finding:
    if present:
        return key_finding(
            parsed,
            key,
            "SK-FM-004",
            "error",
            f"{key} has no value",
            "null_value",
            hint=f"write the {key} after the colon",
            extra={"key": key},
        )
    return key_finding(
        parsed,
        key,
        "SK-FM-004",
        "error",
        f"the frontmatter has no {key}",
        "missing_key",
        hint=f"add a {key}: line to the frontmatter",
        extra={"key": key},
    )


# --- SK-FM-005: unknown keys ------------------------------------------------------------------


def fm_005(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-005: every key is one of the 20 fields of Claude Code."""
    parsed = facts.parsed
    return tuple(
        _unknown_key_finding(parsed, key)
        for key in (parsed.frontmatter or {})
        if key not in CLAUDE_CODE_FIELDS
    )


def _unknown_key_finding(parsed: ParsedSkill, key: str) -> Finding:
    close = difflib.get_close_matches(key, _FIELDS, n=1, cutoff=SUGGESTION_CUTOFF)
    hint = f'did you mean "{close[0]}"?' if close else _NO_SUGGESTION
    return key_finding(
        parsed,
        key,
        "SK-FM-005",
        "warn",
        f'unknown frontmatter key "{shown(key)}"',
        "unknown_key",
        hint=hint,
        extra={"key": shown(key)},
    )


# --- SK-FM-007: compatibility -----------------------------------------------------------------


def fm_007(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-007: `compatibility`, when present, is a text of 1 to 500 characters."""
    parsed = facts.parsed
    values = parsed.frontmatter or {}
    if _COMPATIBILITY not in values:
        return ()
    return _compatibility_findings(parsed, values[_COMPATIBILITY])


def _compatibility_findings(parsed: ParsedSkill, value: object) -> tuple[Finding, ...]:
    if not isinstance(value, str):
        found = found_text(value)
        return (
            _compatibility(
                parsed,
                f"{_COMPATIBILITY} must be text, found {found}",
                "wrong_type",
                "write the environment the skill needs as a short text",
                {"found": found},
            ),
        )
    if not value:
        return (
            _compatibility(
                parsed,
                f"{_COMPATIBILITY} is empty",
                "empty",
                "describe the environment the skill needs, or remove the key",
            ),
        )
    if len(value) > MAX_COMPAT_CHARS:
        return (
            _compatibility(
                parsed,
                f"{_COMPATIBILITY} is {len(value):,} characters long; "
                f"the limit is {MAX_COMPAT_CHARS:,}",
                "too_long",
                "shorten the text, or remove the key",
                {"length": len(value), "limit": MAX_COMPAT_CHARS},
            ),
        )
    return ()


def _compatibility(
    parsed: ParsedSkill,
    message: str,
    reason: str,
    hint: str,
    extra: Mapping[str, object] | None = None,
) -> Finding:
    return key_finding(
        parsed, _COMPATIBILITY, "SK-FM-007", "error", message, reason, hint=hint, extra=extra
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-FM-001", fm_001),
    skill_rule("SK-FM-002", fm_002, needs="text"),
    skill_rule("SK-FM-003", fm_003, needs="text"),
    skill_rule("SK-FM-004", fm_004, needs="fm"),
    skill_rule("SK-FM-005", fm_005, needs="fm"),
    skill_rule("SK-FM-007", fm_007, needs="fm"),
)
