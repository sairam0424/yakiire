"""What the first families of rules share: the fields of the frontmatter and where a finding sits.

A rule shows a piece of the author's text only through `shown` (redacted, then cut to
`SHOWN_LIMIT` characters, so that a 64 KiB key never reaches a message) and names the kind of a
value in plain words with `kind_of` and `found_text`. It reads a field through `required_text`,
which skips the rule when the field is missing or is not text: SK-FM-004 and SK-FM-006 own that
fault, and a rule that reported it again would say the same thing twice. A finding is anchored with
`key_finding` (the line of the key, else the first frontmatter line) or `file_finding` (1:1, the
place of a fault of the whole file); the file it names is the one the folder lists, `SKILL.md` or
`skill.md`, because the suppression comments are matched by it. `diagnostic_findings` turns the
diagnostics the parser recorded for a rule into findings, and `escalated` says whether a target of
the run makes a finding an error (S01 4.4, 5.4 notes).
"""

from collections.abc import Iterable, Mapping
from typing import Final

from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.models import Finding, RuleSkipped
from yakiire.core.lint.rules.common import finding, key_position
from yakiire.core.redact_quoted import redact_quoted
from yakiire.core.skillfmt.constants import Severity, Target
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.core.skillfmt.parser import SKILL_MD

SHOWN_LIMIT: Final = 80
_ELLIPSIS: Final = "..."


# --- showing the author's words ---------------------------------------------------------------


def shown(text: str, limit: int = SHOWN_LIMIT) -> str:
    """`text` with its secrets redacted, then cut to `limit` characters and ended with an ellipsis
    when it was still longer. The redaction comes first: it knows a secret by its whole shape."""
    clean = redact_quoted(text)
    return clean if len(clean) <= limit else clean[:limit] + _ELLIPSIS


def kind_of(value: object) -> str:
    """What kind of value this is, in the words a message uses."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int | float):
        return "a number"
    if isinstance(value, str):
        return "text"
    if isinstance(value, Mapping):
        return "a mapping"
    if isinstance(value, list | tuple):
        return "a list"
    return "something else"


def found_text(value: object) -> str:
    """What a message says was found: a text in quotes, any other value by its kind."""
    if isinstance(value, str):
        return f'"{shown(value)}"'
    return kind_of(value)


# --- reading a field --------------------------------------------------------------------------


def required_text(parsed: ParsedSkill, key: str) -> str:
    """The text of the frontmatter field `key`; the rule is skipped (RuleSkipped) when the
    frontmatter could not be loaded or the field is missing, empty of value or not text."""
    values = parsed.frontmatter
    value = None if values is None else values.get(key)
    if not isinstance(value, str):
        # the field is missing or is not text
        raise RuleSkipped
    return value


def escalated(rule_id: str, base: Severity, targets: Iterable[Target]) -> Severity:
    """`error` when one of `targets` makes findings of the rule errors (`severity_by_target` in
    the catalog), else `base`."""
    by_target = BY_ID[rule_id].severity_by_target
    return "error" if any(by_target.get(target) == "error" for target in targets) else base


# --- building findings ------------------------------------------------------------------------


def skill_file(parsed: ParsedSkill) -> str:
    """The name of the skill file as the folder lists it (`SKILL.md` when there is none)."""
    return parsed.skill_md_name or SKILL_MD


def key_finding(
    parsed: ParsedSkill,
    key: str,
    rule_id: str,
    severity: Severity,
    message: str,
    reason: str,
    *,
    hint: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> Finding:
    """A finding at the line and column of the frontmatter key `key`; `reason` and then `extra`
    make up its data."""
    line, col = key_position(parsed, key)
    return finding(
        rule_id,
        severity,
        message,
        file=skill_file(parsed),
        line=line,
        col=col,
        hint=hint,
        data=_data(reason, extra),
    )


def file_finding(
    parsed: ParsedSkill,
    rule_id: str,
    severity: Severity,
    message: str,
    reason: str,
    *,
    hint: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> Finding:
    """A finding about the whole file, at line 1, column 1."""
    return finding(
        rule_id,
        severity,
        message,
        file=skill_file(parsed),
        hint=hint,
        data=_data(reason, extra),
    )


def diagnostic_findings(parsed: ParsedSkill, rule_id: str) -> tuple[Finding, ...]:
    """An error finding for each diagnostic the parser recorded for `rule_id`, with its message,
    position, hint and data as the parser gave them."""
    return tuple(
        finding(
            rule_id,
            "error",
            item.message,
            file=skill_file(parsed),
            line=item.line,
            col=item.col,
            hint=item.hint,
            data=_data(item.reason, item.data),
        )
        for item in parsed.diagnostics
        if item.rule_id == rule_id
    )


def _data(reason: str, extra: Mapping[str, object] | None) -> dict[str, object]:
    return {"reason": reason, **({} if extra is None else extra)}
