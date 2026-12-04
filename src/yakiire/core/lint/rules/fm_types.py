"""SK-FM-006: the type of every frontmatter value (S01 5.4).

One finding per violation, at the line of its key. A value of the wrong type is an error with the
reason `wrong_type`: text for `name`, `description`, `when_to_use` and `license`; text or a list of
text for `allowed-tools`, `arguments` and `paths`; a switch (a boolean-like value, see
`frontmatter.as_boolean`) for `disable-model-invocation`, `user-invocable` and `background`; a
mapping for `metadata`. A key or a value inside `metadata` that is not text is a warning
(`metadata_value_type`), and so is a value outside the words of `effort`, `context` and `shell`
(`bad_enum`, matched exactly): neither ever blocks, because what Claude Code does with them is not
known. `name` and `description` with no value at all are SK-FM-004's (`null_value`); `hooks` and
`compatibility` have rules of their own (SK-HOOK-001, SK-FM-007) and the keys the platform gives no
type are not checked.
"""

from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, SkillFacts
from yakiire.core.lint.rules.common import skill_rule
from yakiire.core.lint.rules.fields import found_text, key_finding, kind_of, shown
from yakiire.core.skillfmt.constants import CONTEXT_VALUES, EFFORT_VALUES, SHELL_VALUES
from yakiire.core.skillfmt.frontmatter import as_boolean
from yakiire.core.skillfmt.models import ParsedSkill

RULE_ID: Final = "SK-FM-006"

STRING_KEYS: Final = ("name", "description", "when_to_use", "license")
TEXT_OR_LIST_KEYS: Final = ("allowed-tools", "arguments", "paths")
SWITCH_KEYS: Final = ("disable-model-invocation", "user-invocable", "background")
ENUM_VALUES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {"effort": EFFORT_VALUES, "context": CONTEXT_VALUES, "shell": SHELL_VALUES}
)
METADATA_KEY: Final = "metadata"
# SK-FM-004 reports these two keys when they hold nothing at all.
_LEFT_TO_FM_004: Final = frozenset({"name", "description"})

_TEXT: Final = "text"
_TEXT_OR_LIST: Final = "text or a list of text"
_SWITCH: Final = "a switch: true, false, yes, no, on, off, 1 or 0"
_MAPPING: Final = "a mapping"
_METADATA_HINT: Final = "write every key and value of metadata as text, in quotes"

type Validator = Callable[[ParsedSkill, str, object], tuple[Finding, ...]]


def fm_006(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-FM-006: every frontmatter value has the type its key names."""
    parsed = facts.parsed
    return tuple(
        found
        for key, value in (parsed.frontmatter or {}).items()
        if (check := _VALIDATORS.get(key)) is not None
        for found in check(parsed, key, value)
    )


# --- one validator for each kind of key -------------------------------------------------------


def _string(parsed: ParsedSkill, key: str, value: object) -> tuple[Finding, ...]:
    if isinstance(value, str) or (value is None and key in _LEFT_TO_FM_004):
        return ()
    return (_wrong_type(parsed, key, _TEXT, found_text(value)),)


def _text_or_list(parsed: ParsedSkill, key: str, value: object) -> tuple[Finding, ...]:
    if isinstance(value, str):
        return ()
    if not isinstance(value, list | tuple):
        return (_wrong_type(parsed, key, _TEXT_OR_LIST, found_text(value)),)
    for item in value:
        if not isinstance(item, str):
            return (_wrong_type(parsed, key, _TEXT_OR_LIST, f"a list that holds {kind_of(item)}"),)
    return ()


def _switch(parsed: ParsedSkill, key: str, value: object) -> tuple[Finding, ...]:
    if as_boolean(value) is not None:
        return ()
    return (_wrong_type(parsed, key, _SWITCH, found_text(value)),)


def _enum(parsed: ParsedSkill, key: str, value: object) -> tuple[Finding, ...]:
    words = ENUM_VALUES[key]
    if isinstance(value, str) and value in words:
        return ()
    expected = ", ".join(words)
    found = found_text(value)
    return (
        key_finding(
            parsed,
            key,
            RULE_ID,
            "warn",
            f"{key} must be one of {expected}, found {found}",
            "bad_enum",
            extra={"key": key, "expected": expected, "found": found},
        ),
    )


def _metadata(parsed: ParsedSkill, key: str, value: object) -> tuple[Finding, ...]:
    if not isinstance(value, Mapping):
        return (_wrong_type(parsed, key, _MAPPING, found_text(value)),)
    return tuple(
        _entry_finding(parsed, entry, message)
        for entry, item in value.items()
        if (message := _entry_problem(entry, item)) is not None
    )


def _entry_problem(entry: object, item: object) -> str | None:
    """What is wrong with one entry of `metadata` (a key or value that is not text), if anything."""
    if not isinstance(entry, str):
        return f"metadata key {shown(str(entry))} is not text"
    if not isinstance(item, str):
        return f'metadata value of "{shown(entry)}" is {kind_of(item)}, not text'
    return None


def _entry_finding(parsed: ParsedSkill, entry: object, message: str) -> Finding:
    return key_finding(
        parsed,
        METADATA_KEY,
        RULE_ID,
        "warn",
        message,
        "metadata_value_type",
        hint=_METADATA_HINT,
        extra={"key": METADATA_KEY, "entry": shown(str(entry))},
    )


def _wrong_type(parsed: ParsedSkill, key: str, expected: str, found: str) -> Finding:
    return key_finding(
        parsed,
        key,
        RULE_ID,
        "error",
        f"{key} must be {expected}, found {found}",
        "wrong_type",
        extra={"key": key, "expected": expected, "found": found},
    )


_VALIDATORS: Final[Mapping[str, Validator]] = MappingProxyType(
    {
        **dict.fromkeys(STRING_KEYS, _string),
        **dict.fromkeys(TEXT_OR_LIST_KEYS, _text_or_list),
        **dict.fromkeys(SWITCH_KEYS, _switch),
        **dict.fromkeys(ENUM_VALUES, _enum),
        METADATA_KEY: _metadata,
    }
)

RULES: Final[tuple[Rule, ...]] = (skill_rule(RULE_ID, fm_006, needs="fm"),)
