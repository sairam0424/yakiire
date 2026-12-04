"""SK-HOOK-001: the hooks a skill declares in its frontmatter stay within the platform limits
(S01 5.4, claude-docs-tail-20 and 21).

`hooks` maps an event to matcher groups; a group is `{matcher, hooks: [handlers]}`. Claude Code
reads the `if` condition of a handler only under six events (`HOOK_IF_EVENTS`), takes at most 1,024
handlers per skill and at most 16,384 matcher characters, a matcher counting once for each handler
of its group. Findings sit at the `hooks` key, one per event with an unread `if`, then one for each
limit that is broken. Anything that is not a mapping at the top is `not_mapping`. A shape that is
wrong further down (an event that is not a list, a group that is not a mapping, a handler that is
not a mapping) is not this rule's to report: the platform reads it as empty, so it is counted as
nothing.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, Rule, SkillFacts
from yakiire.core.lint.rules.common import skill_rule
from yakiire.core.lint.rules.fields import found_text, key_finding, shown
from yakiire.core.skillfmt.constants import HOOK_IF_EVENTS, HOOK_MAX_COUNT, HOOK_MAX_MATCHER_CHARS
from yakiire.core.skillfmt.models import ParsedSkill

RULE_ID: Final = "SK-HOOK-001"
_HOOKS: Final = "hooks"
_IF: Final = "if"
_MATCHER: Final = "matcher"


@dataclass(frozen=True, slots=True, eq=False)
class _Group:
    """One matcher group: its event, the characters of its matcher and its handlers."""

    event: object
    matcher_chars: int
    handlers: tuple[Mapping[str, object], ...]


def hook_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-HOOK-001: `if` only under the six events; at most 1,024 handlers and 16,384 matcher
    characters."""
    parsed = facts.parsed
    values = parsed.frontmatter or {}
    if _HOOKS not in values:
        return ()
    hooks = values[_HOOKS]
    if not isinstance(hooks, Mapping):
        return (_not_mapping(parsed, hooks),)
    groups = tuple(_groups(hooks))
    return (*_unread_conditions(parsed, groups), *_limits(parsed, groups))


# --- reading the structure --------------------------------------------------------------------


def _groups(hooks: Mapping[object, object]) -> Iterator[_Group]:
    for event, event_groups in hooks.items():
        if not isinstance(event_groups, list | tuple):
            continue
        for group in event_groups:
            if isinstance(group, Mapping):
                yield _Group(event, _chars(group.get(_MATCHER)), _handlers(group.get(_HOOKS)))


def _chars(matcher: object) -> int:
    return len(matcher) if isinstance(matcher, str) else 0


def _handlers(value: object) -> tuple[Mapping[str, object], ...]:
    if not isinstance(value, list | tuple):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


# --- the findings -----------------------------------------------------------------------------


def _not_mapping(parsed: ParsedSkill, hooks: object) -> Finding:
    found = found_text(hooks)
    return key_finding(
        parsed,
        _HOOKS,
        RULE_ID,
        "error",
        f"hooks must be a mapping of events to handlers, found {found}",
        "not_mapping",
        hint="list each event with its matcher groups and their handlers",
        extra={"found": found},
    )


def _unread_conditions(parsed: ParsedSkill, groups: tuple[_Group, ...]) -> tuple[Finding, ...]:
    counts: dict[str, int] = {}
    for group in groups:
        if group.event in HOOK_IF_EVENTS:
            continue
        with_condition = sum(_IF in handler for handler in group.handlers)
        if with_condition:
            event = str(group.event)
            counts[event] = counts.get(event, 0) + with_condition
    return tuple(_unread_condition(parsed, event, count) for event, count in counts.items())


def _unread_condition(parsed: ParsedSkill, event: str, count: int) -> Finding:
    return key_finding(
        parsed,
        _HOOKS,
        RULE_ID,
        "error",
        f'the "if" condition is not read for the {shown(event)} event',
        "if_on_unsupported_event",
        hint=f'use "if" only under {", ".join(sorted(HOOK_IF_EVENTS))}',
        extra={"event": shown(event), "count": count},
    )


def _limits(parsed: ParsedSkill, groups: tuple[_Group, ...]) -> tuple[Finding, ...]:
    handlers = sum(len(group.handlers) for group in groups)
    chars = sum(group.matcher_chars * len(group.handlers) for group in groups)
    found: list[Finding] = []
    if handlers > HOOK_MAX_COUNT:
        found.append(
            key_finding(
                parsed,
                _HOOKS,
                RULE_ID,
                "error",
                f"the hooks hold {handlers:,} handlers; the limit is {HOOK_MAX_COUNT:,}",
                "too_many_handlers",
                hint="merge handlers, or move some of them out of the skill",
                extra={"count": handlers, "limit": HOOK_MAX_COUNT},
            )
        )
    if chars > HOOK_MAX_MATCHER_CHARS:
        found.append(
            key_finding(
                parsed,
                _HOOKS,
                RULE_ID,
                "error",
                f"the matchers of the hooks add up to {chars:,} characters; "
                f"the limit is {HOOK_MAX_MATCHER_CHARS:,}",
                "matchers_too_long",
                hint="shorten the matchers, or merge the groups that share one",
                extra={"chars": chars, "limit": HOOK_MAX_MATCHER_CHARS},
            )
        )
    return tuple(found)


RULES: Final[tuple[Rule, ...]] = (skill_rule(RULE_ID, hook_001, needs="fm"),)
