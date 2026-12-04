"""SK-HOOK-001: the hooks a skill declares in its frontmatter stay within the platform limits
(S01 5.4, oracle 18, claude-docs-tail-20 and 21).

`hooks` maps an event to matcher groups; a group is `{matcher, hooks: [handlers]}`. Claude Code
reads the `if` condition of a handler only under six events, takes at most 1,024 handlers per
skill and at most 16,384 matcher characters, a matcher counting once for each handler of its
group. Anything that is not a mapping at the top is `not_mapping`; a shape that is wrong further
down is not this rule's to report (the platform reads such a group as empty), so it is counted as
nothing.
"""

import pytest

from tests.core.lint.helpers import (
    check_of,
    context,
    facts_with_frontmatter,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import Finding, LintContext, SkillFacts
from yakiire.core.lint.rules.hooks import RULES, hook_001
from yakiire.core.skillfmt.constants import (
    HOOK_IF_EVENTS,
    HOOK_MAX_COUNT,
    HOOK_MAX_MATCHER_CHARS,
)

FM = "name: demo\ndescription: Use when the user asks for a demo."
IF_HINT = (
    'use "if" only under PermissionDenied, PermissionRequest, PostToolUse, '
    "PostToolUseFailure, PreSkillShellCommand, PreToolUse"
)


def _ctx() -> LintContext:
    return context(select=("SK-HOOK-001",))


def _handler(**extra: object) -> dict[str, object]:
    return {"type": "command", "command": "true", **extra}


def _group(*handlers: dict[str, object], matcher: object = "Bash") -> dict[str, object]:
    return {"matcher": matcher, "hooks": list(handlers)}


def _facts(hooks: object) -> SkillFacts:
    return facts_with_frontmatter({"name": "demo", "description": "d", "hooks": hooks})


def _findings(hooks: object) -> list[Finding]:
    return list(hook_001(_facts(hooks), _ctx()))


def _reasons(hooks: object) -> list[object]:
    return [item.data["reason"] for item in _findings(hooks)]


def _yaml(event: str, handler_lines: str) -> str:
    return skill_text(
        f"{FM}\nhooks:\n  {event}:\n    - matcher: Bash\n      hooks:\n        - type: command\n"
        f"          command: 'true'\n{handler_lines}"
    )


def test_the_rule_is_registered_as_needing_the_frontmatter() -> None:
    assert [(item.spec.id, item.needs, item.check) for item in RULES] == [
        ("SK-HOOK-001", "fm", hook_001)
    ]


def test_a_skill_with_no_hooks_passes() -> None:
    result = lint_text(skill_text(FM), "SK-HOOK-001")
    assert result.findings == ()
    assert check_of(result, "SK-HOOK-001").status == "pass"


# --- the if condition (oracle 18) -------------------------------------------------------------


def test_an_if_condition_under_user_prompt_submit_fails_at_the_hooks_key() -> None:
    result = lint_text(_yaml("UserPromptSubmit", '          if: "Skill(x)"\n'), "SK-HOOK-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-HOOK-001",
        "error",
        'the "if" condition is not read for the UserPromptSubmit event',
        4,
        1,
        IF_HINT,
        {"reason": "if_on_unsupported_event", "event": "UserPromptSubmit", "count": 1},
    )
    assert item.blocking is True


@pytest.mark.parametrize("event", sorted(HOOK_IF_EVENTS))
def test_an_if_condition_under_each_of_the_six_events_passes(event: str) -> None:
    assert lint_text(_yaml(event, '          if: "Bash(rm *)"\n'), "SK-HOOK-001").findings == ()


@pytest.mark.parametrize(
    "event", ["Stop", "SessionStart", "Notification", "preToolUse", "pretooluse"]
)
def test_an_if_condition_under_any_other_event_fails(event: str) -> None:
    (item,) = lint_text(_yaml(event, '          if: "Bash(ls)"\n'), "SK-HOOK-001").findings
    assert dict(item.data)["event"] == event


def test_a_handler_without_an_if_condition_is_fine_under_any_event() -> None:
    assert lint_text(_yaml("Stop", ""), "SK-HOOK-001").findings == ()


def test_the_six_events_are_the_ones_of_the_platform() -> None:
    assert set(HOOK_IF_EVENTS) == {
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PermissionRequest",
        "PermissionDenied",
        "PreSkillShellCommand",
    }


def test_an_if_key_with_no_value_is_still_an_if_condition_that_the_event_ignores() -> None:
    assert _reasons({"Stop": [_group(_handler(**{"if": None}))]}) == ["if_on_unsupported_event"]


def test_handlers_with_an_if_under_one_event_are_one_finding_with_their_count() -> None:
    hooks = {
        "Stop": [
            _group(_handler(**{"if": "a"}), _handler(), _handler(**{"if": "b"})),
            _group(_handler(**{"if": "c"})),
        ]
    }
    (item,) = _findings(hooks)
    assert dict(item.data) == {"reason": "if_on_unsupported_event", "event": "Stop", "count": 3}


def test_each_event_with_an_unread_if_is_a_finding_in_the_order_of_the_block() -> None:
    hooks = {
        "Stop": [_group(_handler(**{"if": "a"}))],
        "PreToolUse": [_group(_handler(**{"if": "a"}))],
        "SessionEnd": [_group(_handler(**{"if": "a"}))],
    }
    assert [dict(item.data)["event"] for item in _findings(hooks)] == ["Stop", "SessionEnd"]


def test_an_if_on_the_group_instead_of_the_handler_is_not_a_handler_condition() -> None:
    hooks = {"Stop": [{"matcher": "Bash", "if": "a", "hooks": [_handler()]}]}
    assert _findings(hooks) == []


def test_an_event_name_that_is_not_text_is_named_by_its_text() -> None:
    (item,) = _findings({5: [_group(_handler(**{"if": "a"}))]})
    assert dict(item.data)["event"] == "5"
    assert item.message == 'the "if" condition is not read for the 5 event'


def test_a_long_event_name_is_cut() -> None:
    (item,) = _findings({"E" * 200: [_group(_handler(**{"if": "a"}))]})
    assert dict(item.data)["event"] == "E" * 80 + "..."


# --- the number of handlers -------------------------------------------------------------------


def _handlers(count: int) -> list[dict[str, object]]:
    return [_handler() for _ in range(count)]


def test_a_skill_may_declare_1024_handlers() -> None:
    assert _findings({"PreToolUse": [_group(*_handlers(HOOK_MAX_COUNT))]}) == []


def test_a_skill_with_1025_handlers_fails_with_the_count_and_the_limit() -> None:
    (item,) = _findings({"PreToolUse": [_group(*_handlers(HOOK_MAX_COUNT + 1))]})
    assert shape(item) == (
        "SK-HOOK-001",
        "error",
        "the hooks hold 1,025 handlers; the limit is 1,024",
        2,
        1,
        "merge handlers, or move some of them out of the skill",
        {"reason": "too_many_handlers", "count": 1025, "limit": 1024},
    )


def test_the_handlers_of_every_group_and_every_event_are_added_up() -> None:
    hooks = {
        "PreToolUse": [_group(*_handlers(400)), _group(*_handlers(100))],
        "PostToolUse": [_group(*_handlers(525))],
    }
    (item,) = _findings(hooks)
    assert dict(item.data) == {"reason": "too_many_handlers", "count": 1025, "limit": 1024}


def test_the_same_number_of_handlers_spread_over_the_limit_exactly_passes() -> None:
    hooks = {"PreToolUse": [_group(*_handlers(500))], "PostToolUse": [_group(*_handlers(524))]}
    assert _findings(hooks) == []


# --- the matcher characters -------------------------------------------------------------------


def test_matchers_may_add_up_to_16384_characters() -> None:
    assert (
        _findings({"PreToolUse": [_group(_handler(), matcher="m" * HOOK_MAX_MATCHER_CHARS)]}) == []
    )


def test_matchers_of_16385_characters_fail_with_the_total_and_the_limit() -> None:
    (item,) = _findings(
        {"PreToolUse": [_group(_handler(), matcher="m" * (HOOK_MAX_MATCHER_CHARS + 1))]}
    )
    assert shape(item) == (
        "SK-HOOK-001",
        "error",
        "the matchers of the hooks add up to 16,385 characters; the limit is 16,384",
        2,
        1,
        "shorten the matchers, or merge the groups that share one",
        {"reason": "matchers_too_long", "chars": 16385, "limit": 16384},
    )


def test_a_matcher_counts_once_for_each_handler_of_its_group() -> None:
    half = HOOK_MAX_MATCHER_CHARS // 2
    assert _findings({"PreToolUse": [_group(_handler(), _handler(), matcher="m" * half)]}) == []
    (item,) = _findings({"PreToolUse": [_group(_handler(), _handler(), matcher="m" * (half + 1))]})
    assert dict(item.data)["chars"] == 2 * (half + 1)


def test_the_matchers_of_all_groups_and_events_are_added_up() -> None:
    quarter = HOOK_MAX_MATCHER_CHARS // 4
    hooks = {
        "PreToolUse": [
            _group(_handler(), matcher="m" * quarter),
            _group(_handler(), matcher="m" * quarter),
        ],
        "PostToolUse": [_group(_handler(), matcher="m" * (2 * quarter + 1))],
    }
    (item,) = _findings(hooks)
    assert dict(item.data)["chars"] == HOOK_MAX_MATCHER_CHARS + 1


def test_a_group_with_no_handler_adds_no_matcher_characters() -> None:
    hooks = {"PreToolUse": [_group(matcher="m" * 100_000)]}
    assert _findings(hooks) == []


def test_a_group_with_no_matcher_adds_nothing() -> None:
    assert _findings({"PreToolUse": [{"hooks": [_handler()]}]}) == []


def test_a_matcher_that_is_not_text_adds_nothing() -> None:
    assert _findings({"PreToolUse": [_group(_handler(), matcher=["x" * 100_000])]}) == []


def test_handlers_with_no_matcher_add_no_characters_however_many_there_are() -> None:
    many = _handlers(HOOK_MAX_MATCHER_CHARS + 1)
    assert _reasons({"Stop": [{"hooks": many}]}) == ["too_many_handlers"]


def test_handlers_whose_matcher_is_not_text_add_no_characters_however_many_there_are() -> None:
    many = _handlers(HOOK_MAX_MATCHER_CHARS + 1)
    assert _reasons({"Stop": [{"matcher": 5, "hooks": many}]}) == ["too_many_handlers"]


# --- the findings together --------------------------------------------------------------------


def test_every_limit_that_is_broken_is_reported_in_a_fixed_order() -> None:
    hooks = {
        "Stop": [_group(_handler(**{"if": "a"}), *_handlers(HOOK_MAX_COUNT), matcher="m" * 20)],
    }
    assert _reasons(hooks) == [
        "if_on_unsupported_event",
        "too_many_handlers",
        "matchers_too_long",
    ]


# --- hooks that are not a mapping and shapes that are wrong below the top ---------------------


@pytest.mark.parametrize(
    "value, found",
    [
        ("[a, b]", "a list"),
        ("text", '"text"'),
        ("5", "a number"),
        ("true", "a boolean"),
        ("~", "null"),
    ],
)
def test_hooks_that_is_not_a_mapping_fails_with_what_was_found(value: str, found: str) -> None:
    result = lint_text(skill_text(f"{FM}\nhooks: {value}"), "SK-HOOK-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-HOOK-001",
        "error",
        f"hooks must be a mapping of events to handlers, found {found}",
        4,
        1,
        "list each event with its matcher groups and their handlers",
        {"reason": "not_mapping", "found": found},
    )


@pytest.mark.parametrize(
    "hooks",
    [
        {"Stop": "text"},
        {"Stop": {"matcher": "x"}},
        {"Stop": ["text"]},
        {"Stop": [{"matcher": "x", "hooks": "text"}]},
        {"Stop": [{"matcher": "x", "hooks": {"if": "a"}}]},
        {"Stop": [{"matcher": "x", "hooks": None}]},
        {"Stop": [{"matcher": "x", "hooks": 5}]},
        {"Stop": [{"matcher": "x", "hooks": ["text", 5, None]}]},
        {"Stop": None},
        {},
    ],
)
def test_a_shape_that_is_wrong_below_the_top_is_counted_as_nothing_and_never_raises(
    hooks: object,
) -> None:
    assert _findings(hooks) == []


def test_a_handler_that_is_not_a_mapping_is_not_counted() -> None:
    few = {"Stop": [{"matcher": "m" * 10_000, "hooks": ["a", _handler()]}]}
    assert _findings(few) == []
    many = {"Stop": [_group(*_handlers(HOOK_MAX_COUNT), matcher="m"), {"hooks": ["a"] * 10}]}
    assert _findings(many) == []


def test_a_skill_from_text_with_real_yaml_hooks_passes() -> None:
    text = skill_text(
        f"{FM}\nhooks:\n  PreToolUse:\n    - matcher: Bash\n      hooks:\n"
        '        - type: command\n          command: ./check.sh\n          if: "Bash(git *)"'
    )
    assert lint_text(text, "SK-HOOK-001").findings == ()
