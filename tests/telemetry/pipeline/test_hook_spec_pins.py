"""The hook as S05 4.2 and 4.3 and the shipped emitter fix it (S05 plan step 1).

What is NOT repeated here, because tests/telemetry/test_hook.py and test_derive.py pin it already:
the byte-exact T1 projection, the typed variant that never carries the text, a Skill call that
never becomes `tool.called` even with `--all-tools`, the hashed hostile skill name, bad JSON, the
opt-out, the double fire with two distinct envelope ids, the order of the envelope keys, and the
eval switch. What is pinned here are the places where nothing compared the code with the spec text:
the nine hook groups, the group that `--all-tools` adds, the events each group can reach, and the
allowlist of envelope fields. Each constant below is copied from the spec text, not from the code.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.telemetry.pipeline import support as s
from yakiire.telemetry import cli, hook, privacy

EXE = "/opt/yk/yakiire-hook"
HANDLER = {"type": "command", "command": EXE, "args": ["--agent", "claude-code"], "timeout": 5}

#: S05 4.2, the table read row by row: (hook event, matcher); None where the spec shows `-`.
SPEC_GROUPS = (
    ("SessionStart", None),
    ("SessionEnd", None),
    ("UserPromptExpansion", None),
    ("PreToolUse", "Skill"),
    ("PostToolUse", "Skill"),
    ("PostToolUseFailure", "Skill"),
    ("PreSkillShellCommand", "Bash|PowerShell"),
    ("SubagentStart", None),
    ("SubagentStop", None),
)
#: S05 4.2: "(`--all-tools`) PreToolUse `.*`"
ALL_TOOLS_GROUP = ("PreToolUse", ".*")

#: S05 4.3: the canonical event of each group (`tool.called` is emitted only by the `.*` group).
SPEC_EVENT_OF_GROUP = {
    ("SessionStart", None): "session.started",
    ("SessionEnd", None): "session.ended",
    ("UserPromptExpansion", None): "skill.user_typed",
    ("PreToolUse", "Skill"): "skill.agent_chosen",
    ("PostToolUse", "Skill"): "skill.loaded",
    ("PostToolUseFailure", "Skill"): "skill.load_failed",
    ("PreSkillShellCommand", "Bash|PowerShell"): "skill.shell_injected",
    ("SubagentStart", None): "subagent.started",
    ("SubagentStop", None): "subagent.stopped",
}

#: S05 4.3, HookEnvelope: the fields in the order the spec lists them (optional ones included).
SPEC_ENVELOPE_FIELDS = (
    "schema",
    "envelope_id",
    "emitted_at",
    "agent",
    "event",
    "session_id",
    "prompt_id",
    "agent_id",
    "tool_use_id",
    "skill",
    "skill_version",
    "skill_sha256",
    "expansion_type",
    "command_source",
    "invoked_by",
    "has_args",
    "args_len",
    "success",
    "duration_ms",
    "tool_name",
    "mcp_server",
    "source",
    "model",
    "reason",
    "agent_type",
    "user_ref",
    "team",
    "is_eval",
)

SPEC_GROUP_IDS = [f"{event}-{matcher}" for event, matcher in SPEC_GROUPS]


def printed(*extra: str) -> dict[str, Any]:
    result = s.invoke("hooks", "print", "--exe", EXE, *extra)
    assert result.exit_code == 0, result.output
    hooks: dict[str, Any] = json.loads(result.stdout)["hooks"]
    return hooks


def group_payload(event: str, matcher: str | None) -> dict[str, Any]:
    """A payload of the kind Claude Code sends to a group: the tool the matcher selects, if any."""
    payload: dict[str, Any] = s.hook_event(event, s.SESSION_ONE)
    if matcher is not None:
        payload["tool_name"] = "Bash" if event == "PreSkillShellCommand" else matcher
        payload["tool_input"] = {"skill": "alpha"} if matcher == "Skill" else {}
    if event == "UserPromptExpansion":
        payload.update(expansion_type="slash_command", command_name="alpha")
    return payload


def test_the_nine_hook_groups_are_the_table_of_section_4_2() -> None:
    assert cli.HOOK_GROUPS == SPEC_GROUPS
    assert len(cli.HOOK_GROUPS) == 9


def test_hooks_print_wraps_one_handler_per_group_as_the_spec_shows() -> None:
    hooks = printed()
    assert list(hooks) == [event for event, _ in SPEC_GROUPS]
    for event, matcher in SPEC_GROUPS:
        entry: dict[str, Any] = {"hooks": [HANDLER]}
        assert hooks[event] == [{"matcher": matcher, **entry} if matcher is not None else entry]


def test_all_tools_adds_one_pretooluse_dot_star_group_and_nothing_else() -> None:
    plain, wide = printed(), printed("--all-tools")
    event, matcher = ALL_TOOLS_GROUP
    assert wide[event] == [*plain[event], {"matcher": matcher, "hooks": [HANDLER]}]
    assert {name: groups for name, groups in wide.items() if name != event} == {
        name: groups for name, groups in plain.items() if name != event
    }
    assert list(wide) == list(plain)


def test_the_handler_is_a_command_with_a_five_second_timeout_and_the_given_path() -> None:
    assert cli.HOOK_TIMEOUT_SECONDS == 5
    groups = cli.build_hook_groups(EXE, "claude-code", all_tools=False)
    handlers = [entry["hooks"] for entries in groups.values() for entry in entries]
    assert handlers == [[HANDLER]] * len(SPEC_GROUPS)


def test_a_home_is_the_only_thing_that_changes_the_handler_arguments(
    tmp_path: Any,
) -> None:
    """Shipped, not in 4.2 (the spec is silent on `--home`): it is appended after `--agent`."""
    groups = cli.build_hook_groups(EXE, "claude-code", all_tools=False, home=tmp_path)
    args = {tuple(entry["hooks"][0]["args"]) for entries in groups.values() for entry in entries}
    assert args == {("--agent", "claude-code", "--home", str(tmp_path))}


@pytest.mark.parametrize(("event", "matcher"), SPEC_GROUPS, ids=SPEC_GROUP_IDS)
def test_each_group_reaches_exactly_the_event_the_spec_names(
    event: str, matcher: str | None
) -> None:
    assert hook.event_for(group_payload(event, matcher)) == SPEC_EVENT_OF_GROUP[(event, matcher)]


def test_a_skill_matcher_never_reaches_tool_called_and_dot_star_reaches_it_for_other_tools() -> (
    None
):
    for event, matcher in SPEC_GROUPS:
        assert hook.event_for(group_payload(event, matcher)) != "tool.called"
    other = s.other_tool("Bash", "toolu_t0")
    assert hook.event_for(other) == "tool.called"
    assert hook.event_for(s.chosen("alpha", "toolu_c0")) == "skill.agent_chosen"
    # Only PreToolUse yields `tool.called`: the later events of another tool are ignored.
    for later in ("PostToolUse", "PostToolUseFailure"):
        assert hook.event_for({**other, "hook_event_name": later}) is None


def test_the_ten_canonical_events_are_all_the_emitter_can_write() -> None:
    context = hook.EmitterContext(
        agent="claude-code",
        user_ref="ur-x",
        now_ms=1_795_687_203_600,
        envelope_id="01JD" + "0" * 22,
    )
    payloads = [group_payload(event, matcher) for event, matcher in SPEC_GROUPS]
    payloads.append(s.other_tool("Bash", "toolu_t0"))
    written = set()
    for payload in payloads:
        envelope = hook.build_envelope(payload, context)
        assert envelope is not None
        written.add(envelope["event"])
    assert written == {*SPEC_EVENT_OF_GROUP.values(), "tool.called"}
    assert len(written) == 10


def test_the_envelope_allowlist_is_the_field_list_of_the_spec() -> None:
    assert privacy.ENVELOPE_FIELDS == SPEC_ENVELOPE_FIELDS
    assert len(SPEC_ENVELOPE_FIELDS) == 28
