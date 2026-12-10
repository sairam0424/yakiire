"""SK-PORT-001: every frontmatter key is accepted by every target of the run (S01 5.4, oracle 9).

A key that a target does not read is dropped there, and claude.ai refuses an upload that has one.
Each target has its own set of keys (`TARGET_FIELDS`): the 20 fields of Claude Code, the six keys of
the spec for Agent Skills, claude.ai and Codex, name and description for Gemini, and a few more for
Cursor and OpenCode. The rule gives one finding for each key that at least one selected target does
not accept, at the key, naming the targets that refuse it in the order of the run. The finding is a
warning, and an error when the target that refuses the key is claude.ai.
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
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.portability import RULES, port_001
from yakiire.core.skillfmt.constants import CLAUDE_CODE_FIELDS, SPEC_FIELDS, TARGETS, Target

HINT = "remove the key, or move it under metadata"
FM = "name: demo\ndescription: Use when the user asks for a demo."


def _lint(extra: str, *targets: Target) -> SkillResult:
    chosen = targets or ("claude-code", "agent-skills")
    return lint_text(skill_text(f"{FM}\n{extra}"), "SK-PORT-001", targets=chosen)


def _keys(result: SkillResult) -> list[tuple[object, tuple[object, ...]]]:
    found: list[tuple[object, tuple[object, ...]]] = []
    for item in result.findings:
        targets = item.data["targets"]
        assert isinstance(targets, tuple)
        found.append((item.data["key"], targets))
    return found


def test_the_rule_is_the_one_of_the_catalog_and_needs_the_frontmatter() -> None:
    (rule,) = [item for item in RULES if item.spec.id == "SK-PORT-001"]
    assert (rule.needs, rule.check) == ("fm", port_001)
    assert rule.spec.severity_by_target == {"claude-ai": "error"}


def test_oracle_9_a_key_that_only_claude_code_reads_is_an_error_for_claude_ai() -> None:
    result = _lint('argument-hint: "[file]"', "claude-ai")
    (item,) = result.findings
    assert shape(item) == (
        "SK-PORT-001",
        "error",
        'the key "argument-hint" is not accepted by claude-ai',
        4,
        1,
        HINT,
        {"reason": "key_not_allowed", "key": "argument-hint", "targets": ("claude-ai",)},
    )
    assert (item.blocking, result.summary.gate) == (True, "fail")


def test_oracle_9_the_same_key_with_the_default_targets_is_a_warning_that_never_blocks() -> None:
    for tier in ("domain", "core", "always-on"):
        result = lint_text(skill_text(f'{FM}\nargument-hint: "[file]"'), "SK-PORT-001", tier=tier)
        (item,) = result.findings
        assert (item.severity, item.blocking, result.summary.gate) == ("warn", False, "pass")
        assert item.message == 'the key "argument-hint" is not accepted by agent-skills'
        assert dict(item.data)["targets"] == ("agent-skills",)


def test_the_keys_of_the_spec_pass_every_default_target() -> None:
    extra = 'license: MIT\nallowed-tools: Read\nmetadata:\n  a: "1"\ncompatibility: Python'
    assert _lint(extra).findings == ()


def test_a_key_of_nobody_is_refused_by_every_target_of_the_run() -> None:
    result = _lint("favorite-colour: blue")
    assert _keys(result) == [("favorite-colour", ("claude-code", "agent-skills"))]
    assert result.findings[0].message == (
        'the key "favorite-colour" is not accepted by claude-code, agent-skills'
    )


@pytest.mark.parametrize("key", sorted(CLAUDE_CODE_FIELDS))
def test_every_field_of_claude_code_passes_the_claude_code_target(key: str) -> None:
    facts = facts_with_frontmatter({"name": "demo", "description": "d", key: "x"})
    assert list(port_001(facts, context(targets=("claude-code",)))) == []


@pytest.mark.parametrize("key", sorted(CLAUDE_CODE_FIELDS - SPEC_FIELDS))
@pytest.mark.parametrize("target", ["agent-skills", "claude-ai", "codex"])
def test_a_field_beyond_the_spec_is_refused_by_the_targets_that_read_the_spec_only(
    key: str, target: Target
) -> None:
    facts = facts_with_frontmatter({"name": "demo", "description": "d", key: "x"})
    (item,) = port_001(facts, context(targets=(target,)))
    assert dict(item.data)["targets"] == (target,)
    assert item.severity == ("error" if target == "claude-ai" else "warn")


def test_gemini_reads_only_the_name_and_the_description() -> None:
    result = _lint('license: MIT\nmetadata:\n  a: "1"', "gemini")
    assert _keys(result) == [("license", ("gemini",)), ("metadata", ("gemini",))]
    assert {item.severity for item in result.findings} == {"warn"}


@pytest.mark.parametrize("key", ["paths", "disable-model-invocation", "icon", "color"])
def test_cursor_reads_four_keys_beyond_the_spec(key: str) -> None:
    assert _lint(f"{key}: x", "cursor").findings == ()


@pytest.mark.parametrize("key", ["paths", "icon", "color", "model"])
def test_opencode_does_not_read_the_keys_cursor_adds_but_one(key: str) -> None:
    assert _keys(_lint(f"{key}: x", "opencode")) == [(key, ("opencode",))]


def test_opencode_reads_disable_model_invocation() -> None:
    assert _lint("disable-model-invocation: true", "opencode").findings == ()


def test_a_key_that_no_target_of_the_run_fails_hard_on_is_a_warning() -> None:
    result = _lint("license: MIT", "claude-code", "gemini")
    (item,) = result.findings
    assert (item.severity, dict(item.data)["targets"]) == ("warn", ("gemini",))


def test_the_severity_is_the_highest_of_the_selected_targets_even_for_a_key_claude_ai_reads() -> (
    None
):
    result = _lint("license: MIT", "claude-ai", "gemini")
    (item,) = result.findings
    assert (item.severity, dict(item.data)["targets"]) == ("error", ("gemini",))
    assert item.blocking is True


def test_a_key_refused_by_claude_ai_among_other_targets_is_an_error() -> None:
    result = _lint("favorite: x", "gemini", "claude-ai", "claude-code")
    (item,) = result.findings
    assert item.severity == "error"
    assert dict(item.data)["targets"] == ("gemini", "claude-ai", "claude-code")


def test_the_targets_are_named_in_the_order_of_the_run_and_once_each() -> None:
    result = _lint("zzz: x", "opencode", "codex", "opencode", "cursor")
    assert dict(result.findings[0].data)["targets"] == ("opencode", "codex", "cursor")


def test_every_target_that_reads_the_key_leaves_it_out_of_the_finding() -> None:
    result = _lint("paths: x", "claude-code", "cursor", "agent-skills", "codex")
    assert _keys(result) == [("paths", ("agent-skills", "codex"))]


def test_every_key_gets_its_own_finding_at_its_own_line() -> None:
    result = _lint("aaa: 1\nargument-hint: x\nzzz: 2")
    assert [(item.line, dict(item.data)["key"]) for item in result.findings] == [
        (4, "aaa"),
        (5, "argument-hint"),
        (6, "zzz"),
    ]
    assert {item.col for item in result.findings} == {1}


def test_a_key_that_is_a_target_field_name_in_another_case_is_not_the_field() -> None:
    assert _keys(_lint("Name: x")) == [("Name", ("claude-code", "agent-skills"))]


def test_the_name_and_the_description_pass_every_target() -> None:
    for target in TARGETS:
        assert _lint("", target).findings == ()


def test_a_skill_with_no_frontmatter_gives_no_verdict() -> None:
    result = lint_text("no frontmatter at all\n", "SK-PORT-001")
    assert check_of(result, "SK-PORT-001").status == "skipped"
    assert result.internal_errors == ()


def test_a_key_can_be_suppressed_only_by_a_comment_in_the_body() -> None:
    body = '\n<!-- yakiire:ignore SK-PORT-001 reason="a Claude Code only skill" -->\n'
    text = skill_text(f'{FM}\nargument-hint: "[file]"', body)
    result = lint_text(text, "SK-PORT-001")
    assert [item.suppressed for item in result.findings] == [True]
    assert check_of(result, "SK-PORT-001").status == "pass"
