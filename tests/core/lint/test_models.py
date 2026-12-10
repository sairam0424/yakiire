"""The values of the lint engine: findings, rule specs, rules, results, the report and the context.

They are frozen, slotted dataclasses; the ones that hold a mapping compare by identity and freeze
what they are given. Each knows its own JSON shape (the report of S01 4.2, with its key order), and
the internal fields (the suppression span, the notes) are never serialised.
"""

import dataclasses
import json
from collections.abc import Iterable
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

import pytest

from tests.core.lint.helpers import emits, finding, plugin_rule, rule, spec
from yakiire.core.clock import SystemClock
from yakiire.core.lint import models
from yakiire.core.lint.models import (
    Finding,
    InternalError,
    LintContext,
    LintReport,
    PluginFacts,
    PluginRule,
    Rule,
    RuleOutcome,
    RuleSpec,
    SkillFacts,
    SkillResult,
    Summary,
    thaw,
)
from yakiire.core.redact import redact_text
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    RULESET_VERSION,
    SEVERITIES,
    TARGETS,
    TIERS,
)
from yakiire.core.skillfmt.errors import UsageError


def _fail_to_assign(target: object, names: tuple[str, ...]) -> None:
    for name in names:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(target, name, None)


def _summary(**changes: Any) -> Summary:
    base = Summary(
        errors=1,
        warnings=2,
        infos=3,
        blocking=1,
        suppressed=4,
        gate="fail",
        rules_applicable=5,
        rules_passed=3,
        nonblocking_applicable=2,
        nonblocking_passed=1,
        nonblocking_pass_ratio=0.5,
    )
    return dataclasses.replace(base, **changes)


def _result(**changes: Any) -> SkillResult:
    one = spec("SK-TST-001", "warn")
    two = spec("SK-TST-002", "warn")
    outcomes = (
        RuleOutcome(one, "fail", (finding("SK-TST-001"),)),
        RuleOutcome(two, "pass", ()),
        RuleOutcome(spec("SK-TST-003"), "n/a", ()),
        RuleOutcome(spec("SK-TST-004"), "skipped", ()),
    )
    base = SkillResult(
        path="skills/demo",
        scope="skill",
        name="demo",
        skill_sha256="a" * 64,
        aliases=("skills/alias",),
        stages=None,
        outcomes=outcomes,
        findings=(finding("SK-TST-001"),),
        summary=_summary(),
    )
    return dataclasses.replace(base, **changes)


# --- the finding -------------------------------------------------------------------------------


def test_a_finding_has_the_defaults_of_a_fresh_rule_result() -> None:
    made = Finding("SK-TST-001", "warn", "text", "SKILL.md", 3, 4)
    assert (made.hint, made.blocking, made.suppressed, made.source, made.span) == (
        None,
        False,
        False,
        "yakiire",
        None,
    )
    assert dict(made.data) == {}


@pytest.mark.parametrize("line, col", [(0, 1), (1, 0), (-1, 1), (1, -3)])
def test_a_finding_position_starts_at_one(line: int, col: int) -> None:
    with pytest.raises(ValueError, match="1-based"):
        Finding("SK-TST-001", "warn", "text", "SKILL.md", line, col)


@pytest.mark.parametrize("span", [(0, 3), (5, 4), (-1, 2)])
def test_a_finding_span_is_a_forward_range_of_lines(span: tuple[int, int]) -> None:
    with pytest.raises(ValueError, match="span"):
        Finding("SK-TST-001", "warn", "text", "SKILL.md", 1, 1, span=span)


def test_a_finding_refuses_a_severity_it_does_not_know() -> None:
    with pytest.raises(ValueError, match="severity"):
        Finding("SK-TST-001", cast(Any, "fatal"), "text", "SKILL.md", 1, 1)
    for known in ("error", "warn", "info"):
        assert Finding("SK-TST-001", cast(Any, known), "text", "SKILL.md", 1, 1).severity == known


def test_a_refused_finding_says_what_is_wrong_with_it() -> None:
    with pytest.raises(ValueError) as position:
        Finding("SK-TST-001", "warn", "text", "SKILL.md", 0, 4)
    assert str(position.value) == "line and col are 1-based, got 0:4"
    with pytest.raises(ValueError) as severity:
        Finding("SK-TST-001", cast(Any, "fatal"), "text", "SKILL.md", 1, 1)
    assert str(severity.value) == f"severity must be one of {SEVERITIES}, got 'fatal'"
    with pytest.raises(ValueError) as span:
        Finding("SK-TST-001", "warn", "text", "SKILL.md", 1, 1, span=(5, 4))
    assert str(span.value) == "span must be a forward range of lines, got (5, 4)"


def test_a_finding_span_of_one_line_is_accepted() -> None:
    assert Finding("SK-TST-001", "warn", "t", "SKILL.md", 1, 1, span=(4, 4)).span == (4, 4)


@pytest.mark.parametrize("span", [(1, 1), (1, 6)])
def test_a_finding_span_may_start_at_the_first_line(span: tuple[int, int]) -> None:
    assert Finding("SK-TST-001", "warn", "t", "SKILL.md", 1, 1, span=span).span == span


def test_a_finding_is_frozen_slotted_and_compared_by_identity() -> None:
    made = finding("SK-TST-001")
    _fail_to_assign(made, ("line", "blocking", "data"))
    assert not hasattr(made, "__dict__")
    assert made != finding("SK-TST-001")


def test_a_finding_freezes_the_data_it_is_given() -> None:
    source: dict[str, object] = {"reason": "x", "found": [1, 2], "nested": {"k": [3]}}
    made = Finding("SK-TST-001", "warn", "t", "SKILL.md", 1, 1, data=source)
    source["reason"] = "changed"
    source["found"] = []
    assert isinstance(made.data, MappingProxyType)
    assert made.data["reason"] == "x"
    assert made.data["found"] == (1, 2)
    nested = made.data["nested"]
    assert isinstance(nested, MappingProxyType)
    assert nested["k"] == (3,)


def test_a_finding_serialises_in_the_key_order_of_the_report_without_its_span() -> None:
    made = Finding(
        "SK-WF-001",
        "warn",
        "step 1: no soft-verify cue",
        "skills/x/SKILL.md",
        8,
        1,
        hint="say what to check",
        data={"step": 1, "reason": "no_verify_cue"},
        blocking=True,
        suppressed=False,
        span=(8, 9),
    )
    as_dict = made.to_dict()
    assert list(as_dict) == [
        "rule_id",
        "severity",
        "blocking",
        "suppressed",
        "source",
        "file",
        "line",
        "col",
        "message",
        "hint",
        "data",
    ]
    assert as_dict == {
        "rule_id": "SK-WF-001",
        "severity": "warn",
        "blocking": True,
        "suppressed": False,
        "source": models.DEFAULT_SOURCE,
        "file": "skills/x/SKILL.md",
        "line": 8,
        "col": 1,
        "message": "step 1: no soft-verify cue",
        "hint": "say what to check",
        "data": {"step": 1, "reason": "no_verify_cue"},
    }
    assert models.DEFAULT_SOURCE == "yakiire"
    assert json.dumps(as_dict)


def test_the_data_of_a_finding_comes_back_as_plain_json_values() -> None:
    made = Finding(
        "SK-TST-001",
        "warn",
        "t",
        "SKILL.md",
        1,
        1,
        data={"list": [1, [2, 3]], "map": {"a": ("x", "y")}},
    )
    out = made.to_dict()["data"]
    assert out == {"list": [1, [2, 3]], "map": {"a": ["x", "y"]}}
    assert type(out) is dict
    assert type(out["list"]) is list
    assert type(out["map"]["a"]) is list


@pytest.mark.parametrize(
    "value, expected",
    [
        (MappingProxyType({"a": (1, 2)}), {"a": [1, 2]}),
        ((1, (2,)), [1, [2]]),
        (frozenset({3, 1, 2}), [1, 2, 3]),
        (frozenset({"b", "a"}), ["a", "b"]),
        (frozenset({10, 2, 1.5}), [1.5, 2, 10]),
        (frozenset({1, "a"}), ["a", 1]),
        ("text", "text"),
        (7, 7),
        (None, None),
    ],
)
def test_thaw_turns_frozen_values_into_json_values(value: object, expected: object) -> None:
    assert thaw(value) == expected


def test_thaw_lists_a_set_of_mixed_values_in_the_order_of_their_representations() -> None:
    assert thaw({2, "b", 1.5}) == ["b", 1.5, 2]


# --- the rule spec -----------------------------------------------------------------------------


def test_a_rule_spec_serialises_all_its_citations_in_the_order_given() -> None:
    made = dataclasses.replace(spec("SK-TST-001"), citations=("OWN:first", "OWN:second"))
    assert made.to_dict()["citations"] == ["OWN:first", "OWN:second"]


def test_a_rule_spec_serialises_in_the_order_lint_rules_prints_without_its_examples() -> None:
    made = spec("SK-TST-001", "warn", "core", by_target={"claude-ai": "error"})
    as_dict = made.to_dict()
    assert list(as_dict) == [
        "id",
        "title",
        "severity",
        "blocking_at",
        "tags",
        "severity_by_target",
        "scope",
        "rationale",
        "fix",
        "citations",
    ]
    assert as_dict["blocking_at"] == "core"
    assert as_dict["tags"] == ["@ours"]
    assert as_dict["severity_by_target"] == {"claude-ai": "error"}
    assert as_dict["citations"] == ["OWN:test"]
    assert type(as_dict["tags"]) is list
    assert type(as_dict["severity_by_target"]) is dict
    assert json.dumps(as_dict)


def test_a_rule_spec_freezes_its_mapping_and_compares_by_identity() -> None:
    source = {"claude-ai": "error"}
    made = RuleSpec(
        id="SK-TST-001",
        title="t",
        severity="warn",
        blocking_at=None,
        tags=("@ours",),
        severity_by_target=cast(Any, source),
        scope="skill",
        rationale="r",
        fix="f",
        citations=("OWN:x",),
        example_fail="a",
        example_pass="b",
    )
    source["codex"] = "error"
    assert dict(made.severity_by_target) == {"claude-ai": "error"}
    assert isinstance(made.severity_by_target, MappingProxyType)
    assert made != spec("SK-TST-001")
    assert not hasattr(made, "__dict__")


@pytest.mark.parametrize(
    "bad", ["SK-TST-01", "sk-tst-001", "SK-1-001", "SK-TST-0001", "TST-001", ""]
)
def test_a_rule_id_is_sk_family_and_three_digits(bad: str) -> None:
    with pytest.raises(ValueError, match="rule id"):
        spec(bad)


def test_a_rule_spec_refuses_a_severity_a_tier_or_a_scope_it_does_not_know() -> None:
    with pytest.raises(ValueError, match="severity"):
        spec("SK-TST-001", cast(Any, "fatal"))
    with pytest.raises(ValueError, match="blocking_at"):
        spec("SK-TST-001", "warn", cast(Any, "never"))
    with pytest.raises(ValueError, match="scope"):
        spec("SK-TST-001", "warn", None, scope=cast(Any, "folder"))


def test_a_by_target_severity_must_name_a_known_target_and_severity() -> None:
    with pytest.raises(ValueError, match="severity_by_target"):
        spec("SK-TST-001", by_target=cast(Any, {"nowhere": "error"}))
    with pytest.raises(ValueError, match="severity_by_target"):
        spec("SK-TST-001", by_target=cast(Any, {"claude-ai": "fatal"}))


# --- rules -------------------------------------------------------------------------------------


def _check(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    return ()


def _plugin_check(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
    return ()


def test_a_skill_rule_defaults_to_needing_nothing() -> None:
    made = Rule(spec("SK-TST-001"), _check)
    assert made.needs == "none"
    assert made.plugin_check is None


def test_a_skill_rule_names_its_input_from_the_four_the_engine_knows() -> None:
    for known in ("none", "text", "fm", "body"):
        assert Rule(spec("SK-TST-001"), _check, needs=cast(Any, known)).needs == known
    with pytest.raises(ValueError, match="needs"):
        Rule(spec("SK-TST-001"), _check, needs=cast(Any, "everything"))


def test_a_skill_rule_must_have_the_skill_or_both_scope() -> None:
    with pytest.raises(ValueError, match="scope"):
        Rule(spec("SK-TST-001", scope="plugin"), _check)


def test_a_rule_of_scope_both_must_bring_a_plugin_check_and_only_it_may() -> None:
    with pytest.raises(ValueError, match="plugin_check"):
        Rule(spec("SK-TST-001", scope="both"), _check)
    with pytest.raises(ValueError, match="plugin_check"):
        Rule(spec("SK-TST-001", scope="skill"), _check, plugin_check=_plugin_check)
    both = Rule(spec("SK-TST-001", scope="both"), _check, plugin_check=_plugin_check)
    assert both.plugin_check is _plugin_check


def test_a_plugin_rule_must_have_the_plugin_scope() -> None:
    assert PluginRule(spec("SK-TST-001", scope="plugin"), _plugin_check).check is _plugin_check
    with pytest.raises(ValueError, match="scope"):
        PluginRule(spec("SK-TST-001", scope="skill"), _plugin_check)
    with pytest.raises(ValueError, match="scope"):
        PluginRule(spec("SK-TST-001", scope="both"), _plugin_check)


def test_rules_are_frozen_and_slotted() -> None:
    made = rule("SK-TST-001")
    assert not hasattr(made, "__dict__")
    assert not hasattr(plugin_rule("SK-TST-002"), "__dict__")
    _fail_to_assign(made, ("needs", "spec", "check"))


# --- outcomes and summaries --------------------------------------------------------------------


@pytest.mark.parametrize("status", ["pass", "fail", "n/a", "skipped"])
def test_an_outcome_serialises_as_a_check_row(status: str) -> None:
    findings = (finding("SK-TST-001"), finding("SK-TST-001"))
    made = RuleOutcome(spec("SK-TST-001"), cast(Any, status), findings)
    assert made.to_dict() == {"rule_id": "SK-TST-001", "status": status, "finding_count": 2}
    assert list(made.to_dict()) == ["rule_id", "status", "finding_count"]


def test_a_summary_serialises_in_the_key_order_of_the_report() -> None:
    assert list(_summary().to_dict()) == [
        "errors",
        "warnings",
        "infos",
        "blocking",
        "suppressed",
        "gate",
        "rules_applicable",
        "rules_passed",
        "nonblocking_applicable",
        "nonblocking_passed",
        "nonblocking_pass_ratio",
    ]
    assert _summary().to_dict()["nonblocking_pass_ratio"] == 0.5


def test_a_summary_serialises_its_ratio_with_all_four_decimals() -> None:
    assert _summary(nonblocking_pass_ratio=0.6667).to_dict()["nonblocking_pass_ratio"] == 0.6667


def test_an_internal_error_serialises_as_rule_file_and_exception() -> None:
    made = InternalError("SK-TST-001", "skills/x/SKILL.md", "ValueError: boom")
    assert made.to_dict() == {
        "rule_id": "SK-TST-001",
        "file": "skills/x/SKILL.md",
        "exception": "ValueError: boom",
    }
    assert list(made.to_dict()) == ["rule_id", "file", "exception"]


# --- the result --------------------------------------------------------------------------------


def test_a_result_lists_only_the_checks_that_are_not_a_plain_pass() -> None:
    out = _result().to_dict()
    assert out["checks"] == [
        {"rule_id": "SK-TST-001", "status": "fail", "finding_count": 1},
        {"rule_id": "SK-TST-003", "status": "n/a", "finding_count": 0},
        {"rule_id": "SK-TST-004", "status": "skipped", "finding_count": 0},
    ]


def test_a_result_serialises_its_findings_in_the_order_it_holds_them() -> None:
    held = (finding("SK-TST-002", line=9), finding("SK-TST-001", line=2))
    assert _result(findings=held).to_dict()["findings"] == [item.to_dict() for item in held]


def test_a_result_serialises_in_the_key_order_of_the_report() -> None:
    out = _result().to_dict()
    assert list(out) == [
        "path",
        "scope",
        "name",
        "skill_sha256",
        "aliases",
        "stages",
        "checks",
        "findings",
        "summary",
    ]
    assert out["aliases"] == ["skills/alias"]
    assert out["stages"] is None
    assert out["path"] == "skills/demo"
    assert out["name"] == "demo"
    assert out["skill_sha256"] == "a" * 64
    assert out["findings"] == [finding("SK-TST-001").to_dict()]
    assert out["summary"] == _summary().to_dict()
    assert json.dumps(out)


def test_a_result_starts_with_no_internal_error_no_note_and_full_coverage() -> None:
    made = _result()
    assert made.internal_errors == ()
    assert made.notes == ()
    assert made.partial is False
    assert (made.long_lines, made.ignored_comments) == (0, 0)


def test_a_result_keeps_its_internal_fields_out_of_the_json() -> None:
    noisy = _result(
        internal_errors=(InternalError("SK-TST-001", "f", "e"),),
        notes=("a note",),
        partial=True,
        long_lines=3,
    )
    assert noisy.to_dict() == _result().to_dict()


def test_a_plugin_result_has_no_name_and_no_stages() -> None:
    out = _result(scope="plugin", name=None, skill_sha256=None).to_dict()
    assert (out["scope"], out["name"], out["skill_sha256"], out["stages"]) == (
        "plugin",
        None,
        None,
        None,
    )


# --- the report --------------------------------------------------------------------------------


def _report(**changes: Any) -> LintReport:
    base = LintReport(
        tier="domain",
        targets=("claude-code", "agent-skills"),
        generated_at="2026-11-26T10:00:00Z",
        coverage="complete",
        skills=(
            _result(),
            _result(
                path="skills/other",
                summary=_summary(errors=2, warnings=0, infos=1, gate="pass", blocking=0),
            ),
        ),
        internal_errors=(),
    )
    return dataclasses.replace(base, **changes)


def test_the_totals_add_up_the_results() -> None:
    totals = _report().totals
    assert (totals.skills, totals.gate_failed) == (2, 1)
    assert (totals.errors, totals.warnings, totals.infos) == (3, 2, 4)
    assert list(totals.to_dict()) == ["skills", "gate_failed", "errors", "warnings", "infos"]


def test_the_totals_of_an_empty_report_are_zero() -> None:
    totals = _report(skills=()).totals
    assert totals.to_dict() == {
        "skills": 0,
        "gate_failed": 0,
        "errors": 0,
        "warnings": 0,
        "infos": 0,
    }


def test_the_report_serialises_in_the_key_order_of_the_golden() -> None:
    out = _report().to_dict()
    assert list(out) == [
        "schema",
        "ruleset_version",
        "generated_at",
        "tier",
        "targets",
        "coverage",
        "claude_version",
        "skills",
        "totals",
        "internal_errors",
    ]
    assert out["schema"] == "yakiire.lint-report/1"
    assert out["ruleset_version"] == RULESET_VERSION
    assert out["generated_at"] == "2026-11-26T10:00:00Z"
    assert out["targets"] == ["claude-code", "agent-skills"]
    assert out["claude_version"] is None
    assert out["internal_errors"] == []
    skills = out["skills"]
    assert isinstance(skills, list)
    assert len(skills) == 2
    assert out["totals"] == _report().totals.to_dict()
    assert json.dumps(out)


def test_the_report_carries_a_claude_version_and_its_internal_errors() -> None:
    error = InternalError("SK-TST-001", "skills/demo/SKILL.md", "ValueError: boom")
    out = _report(claude_version="2.1.332", internal_errors=(error,)).to_dict()
    assert out["claude_version"] == "2.1.332"
    assert out["internal_errors"] == [error.to_dict()]


def test_the_report_keeps_its_notes_out_of_the_json() -> None:
    assert _report(notes=("careful",)).to_dict() == _report().to_dict()


# --- the context -------------------------------------------------------------------------------


def test_a_context_starts_with_the_defaults_of_the_plan() -> None:
    made = LintContext()
    assert made.tier == "domain"
    assert made.targets == ("claude-code", "agent-skills")
    assert (made.select, made.ignore, made.extra_rules, made.sinks) == ((), (), (), ())
    assert made.claude_validate is False
    assert made.claude_bin is None
    assert made.entry_cap == DISCOVERY_ENTRY_CAP == 500
    assert made.redactor is redact_text
    assert isinstance(made.clock, SystemClock)
    assert made.cwd == Path.cwd()


def test_a_context_reads_the_working_folder_when_it_is_made() -> None:
    first = LintContext(cwd=Path("/one"))
    assert first.cwd == Path("/one")
    assert LintContext().cwd == Path.cwd()


def test_a_context_is_frozen_and_slotted() -> None:
    made = LintContext()
    _fail_to_assign(made, ("tier", "cwd", "sinks"))
    assert not hasattr(made, "__dict__")


@pytest.mark.parametrize("tier", ["domain", "core", "always-on"])
def test_a_context_accepts_each_tier(tier: str) -> None:
    assert LintContext(tier=cast(Any, tier)).tier == tier


def test_a_context_refuses_an_unknown_tier() -> None:
    with pytest.raises(UsageError, match="tier"):
        LintContext(tier=cast(Any, "strict"))


def test_a_context_refuses_an_unknown_target_or_none_at_all() -> None:
    with pytest.raises(UsageError, match="target"):
        LintContext(targets=cast(Any, ("claude-code", "vim")))
    with pytest.raises(UsageError, match="target"):
        LintContext(targets=())


def test_a_refused_context_lists_what_it_would_have_taken() -> None:
    with pytest.raises(UsageError) as tier:
        LintContext(tier=cast(Any, "weekly"))
    assert str(tier.value) == f"unknown tier 'weekly'; use one of {', '.join(TIERS)}"
    with pytest.raises(UsageError) as targets:
        LintContext(targets=())
    assert str(targets.value) == f"targets must be one or more of {', '.join(TARGETS)}"


def test_a_context_refuses_a_negative_discovery_cap() -> None:
    with pytest.raises(UsageError, match="entry_cap"):
        LintContext(entry_cap=-1)
    assert LintContext(entry_cap=0).entry_cap == 0


def test_the_report_schema_is_named_once() -> None:
    assert models.REPORT_SCHEMA == "yakiire.lint-report/1"


def test_an_emitting_check_returns_a_copy_of_its_findings() -> None:
    items = [finding("SK-TST-001")]
    check = emits(items)
    items.clear()
    assert len(tuple(check(cast(Any, None), cast(Any, None)))) == 1
