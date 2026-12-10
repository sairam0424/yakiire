"""The JSON of a lint run: `yakiire.lint-report/1`, the rules and the stages (S01 4.2).

`report_to_dict` is the report with its key order, `report_to_json` is that text with an indent of
two and the default `ensure_ascii`, so a name with a terminal control code or a right-to-left
override reaches the output as a `\\uXXXX` escape and never raw. `checks` lists only the rules
that failed, did not apply or were skipped, and `finding_count` counts the findings that are not
suppressed. `rules_to_json` is the catalog as an array, `stages_to_json` the stage reports of the
skills found under some paths.
"""

import json
from typing import Final

from tests.core.lint.helpers import finding, spec
from tests.core.lint.jsonview import arr, obj, objs, parse, skills_of
from tests.core.lint.store_helpers import (
    SHA_A,
    lint_report,
    rule_finding,
    skill_result,
    stage_report,
)
from yakiire.core.lint.catalog import CATALOG
from yakiire.core.lint.models import RuleOutcome, SkillResult, Status
from yakiire.core.lint.report import (
    STAGES_SCHEMA,
    StageEntry,
    report_to_dict,
    report_to_json,
    rules_to_json,
    stages_to_json,
)

REPORT_KEYS: Final = [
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
RESULT_KEYS: Final = [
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
RULE_KEYS: Final = [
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
HOSTILE: Final = "café \x1b[2J ‮ ​ end"


def _with_outcomes(result: SkillResult, *outcomes: RuleOutcome) -> SkillResult:
    return SkillResult(
        path=result.path,
        scope=result.scope,
        name=result.name,
        skill_sha256=result.skill_sha256,
        aliases=result.aliases,
        stages=result.stages,
        outcomes=outcomes,
        findings=result.findings,
        summary=result.summary,
    )


# --- the report --------------------------------------------------------------------------------


def test_the_report_has_the_keys_of_the_spec_in_its_order() -> None:
    body = report_to_dict(lint_report(skill_result()))
    assert list(body) == REPORT_KEYS
    assert list(obj(body["totals"])) == ["skills", "gate_failed", "errors", "warnings", "infos"]


def test_a_result_has_the_keys_of_the_spec_in_its_order() -> None:
    body = report_to_dict(lint_report(skill_result(stages=stage_report())))
    assert list(skills_of(body)[0]) == RESULT_KEYS


def test_the_report_is_the_report_of_the_model() -> None:
    report = lint_report(skill_result(findings=[rule_finding()]), coverage="complete")
    assert report_to_dict(report) == report.to_dict()
    assert report_to_dict(report)["schema"] == "yakiire.lint-report/1"
    assert report_to_dict(report)["claude_version"] == "2.1.337"


def test_the_json_is_the_dict_written_with_an_indent_of_two() -> None:
    report = lint_report(skill_result(findings=[rule_finding()]))
    text = report_to_json(report)
    assert text == json.dumps(report_to_dict(report), indent=2)
    assert text.startswith('{\n  "schema": "yakiire.lint-report/1",\n  "ruleset_version": "1.0.0",')
    assert not text.endswith("\n")
    assert parse(text) == json.loads(json.dumps(report_to_dict(report)))


def test_the_json_keeps_the_key_order_after_a_round_trip() -> None:
    body = parse(report_to_json(lint_report(skill_result(stages=stage_report()))))
    assert list(body) == REPORT_KEYS
    assert list(skills_of(body)[0]) == RESULT_KEYS


def test_the_json_is_ascii_so_no_control_code_or_override_reaches_the_output() -> None:
    report = lint_report(
        skill_result(path=HOSTILE, name=HOSTILE, findings=[rule_finding(message=HOSTILE)])
    )
    text = report_to_json(report)
    assert text.isascii()
    assert "\\u001b[2J" in text and "\\u202e" in text and "\\u200b" in text
    assert "caf\\u00e9" in text
    assert skills_of(parse(text))[0]["name"] == HOSTILE


def test_no_findings_and_no_skills_still_give_the_whole_document() -> None:
    body = parse(report_to_json(lint_report(coverage="complete", claude_version=None)))
    assert body["skills"] == [] and body["internal_errors"] == []
    assert body["claude_version"] is None
    assert body["totals"] == {"skills": 0, "gate_failed": 0, "errors": 0, "warnings": 0, "infos": 0}


# --- the checks ---------------------------------------------------------------------------------


def test_checks_list_only_what_failed_did_not_apply_or_was_skipped() -> None:
    statuses: list[Status] = ["pass", "fail", "n/a", "skipped"]
    outcomes = tuple(
        RuleOutcome(spec(f"SK-TST-00{index}"), status, ())
        for index, status in enumerate(statuses, start=1)
    )
    result = _with_outcomes(skill_result(), *outcomes)
    checks = objs(skills_of(report_to_dict(lint_report(result)))[0]["checks"])
    assert [item["rule_id"] for item in checks] == ["SK-TST-002", "SK-TST-003", "SK-TST-004"]
    assert [item["status"] for item in checks] == ["fail", "n/a", "skipped"]


def test_a_finding_count_counts_the_findings_that_are_not_suppressed() -> None:
    live = finding("SK-TST-001")
    muted = rule_finding("SK-TST-001", suppressed=True)
    outcome = RuleOutcome(spec("SK-TST-001"), "fail", (live, muted, muted))
    assert outcome.to_dict() == {"rule_id": "SK-TST-001", "status": "fail", "finding_count": 1}
    result = _with_outcomes(skill_result(), outcome)
    checks = skills_of(report_to_dict(lint_report(result)))[0]["checks"]
    assert checks == [{"rule_id": "SK-TST-001", "status": "fail", "finding_count": 1}]


def test_a_finding_count_of_only_suppressed_findings_is_zero() -> None:
    muted = rule_finding("SK-TST-001", suppressed=True)
    assert RuleOutcome(spec("SK-TST-001"), "fail", (muted,)).to_dict()["finding_count"] == 0


def test_a_finding_count_of_findings_that_are_all_live_is_their_number() -> None:
    live = (finding("SK-TST-001"), finding("SK-TST-001"), finding("SK-TST-001"))
    assert RuleOutcome(spec("SK-TST-001"), "fail", live).to_dict()["finding_count"] == 3


def test_the_suppressed_findings_stay_in_the_findings_list() -> None:
    muted = rule_finding("SK-TST-001", suppressed=True)
    result = skill_result(findings=[muted])
    listed = objs(skills_of(report_to_dict(lint_report(result)))[0]["findings"])
    assert [item["suppressed"] for item in listed] == [True]


# --- the rules and the stages ----------------------------------------------------------------


def test_the_rules_are_an_array_of_the_catalog_in_the_given_order() -> None:
    body = objs(json.loads(rules_to_json(CATALOG)))
    assert [row["id"] for row in body] == [item.id for item in CATALOG]
    assert len(body) == 46
    assert all(list(row) == RULE_KEYS for row in body)


def test_the_rules_array_is_written_with_an_indent_of_two() -> None:
    text = rules_to_json(CATALOG[:2])
    assert text == json.dumps([item.to_dict() for item in CATALOG[:2]], indent=2)
    assert text.startswith('[\n  {\n    "id": ')


def test_an_empty_list_of_rules_is_an_empty_array() -> None:
    assert rules_to_json(()) == "[]"


def test_the_stages_document_has_a_schema_and_one_entry_per_skill() -> None:
    items = (
        StageEntry("skills/a", "a", stage_report()),
        StageEntry("skills/b", "b", stage_report(with_stage1=False, with_stage2=False)),
    )
    text = stages_to_json(items)
    body = parse(text)
    assert list(body) == ["schema", "skills"]
    assert body["schema"] == "yakiire.lint-stages/1" == STAGES_SCHEMA
    rows = skills_of(body)
    assert [list(row) for row in rows] == [["path", "name", "stages"]] * 2
    assert [row["path"] for row in rows] == ["skills/a", "skills/b"]
    assert [row["name"] for row in rows] == ["a", "b"]
    assert rows[0]["stages"] == stage_report(with_stage1=True).to_dict()
    assert obj(rows[1]["stages"])["stage1"] is None
    assert obj(rows[1]["stages"])["stage2"] is None
    assert text == json.dumps(body, indent=2)


def test_the_stages_of_no_skill_are_an_empty_list() -> None:
    assert parse(stages_to_json(())) == {"schema": "yakiire.lint-stages/1", "skills": []}


def test_the_stages_json_is_ascii() -> None:
    text = stages_to_json((StageEntry("a\x1b[2J", "café‮", stage_report()),))
    assert text.isascii()
    assert "\\u001b[2J" in text and "caf\\u00e9\\u202e" in text


def test_the_report_carries_the_hash_of_a_skill_as_it_is() -> None:
    body = report_to_dict(lint_report(skill_result()))
    assert skills_of(body)[0]["skill_sha256"] == SHA_A
    assert arr(body["skills"])
