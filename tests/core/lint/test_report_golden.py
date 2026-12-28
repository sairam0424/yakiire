"""The report of a real run against the goldens of S01 4.2 and 6.

`plug-skill` at tier domain is the JSON of the spec, field for field and in the key order of the
spec, except `message`: the spec does not make the wording of a message part of the contract, so
each message is blanked on both sides before the comparison. The clock stands still at
2026-11-26T10:00:00Z and the working folder of the run is the repository root, so the shown path
is `tests/fixtures/skills/plug-skill`. `checking-api-health` at tier always-on passes every rule
(44 of 44, ratio 1.0, no finding) with the stage numbers derived from its bytes.

These pin behaviour the engine already had: they were not red before the report module existed.
"""

import copy
import json
from typing import Final

from tests.core.lint.jsonview import obj, objs, parse, skills_of
from tests.core.tree_hash_goldens_v2 import CHECKING_API_HEALTH_HASH, PLUG_SKILL_HASH
from tests.support.paths import REPO_ROOT
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext, LintReport
from yakiire.core.lint.report import report_to_dict, report_to_json
from yakiire.core.skillfmt.constants import Tier

FROZEN: Final = "2026-11-26T10:00:00Z"
PLUG_SHOWN: Final = "tests/fixtures/skills/plug-skill"
CHECKING_SHOWN: Final = "tests/fixtures/skills/checking-api-health"

PLUG_SKILL_GOLDEN: Final[dict[str, object]] = {
    "schema": "yakiire.lint-report/1",
    "ruleset_version": "1.0.0",
    "generated_at": FROZEN,
    "tier": "domain",
    "targets": ["claude-code", "agent-skills"],
    "coverage": "complete",
    "claude_version": None,
    "skills": [
        {
            "path": PLUG_SHOWN,
            "scope": "skill",
            "name": "plug-skill",
            "skill_sha256": PLUG_SKILL_HASH,
            "aliases": [],
            "stages": {
                "stage1": {
                    "name_chars": 10,
                    "description_chars": 119,
                    "when_to_use_chars": 0,
                    "listing_text_bytes": 131,
                    "tokens": 33,
                    "effective_tokens": 33,
                    "target_tokens": 100,
                    "claude_code_truncated": False,
                },
                "stage2": {
                    "file_lines": 8,
                    "body_lines": 4,
                    "body_bytes": 106,
                    "body_tokens": 27,
                    "max_lines_exclusive": 500,
                    "max_tokens": 5000,
                },
                "stage3": {"files": [], "total_bytes": 0},
            },
            "checks": [
                {"rule_id": "SK-WF-001", "status": "fail", "finding_count": 1},
                {"rule_id": "SK-WF-002", "status": "fail", "finding_count": 1},
                {"rule_id": "SK-WF-003", "status": "fail", "finding_count": 1},
            ],
            "findings": [
                {
                    "rule_id": "SK-WF-003",
                    "severity": "warn",
                    "blocking": False,
                    "suppressed": False,
                    "source": "yakiire",
                    "file": f"{PLUG_SHOWN}/SKILL.md",
                    "line": 1,
                    "col": 1,
                    "message": "",
                    "hint": None,
                    "data": {"reason": "no_error_recovery_section"},
                },
                {
                    "rule_id": "SK-WF-001",
                    "severity": "warn",
                    "blocking": False,
                    "suppressed": False,
                    "source": "yakiire",
                    "file": f"{PLUG_SHOWN}/SKILL.md",
                    "line": 8,
                    "col": 1,
                    "message": "",
                    "hint": None,
                    "data": {"step": 1, "reason": "no_verify_cue"},
                },
                {
                    "rule_id": "SK-WF-002",
                    "severity": "warn",
                    "blocking": False,
                    "suppressed": False,
                    "source": "yakiire",
                    "file": f"{PLUG_SHOWN}/SKILL.md",
                    "line": 8,
                    "col": 1,
                    "message": "",
                    "hint": None,
                    "data": {"step": 1, "reason": "no_command"},
                },
            ],
            "summary": {
                "errors": 0,
                "warnings": 3,
                "infos": 0,
                "blocking": 0,
                "suppressed": 0,
                "gate": "pass",
                "rules_applicable": 44,
                "rules_passed": 41,
                "nonblocking_applicable": 26,
                "nonblocking_passed": 23,
                "nonblocking_pass_ratio": 0.8846,
            },
        }
    ],
    "totals": {"skills": 1, "gate_failed": 0, "errors": 0, "warnings": 3, "infos": 0},
    "internal_errors": [],
}


def _run(shown: str, tier: Tier) -> LintReport:
    ctx = LintContext(tier=tier, clock=FixedClock(parse_utc(FROZEN)), cwd=REPO_ROOT)
    return lint_paths([REPO_ROOT / shown], ctx)


def _without_messages(body: dict[str, object]) -> dict[str, object]:
    """A copy of the report with each `message` emptied (the wording is not part of the golden)."""
    blanked = copy.deepcopy(body)
    for result in skills_of(blanked):
        for item in objs(result["findings"]):
            item["message"] = ""
    return blanked


# --- plug-skill at tier domain -----------------------------------------------------------------


def test_plug_skill_at_tier_domain_is_the_golden_of_the_spec_except_the_messages() -> None:
    report = _run(PLUG_SHOWN, "domain")
    produced = _without_messages(report_to_dict(report))
    assert produced == PLUG_SKILL_GOLDEN


def test_plug_skill_at_tier_domain_has_the_key_order_of_the_golden() -> None:
    produced = _without_messages(parse(report_to_json(_run(PLUG_SHOWN, "domain"))))
    assert json.dumps(produced, indent=2) == json.dumps(PLUG_SKILL_GOLDEN, indent=2)


def test_the_messages_of_plug_skill_are_the_ones_the_command_line_shows() -> None:
    body = report_to_dict(_run(PLUG_SHOWN, "domain"))
    found = objs(skills_of(body)[0]["findings"])
    assert [item["message"] for item in found] == [
        "no error-recovery section with a table of failures and fixes",
        "step 1: no soft-verify cue",
        "step 1: no concrete command",
    ]


def test_the_generated_time_is_the_second_the_clock_stood_at() -> None:
    assert report_to_dict(_run(PLUG_SHOWN, "domain"))["generated_at"] == FROZEN


def test_two_runs_give_the_same_text_byte_for_byte() -> None:
    first = report_to_json(_run(PLUG_SHOWN, "domain"))
    assert first == report_to_json(_run(PLUG_SHOWN, "domain"))


def test_plug_skill_at_tier_core_blocks_with_its_three_warnings() -> None:
    result = skills_of(report_to_dict(_run(PLUG_SHOWN, "core")))[0]
    summary = obj(result["summary"])
    assert summary["gate"] == "fail" and summary["blocking"] == 3
    assert summary["nonblocking_applicable"] == 14 and summary["nonblocking_pass_ratio"] == 1.0
    assert [item["blocking"] for item in objs(result["findings"])] == [True, True, True]


# --- checking-api-health at tier always-on ---------------------------------------------------


def test_checking_api_health_at_always_on_passes_all_44_rules_with_no_finding() -> None:
    body = report_to_dict(_run(CHECKING_SHOWN, "always-on"))
    assert body["tier"] == "always-on" and body["coverage"] == "complete"
    (result,) = skills_of(body)
    assert result["path"] == CHECKING_SHOWN and result["name"] == "checking-api-health"
    assert result["skill_sha256"] == CHECKING_API_HEALTH_HASH
    assert result["checks"] == [] and result["findings"] == []
    assert result["summary"] == {
        "errors": 0,
        "warnings": 0,
        "infos": 0,
        "blocking": 0,
        "suppressed": 0,
        "gate": "pass",
        "rules_applicable": 44,
        "rules_passed": 44,
        "nonblocking_applicable": 12,
        "nonblocking_passed": 12,
        "nonblocking_pass_ratio": 1.0,
    }
    assert body["totals"] == {"skills": 1, "gate_failed": 0, "errors": 0, "warnings": 0, "infos": 0}
    assert body["internal_errors"] == []


def test_checking_api_health_has_the_stage_numbers_derived_from_its_bytes() -> None:
    (result,) = skills_of(report_to_dict(_run(CHECKING_SHOWN, "always-on")))
    stages = obj(result["stages"])
    assert stages["stage1"] == {
        "name_chars": 19,
        "description_chars": 184,
        "when_to_use_chars": 0,
        "listing_text_bytes": 205,
        "tokens": 52,
        "effective_tokens": 52,
        "target_tokens": 100,
        "claude_code_truncated": False,
    }
    assert stages["stage2"] == {
        "file_lines": 42,
        "body_lines": 38,
        "body_bytes": 1019,
        "body_tokens": 255,
        "max_lines_exclusive": 500,
        "max_tokens": 5000,
    }
    stage3 = obj(stages["stage3"])
    assert stage3["total_bytes"] == 68
    assert [item["path"] for item in objs(stage3["files"])] == [
        "references/endpoints.md",
        "scripts/check_url.py",
        "scripts/report.py",
        "scripts/smoke.py",
    ]


def test_checking_api_health_passes_the_gate_at_every_tier() -> None:
    tiers: tuple[Tier, ...] = ("domain", "core", "always-on")
    for tier in tiers:
        (result,) = skills_of(report_to_dict(_run(CHECKING_SHOWN, tier)))
        assert obj(result["summary"])["gate"] == "pass" and result["findings"] == []
