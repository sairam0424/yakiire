"""Step 10, unit G2: a scan can carry a tier and a baseline, and a result can carry an external
verdict (contract section 3).

`ScanOptions.tier` is `None` by default and then means no tier-dependent trust: the baseline is
ignored. With a tier the scanner passes the baseline to `suppressed_set`, so a tier that honours a
baseline (domain, external) suppresses the entries of a baseline written for the running ruleset,
a tier that does not (always-on, core) suppresses nothing, and a critical finding is never
suppressed. `ScanResult.tier` is in memory only: it is not a key of the report.
`ScanResult.external` holds the verdict of an outside scanner as a read-only mapping. It stays
out of the hash so that hashing never raises, takes part in equality and in the report bytes,
and leaves the bytes of a result without one exactly as they were (`{"skillspector": None}`).
"""

import dataclasses
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

import pytest

from tests.security.plugin_fixtures import materialize_plugin, p04
from tests.support.paths import FIXTURES
from yakiire.security.baseline import BASELINE_SCHEMA, TIERS, Baseline, Tier, parse_baseline
from yakiire.security.models import RULESET_VERSION, Finding, ScanOptions, ScanResult, Severity
from yakiire.security.scanner import PluginScanner, scan_plugin, scan_skill

F02: Final = FIXTURES / "security" / "f02-curlbash"
CRITICAL_RULE: Final = "SCAN-EXEC-001"
DOCS_RULE: Final = "SCAN-DOC-001"
HONOURING: Final[tuple[Tier, ...]] = ("domain", "external")
IGNORING: Final[tuple[Tier, ...]] = ("always-on", "core")
OTHER_RULESET: Final = "0.9.0"

VERDICT: Final[dict[str, object]] = {
    "version": "1.2.3",
    "recommendation": "CAUTION",
    "score": 12,
    "severity": "LOW",
    "exit": 0,
    "issues": [
        {"rule": "R-1", "severity": "low", "file": "a.md", "line": 1, "message": "a note"},
    ],
}


def finding_of(result: ScanResult, rule_id: str) -> Finding:
    (found,) = [each for each in result.findings if each.rule_id == rule_id]
    return found


def baseline_of(*held: Finding, version: str = RULESET_VERSION) -> Baseline:
    entries = [
        {
            "fingerprint": each.fingerprint,
            "rule_id": each.rule_id,
            "file": each.file,
            "reason": "reviewed by a person",
            "approved_by": "alice",
        }
        for each in held
    ]
    return parse_baseline(
        json.dumps({"schema": BASELINE_SCHEMA, "ruleset_version": version, "entries": entries})
    )


# --- the options ---------------------------------------------------------------------------------


def test_the_options_hold_no_tier_and_no_baseline_by_default() -> None:
    options = ScanOptions()
    assert options.tier is None
    assert options.baseline is None


@pytest.mark.parametrize("tier", TIERS)
def test_every_known_tier_is_accepted(tier: Tier) -> None:
    assert ScanOptions(tier=tier).tier == tier


def test_a_tier_that_is_not_known_is_refused_whatever_else_is_set() -> None:
    held = baseline_of(finding_of(scan_skill(F02), DOCS_RULE))
    with pytest.raises(ValueError, match="bogus"):
        ScanOptions(tier=cast(Tier, "bogus"))
    with pytest.raises(ValueError, match="bogus"):
        ScanOptions(tier=cast(Tier, "bogus"), baseline=held)


def test_replacing_a_limit_of_the_options_keeps_the_tier_and_checks_it_again() -> None:
    options = ScanOptions(tier="domain")
    assert dataclasses.replace(options, max_file_bytes=10).tier == "domain"
    with pytest.raises(ValueError, match="bogus"):
        dataclasses.replace(options, tier=cast(Tier, "bogus"))


def test_a_default_result_has_no_tier_and_no_external_verdict() -> None:
    result = scan_skill(F02)
    assert result.tier is None
    assert result.external is None


# --- a baseline in a scan ------------------------------------------------------------------------


def test_a_baseline_without_a_tier_is_ignored_and_the_report_is_the_default_one() -> None:
    base = scan_skill(F02)
    held = baseline_of(finding_of(base, DOCS_RULE))
    result = scan_skill(F02, ScanOptions(baseline=held))
    assert result.to_dict() == base.to_dict()
    assert result.tier is None


@pytest.mark.parametrize("tier", HONOURING)
def test_a_tier_that_honours_the_baseline_suppresses_a_finding_it_holds(tier: Tier) -> None:
    base = scan_skill(F02)
    held = finding_of(base, DOCS_RULE)
    assert held.severity is not Severity.CRITICAL
    result = scan_skill(F02, ScanOptions(tier=tier, baseline=baseline_of(held)))
    after = finding_of(result, DOCS_RULE)
    assert after.suppressed is True
    assert after.fingerprint == held.fingerprint
    assert finding_of(result, CRITICAL_RULE).suppressed is False
    assert result.risk.score < base.risk.score
    assert result.to_dict()["suppressed_count"] == 1
    assert result.tier == tier


@pytest.mark.parametrize("tier", IGNORING)
def test_a_tier_that_does_not_honour_the_baseline_suppresses_nothing(tier: Tier) -> None:
    base = scan_skill(F02)
    held = baseline_of(finding_of(base, DOCS_RULE))
    result = scan_skill(F02, ScanOptions(tier=tier, baseline=held))
    assert result.to_dict() == base.to_dict()
    assert result.tier == tier


@pytest.mark.parametrize("tier", TIERS)
def test_a_critical_finding_is_never_suppressed_even_when_the_baseline_holds_it(
    tier: Tier,
) -> None:
    base = scan_skill(F02)
    critical = finding_of(base, CRITICAL_RULE)
    assert critical.severity is Severity.CRITICAL
    result = scan_skill(F02, ScanOptions(tier=tier, baseline=baseline_of(critical)))
    assert finding_of(result, CRITICAL_RULE).suppressed is False
    assert result.risk.score == base.risk.score


@pytest.mark.parametrize("tier", HONOURING)
def test_a_baseline_of_another_ruleset_suppresses_nothing(tier: Tier) -> None:
    base = scan_skill(F02)
    held = baseline_of(finding_of(base, DOCS_RULE), version=OTHER_RULESET)
    result = scan_skill(F02, ScanOptions(tier=tier, baseline=held))
    assert result.to_dict() == base.to_dict()


@pytest.mark.parametrize("tier", TIERS)
def test_a_tier_without_a_baseline_changes_nothing_but_the_tier_of_the_result(tier: Tier) -> None:
    base = scan_skill(F02)
    result = scan_skill(F02, ScanOptions(tier=tier))
    assert result.to_dict() == base.to_dict()
    assert result.tier == tier


def test_the_tier_is_not_a_key_of_the_report_and_not_part_of_its_hash() -> None:
    base = scan_skill(F02)
    tiered = dataclasses.replace(base, tier="domain")
    assert tiered.tier == "domain"
    assert "tier" not in tiered.to_dict()
    assert tiered.to_dict() == base.to_dict()
    assert tiered.report_sha256 == base.report_sha256


# --- a baseline in a plugin scan -----------------------------------------------------------------


def skill_with(result_skills: tuple[ScanResult, ...], rule_id: str) -> ScanResult:
    (skill,) = [
        each for each in result_skills if any(item.rule_id == rule_id for item in each.findings)
    ]
    return skill


def test_a_plugin_scan_applies_the_baseline_to_the_skills_it_holds(tmp_path: Path) -> None:
    root = materialize_plugin(p04(), tmp_path)
    base = scan_plugin(root)
    bad = skill_with(base.skills, DOCS_RULE)
    held = baseline_of(finding_of(bad, DOCS_RULE))
    result = scan_plugin(root, ScanOptions(tier="domain", baseline=held))
    shown = skill_with(result.skills, DOCS_RULE)
    assert finding_of(shown, DOCS_RULE).suppressed is True
    assert finding_of(shown, CRITICAL_RULE).suppressed is False
    assert shown.risk.score < bad.risk.score
    assert {each.tier for each in result.skills} == {"domain"}
    assert result.plugin.tier == "domain"


def test_a_plugin_scan_at_a_tier_that_ignores_the_baseline_suppresses_nothing(
    tmp_path: Path,
) -> None:
    root = materialize_plugin(p04(), tmp_path)
    base = scan_plugin(root)
    held = baseline_of(finding_of(skill_with(base.skills, DOCS_RULE), DOCS_RULE))
    result = scan_plugin(root, ScanOptions(tier="core", baseline=held))
    assert result.to_dict() == base.to_dict()


def test_the_plugin_scanner_carries_the_tier_and_the_baseline_of_its_options(
    tmp_path: Path,
) -> None:
    root = materialize_plugin(p04(), tmp_path)
    base = scan_plugin(root)
    held = baseline_of(finding_of(skill_with(base.skills, DOCS_RULE), DOCS_RULE))
    options = ScanOptions(tier="external", baseline=held)
    assert PluginScanner(options).scan(root) == scan_plugin(root, options)


# --- an external verdict on a result -------------------------------------------------------------


def with_verdict(result: ScanResult, verdict: dict[str, object] | None) -> ScanResult:
    shown = None if verdict is None else MappingProxyType(verdict)
    return dataclasses.replace(result, external=shown)


def test_a_result_with_an_external_verdict_can_be_hashed() -> None:
    base = scan_skill(F02)
    held = with_verdict(base, VERDICT)
    assert isinstance(hash(held), int)
    assert hash(held) == hash(base)


def test_equality_compares_the_external_verdict() -> None:
    base = scan_skill(F02)
    held = with_verdict(base, VERDICT)
    assert held == with_verdict(base, dict(VERDICT))
    assert held != base
    assert held != with_verdict(base, {**VERDICT, "score": 13})


def test_the_report_of_a_result_without_a_verdict_keeps_the_null_slot() -> None:
    assert scan_skill(F02).to_dict()["external"] == {"skillspector": None}
    assert with_verdict(scan_skill(F02), None).to_dict()["external"] == {"skillspector": None}


def test_the_report_of_a_result_with_a_verdict_holds_it_as_plain_data() -> None:
    base = scan_skill(F02)
    shown = cast(dict[str, Any], with_verdict(base, VERDICT).to_dict()["external"])
    assert shown == {"skillspector": VERDICT}
    assert type(shown) is dict
    assert type(shown["skillspector"]) is dict
    assert type(shown["skillspector"]["issues"]) is list
    assert type(shown["skillspector"]["issues"][0]) is dict


def test_a_verdict_built_of_tuples_and_read_only_mappings_is_reported_as_lists_and_dicts() -> None:
    issues = cast(list[dict[str, object]], VERDICT["issues"])
    issue = MappingProxyType(issues[0])
    nested: dict[str, object] = {**VERDICT, "issues": (issue,)}
    shown = cast(dict[str, Any], with_verdict(scan_skill(F02), nested).to_dict()["external"])
    assert shown == {"skillspector": VERDICT}
    assert type(shown["skillspector"]["issues"]) is list
    assert type(shown["skillspector"]["issues"][0]) is dict


def test_a_report_with_a_verdict_is_json_and_its_hash_changes_with_the_verdict() -> None:
    base = scan_skill(F02)
    held = with_verdict(base, VERDICT)
    assert json.loads(json.dumps(held.to_dict()))["external"] == {"skillspector": VERDICT}
    assert held.report_sha256 != base.report_sha256
    assert held.report_sha256 == with_verdict(base, dict(VERDICT)).report_sha256
    assert held.report_sha256 != with_verdict(base, {**VERDICT, "score": 13}).report_sha256
    assert held.to_dict()["report_sha256"] == held.report_sha256


def test_changing_the_report_does_not_change_the_verdict_it_was_built_from() -> None:
    held = with_verdict(scan_skill(F02), VERDICT)
    shown = cast(dict[str, Any], held.to_dict()["external"])
    shown["skillspector"]["issues"].clear()
    assert held.external is not None
    assert len(cast(list[object], held.external["issues"])) == 1
    assert held.to_dict()["external"] == {"skillspector": VERDICT}
