"""Hand-built results for the tests of the text report.

Not a test module (pytest collects only `test_*.py`). A result is made of the values the test names
and the numbers of the F02 report for the rest, so a test says only what it changes. Nothing here
scans a folder: the text report is a function of the result it is given.
"""

from dataclasses import replace

from tests.security.score_helpers import F02_LINE, scored
from yakiire.security.models import (
    Band,
    Completeness,
    Features,
    Finding,
    PluginScanResult,
    Recommendation,
    RiskAssessment,
    RiskClass,
    ScanResult,
    ScanStatus,
    Severity,
    Surface,
    Target,
    TargetKind,
)

F02_HASH = "8250908da2550d16b0e55c6e0ee0024b21d6d2552875fcbc2b052f4348343312"


def finding(
    rule_id: str = "SCAN-EXEC-001",
    severity: Severity = Severity.CRITICAL,
    confidence: float = 0.9,
    *,
    file: str = "scripts/install.sh",
    line: int = 2,
    col: int = 1,
    points: float = 58.5,
    excerpt: str = F02_LINE,
    note: str = "",
    suppressed: bool = False,
    surface: Surface = "code",
) -> Finding:
    """A finding with the numbers of the first finding of F02 unless the test says otherwise."""
    base = scored(
        rule_id,
        severity,
        confidence,
        file=file,
        line=line,
        surface=surface,
        note=note,
        suppressed=suppressed,
    )
    return replace(base, col=col, points=points, excerpt=excerpt)


def doc_finding(note: str = "network") -> Finding:
    """The documentation finding of F02: medium, 0.5, on line 1 of SKILL.md, no excerpt."""
    return finding(
        "SCAN-DOC-001",
        Severity.MEDIUM,
        0.5,
        file="SKILL.md",
        line=1,
        points=5.0,
        excerpt="",
        note=note,
        surface="metadata",
    )


def result(
    *findings: Finding,
    kind: TargetKind = "skill",
    name: str = "demo",
    folder_hash: str | None = F02_HASH,
    hash_refusal: str | None = None,
    file_count: int = 2,
    total_bytes: int = 136,
    score: int = 63,
    band: Band = Band.HIGH,
    recommendation: Recommendation = Recommendation.DO_NOT_INSTALL,
    scan_status: ScanStatus = "fail",
    risk_class: RiskClass = "R3",
    complete: bool = True,
    reasons: tuple[str, ...] = (),
) -> ScanResult:
    """The result of a scan, with the header of the F02 report unless the test changes it."""
    return ScanResult(
        target=Target(
            kind,
            name,
            "tests/fixtures/security/f02-curlbash",
            folder_hash,
            hash_refusal,
            file_count,
            total_bytes,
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
            risk_class=risk_class,
        ),
        risk=RiskAssessment(
            score,
            band,
            recommendation,
            scan_status,
            findings[0].severity if findings else None,
        ),
        completeness=Completeness(complete, file_count, file_count, 100.0, reasons, ()),
        findings=findings,
    )


def f02_result() -> ScanResult:
    """The F02 report as a result: the two findings, in the order a scan lists them."""
    return result(finding(), doc_finding())


def plugin_result(plugin: ScanResult, *skills: ScanResult) -> PluginScanResult:
    """A plugin result whose band and completeness are the worst of its parts."""
    parts = (plugin, *skills)
    order = (Recommendation.SAFE, Recommendation.CAUTION, Recommendation.DO_NOT_INSTALL)
    worst = max((each.risk.recommendation for each in parts), key=order.index)
    return PluginScanResult(
        worst, all(each.completeness.is_complete for each in parts), plugin, tuple(skills)
    )
