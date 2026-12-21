"""What the scanner passes around: limits, severities, findings, the report object and the options.

Every model is a frozen, slotted dataclass with an explicit `to_dict` (no pydantic: decision D4),
so a result cannot change after it is built and the report is plain data. The scan-report/1
object is built by `ScanResult.to_dict`, key for key in the order of S12 4.2; `report_sha256` is
derived from the same object without that key, never stored, so it cannot disagree with it.

A rule emits `RawFinding`s, which carry the digest of the matched line; scoring turns them into
`Finding`s (adding points, the suppressed flag and the fingerprint). Both refuse an unknown rule
id, a confidence with more than two decimals and a line or column below 1: those are bugs in a
rule, and the scan wraps the error rather than report a result.

A scan can run under a tier and a baseline (`ScanOptions.tier`, `.baseline`); without a tier no
baseline counts. The tier is kept on the result in memory only (`ScanResult.tier`), never in the
report, and an outside scanner's verdict is kept in `ScanResult.external` and reported under
`external.skillspector`; with none, that key stays `null` and the report bytes do not change.

Standard library only; the default secret check imports `core.redact` on first use.
"""

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Literal

from yakiire.core.canonical_json import canonical_sha256
from yakiire.security.catalog import RuleSpec, rule_by_id

if TYPE_CHECKING:
    from yakiire.security.baseline import Baseline, Tier

RULESET_VERSION: Final = "1.0.0"
SCANNER_NAME: Final = "yakiire-scan"
SCANNER_VERSION: Final = "1.0.0"
SCANNER_MODE: Final = "static"
REPORT_SCHEMA: Final = "yakiire.security.scan-report/1"

LINE_WINDOW: Final = 20_000  # characters of a line a rule sees at once
WINDOW_OVERLAP: Final = 512  # a match shorter than this is whole in one window
MAX_DECODED_BYTES: Final = 64 * 1024
MAX_BLOB_DEPTH: Final = 2
EXCERPT_MAX: Final = 80
MAX_SKILLS_PER_DIR: Final = 500
MAX_FINDINGS: Final = 10_000

DEFAULT_TIME_BUDGET_S: Final = 60.0
DEFAULT_MAX_FILE_BYTES: Final = 8 * 1024 * 1024
DEFAULT_MAX_AST_BYTES: Final = 256 * 1024

CONFIDENCE_DECIMALS: Final = 2

type Surface = Literal["instruction", "code", "config", "metadata", "asset"]
type RiskClass = Literal["R0", "R1", "R2", "R3"]
type ScanStatus = Literal["pass", "warn", "fail"]
type TargetKind = Literal["skill", "plugin"]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_POINTS: Final = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFO: 0,
}


class Recommendation(StrEnum):
    SAFE = "SAFE"
    CAUTION = "CAUTION"
    DO_NOT_INSTALL = "DO_NOT_INSTALL"


class Band(StrEnum):
    """The score band's label in `risk_assessment.severity`."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _spec_of(rule_id: str) -> RuleSpec:
    spec = rule_by_id(rule_id)
    if spec is None:
        raise ValueError(f"unknown rule id {rule_id!r}")
    return spec


def _check_finding_fields(rule_id: str, confidence: float, line: int, col: int) -> None:
    _spec_of(rule_id)
    if not (0 < confidence <= 1) or round(confidence, CONFIDENCE_DECIMALS) != confidence:
        raise ValueError(f"confidence must be in (0, 1] with at most two decimals: {confidence!r}")
    if line < 1 or col < 1:
        raise ValueError(f"line and col start at 1, got line {line} and col {col}")


@dataclass(frozen=True, slots=True, kw_only=True)
class RawFinding:
    """What a rule reports: where, how bad, and the digest of the matched line."""

    rule_id: str
    severity: Severity
    confidence: float
    file: str
    line: int
    col: int
    surface: Surface
    executable: bool
    line_digest: str
    note: str = ""
    excerpt: str = ""

    def __post_init__(self) -> None:
        _check_finding_fields(self.rule_id, self.confidence, self.line, self.col)


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    """A finding as scored and reported: one `issues[]` entry of the scan report."""

    rule_id: str
    severity: Severity
    confidence: float
    file: str
    line: int
    col: int
    surface: Surface
    executable: bool
    note: str
    excerpt: str
    points: float
    suppressed: bool
    fingerprint: str

    def __post_init__(self) -> None:
        _check_finding_fields(self.rule_id, self.confidence, self.line, self.col)

    def to_dict(self) -> dict[str, object]:
        spec = _spec_of(self.rule_id)
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "category": spec.category,
            "ast": spec.ast,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "surface": self.surface,
            "executable": self.executable,
            "note": self.note,
            "excerpt": self.excerpt,
            "points": self.points,
            "suppressed": self.suppressed,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True, slots=True)
class Target:
    kind: TargetKind
    name: str
    path: str
    folder_hash: str | None
    hash_refusal: str | None
    file_count: int
    total_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "name": self.name,
            "path": self.path,
            "folder_hash": self.folder_hash,
            "hash_refusal": self.hash_refusal,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
        }


@dataclass(frozen=True, slots=True)
class Features:
    has_scripts: bool
    has_hooks: bool
    allowed_tools_bash: bool
    load_time_commands: int
    code_components: tuple[str, ...]
    external_urls: tuple[str, ...]
    skill_md_lines: int
    risky_keyword_count: int
    dependency_count: int
    observed: tuple[str, ...]
    risk_class: RiskClass

    def to_dict(self) -> dict[str, object]:
        return {
            "has_scripts": self.has_scripts,
            "has_hooks": self.has_hooks,
            "allowed_tools_bash": self.allowed_tools_bash,
            "load_time_commands": self.load_time_commands,
            "code_components": list(self.code_components),
            "external_urls": list(self.external_urls),
            "skill_md_lines": self.skill_md_lines,
            "risky_keyword_count": self.risky_keyword_count,
            "dependency_count": self.dependency_count,
            "observed": list(self.observed),
            "risk_class": self.risk_class,
        }


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    severity: Band
    recommendation: Recommendation
    scan_status: ScanStatus
    max_issue_severity: Severity | None

    def to_dict(self) -> dict[str, object]:
        highest = self.max_issue_severity
        return {
            "score": self.score,
            "severity": self.severity.value,
            "recommendation": self.recommendation.value,
            "scan_status": self.scan_status,
            "max_issue_severity": None if highest is None else highest.value,
        }


@dataclass(frozen=True, slots=True)
class Completeness:
    """`analysis_completeness`: whether every file was read, and why not if it was not."""

    is_complete: bool
    total_files: int
    scanned_files: int
    coverage_percent: float
    reasons: tuple[str, ...]
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        shown: dict[str, object] = {
            "is_complete": self.is_complete,
            "total_files": self.total_files,
            "scanned_files": self.scanned_files,
            "coverage_percent": self.coverage_percent,
            "reasons": list(self.reasons),
        }
        if self.notes:
            shown["notes"] = list(self.notes)
        return shown


def _plain(value: object) -> object:
    """A copy of `value` made of dicts and lists only, so a report holds no read-only mapping."""
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class ScanResult:
    """The scan-report/1 object for one skill or one plugin tree.

    `tier` is the tier the scan ran under (None: no tier-dependent trust); it is not in the report.
    `external` is the verdict of an outside scanner as a read-only mapping, or None. It is left out
    of the hash (a mapping cannot be hashed) but takes part in equality and in the report.
    """

    target: Target
    features: Features
    risk: RiskAssessment
    completeness: Completeness
    findings: tuple[Finding, ...]
    tier: "Tier | None" = None
    external: Mapping[str, object] | None = field(default=None, hash=False)

    @property
    def report_sha256(self) -> str:
        """The SHA-256 of the canonical JSON of the report without this key."""
        return canonical_sha256(self._body())

    def to_dict(self) -> dict[str, object]:
        return {**self._body(), "report_sha256": self.report_sha256}

    def _body(self) -> dict[str, object]:
        return {
            "schema": REPORT_SCHEMA,
            "scanner": {
                "name": SCANNER_NAME,
                "version": SCANNER_VERSION,
                "ruleset_version": RULESET_VERSION,
                "mode": SCANNER_MODE,
            },
            "target": self.target.to_dict(),
            "features": self.features.to_dict(),
            "risk_assessment": self.risk.to_dict(),
            "analysis_completeness": self.completeness.to_dict(),
            "issues": [finding.to_dict() for finding in self.findings],
            "suppressed_count": sum(1 for finding in self.findings if finding.suppressed),
            "external": {"skillspector": None if self.external is None else _plain(self.external)},
        }


@dataclass(frozen=True, slots=True)
class PluginScanResult:
    """The plugin's whole tree and every `skills/*` result; the worst band wins."""

    recommendation: Recommendation
    is_complete: bool
    plugin: ScanResult
    skills: tuple[ScanResult, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "is_complete": self.is_complete,
            "plugin": self.plugin.to_dict(),
            "recommendation": self.recommendation.value,
            "skills": [skill.to_dict() for skill in self.skills],
        }


# The name S02's `PluginScanner.scan` annotation uses (S02 4.4): one type, two names (D-S12-3).
ScanSummary = PluginScanResult


@dataclass(frozen=True, slots=True)
class TextScanResult:
    """`scan_text`: findings on a string, and whether the whole string could be scanned."""

    findings: tuple[Finding, ...]
    is_complete: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "findings": [finding.to_dict() for finding in self.findings],
            "is_complete": self.is_complete,
            "reasons": list(self.reasons),
        }


def redact_secret_check(line: str) -> bool:
    """True if `core.redact` would change `line`: it holds a secret-shaped string (D-S12-12).

    Lines passed here are windows of at most `LINE_WINDOW` characters, far below the redactor's
    own input limit (above it the redactor returns an oversize marker, which would read as a hit).
    """
    from yakiire.core.redact import redact_text

    return redact_text(line) != line


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Limits and injectable parts of one scan.

    `secret_check=None` means the secret rule cannot run: the scan then reports itself incomplete
    (reason `secret_rule_unavailable`) rather than pass without looking. `clock` is injectable so
    deadline tests need no sleeping.

    `tier` and `baseline` say which findings a baseline suppresses: with `tier=None` (the default)
    the baseline is ignored, with a tier the baseline counts only where the tier honours it
    (`security.baseline.suppressed_set`). A tier that is not one of `baseline.TIERS` is a
    ValueError.
    """

    time_budget_s: float = DEFAULT_TIME_BUDGET_S
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_ast_bytes: int = DEFAULT_MAX_AST_BYTES
    secret_check: Callable[[str], bool] | None = redact_secret_check
    clock: Callable[[], float] = time.monotonic
    tier: "Tier | None" = None
    baseline: "Baseline | None" = None

    def __post_init__(self) -> None:
        if not self.time_budget_s > 0:  # also true for NaN
            raise ValueError(f"time_budget_s must be positive, got {self.time_budget_s!r}")
        if self.max_file_bytes < 1:
            raise ValueError(f"max_file_bytes must be at least 1, got {self.max_file_bytes}")
        if self.max_ast_bytes < 1:
            raise ValueError(f"max_ast_bytes must be at least 1, got {self.max_ast_bytes}")
        if self.tier is not None:
            from yakiire.security.baseline import TIERS

            if self.tier not in TIERS:
                raise ValueError(f"unknown tier {self.tier!r}: expected one of {', '.join(TIERS)}")
