"""The CI report of the marketplace: the finding, the report record and its three renderings.

This module is pure: no I/O, no environment, no clock. A finding carries what a reader needs and
nothing that identifies the machine, so every text field is checked when the record is built.

- `CheckFinding` has the invariants of contract F: `skip_kind` is set exactly when `skipped` is
  true; a skipped finding is `info`, except the strict-skips shape (severity `error`, a missing
  capability, a message that starts with `strict-skips: `); a path is repo-relative and posix; a
  message is one printable line of 1 to 400 characters.
- `finding()` and `skipped()` are the factories the checks use. They clean the free text (control
  characters become spaces, a long message is cut) and repair a path (a backslash or a control
  character becomes `?`, a drive-like `x:` prefix loses its colon, a path over 4096 characters is
  cut), so a hostile file name cannot stop a run. The record itself stays strict and refuses what
  is left wrong, such as an absolute path or a `..` segment.
- `sort_findings` is the one order of a report: severity (error, warn, info), id, plugin, path,
  and then the rest of the fields so that the order is total and a run is byte-stable.
- `report_to_json` writes the keys in a fixed order; `plugins_checked` is never part of the
  JSON. `render_text` and `render_summary_md` carry it, through `summary_line`.
"""

import json
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal, get_args

from yakiire.market.models import Tier

__all__ = [
    "CHANGE_KINDS",
    "CI_SCHEMA",
    "MAX_MESSAGE_CHARS",
    "MAX_PATH_CHARS",
    "STRICT_SKIPS_PREFIX",
    "ChangeKind",
    "ChangedPlugin",
    "CheckFinding",
    "CiReport",
    "CiSummary",
    "Severity",
    "SkipKind",
    "finding",
    "is_repo_relative_path",
    "render_summary_md",
    "render_text",
    "report_to_json",
    "skipped",
    "sort_findings",
    "strict_skips_error",
    "summary_line",
]

CI_SCHEMA: Final = "yakiire.market.ci/1"
MAX_MESSAGE_CHARS: Final = 400
MAX_PATH_CHARS: Final = 4096
MAX_NAME_CHARS: Final = 200
STRICT_SKIPS_PREFIX: Final = "strict-skips: "
ELLIPSIS: Final = "..."
JSON_INDENT: Final = 2

ChangeKind = Literal["added", "modified", "moved", "deleted"]
CHANGE_KINDS: Final[tuple[str, ...]] = get_args(ChangeKind)

_MK_CHECK_ID: Final = re.compile(r"MK-[0-9]{3}")
_MK_DRIVE: Final = re.compile(r"[A-Za-z]:")
_MK_BIDI: Final = frozenset({"LRE", "RLE", "PDF", "LRO", "RLO", "LRI", "RLI", "FSI", "PDI"})
_MK_BLANKS: Final = re.compile(r"\s+")
_MK_MD_SPECIAL: Final = re.compile(r"([\\`*_|\[\]~])")
_DOT_SEGMENTS: Final = frozenset({"", ".", ".."})


class Severity(StrEnum):
    """How serious a finding is; only `error` fails the run."""

    ERROR = "error"
    WARN = "warn"
    INFO = "info"


class SkipKind(StrEnum):
    """Why a check did not run: it does not apply, or something it needs is missing."""

    NOT_APPLICABLE = "not-applicable"
    MISSING_CAPABILITY = "missing-capability"


_SEVERITY_ORDER: Final = (Severity.ERROR, Severity.WARN, Severity.INFO)


def is_repo_relative_path(path: str) -> bool:
    """True for a relative posix path: no empty, `.` or `..` segment, backslash or drive."""
    if not path or len(path) > MAX_PATH_CHARS or not path.isprintable():
        return False
    if "\\" in path or path.startswith("/") or _MK_DRIVE.match(path) is not None:
        return False
    return not any(part in _DOT_SEGMENTS for part in path.split("/"))


def _is_line(text: str, limit: int) -> bool:
    return 0 < len(text) <= limit and text.isprintable()


def _joined(text: str) -> str:
    """`text` without the characters `_is_invisible` names, so that a secret they split stands
    whole when the report is redacted."""
    if text.isprintable():
        return text
    return "".join(char for char in text if not _is_invisible(char))


def _is_invisible(char: str) -> bool:
    """A format character other than the bidirectional embeddings, overrides and isolates."""
    return unicodedata.category(char) == "Cf" and unicodedata.bidirectional(char) not in _MK_BIDI


def _one_line(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """The text on one line: blanks and control characters become one space, then cut to `limit`."""
    spaced = "".join(char if char.isprintable() else " " for char in _joined(text))
    flat = _MK_BLANKS.sub(" ", spaced).strip()
    if len(flat) <= limit:
        return flat
    return flat[: limit - len(ELLIPSIS)] + ELLIPSIS


def _safe_path(path: str) -> str:
    """A path as a finding carries it: a hostile file name is repaired, not refused.

    A backslash or a character that cannot be printed becomes `?`, a drive-like `x:` prefix loses
    its colon, and a path over `MAX_PATH_CHARS` is cut (a cut that ends on a slash drops it). An
    absolute path, an empty segment and a `.` or `..` segment are left as they are, so the record
    refuses them: they are a defect of the check, not of a file name.
    """
    repaired = "".join(
        "?" if char == "\\" or not char.isprintable() else char for char in _joined(path)
    )
    if _MK_DRIVE.match(repaired) is not None:
        repaired = repaired[0] + "?" + repaired[2:]
    if len(repaired) > MAX_PATH_CHARS:
        return repaired[:MAX_PATH_CHARS].rstrip("/")
    return repaired


def _optional_line(value: str | None, name: str, limit: int) -> None:
    if value is not None and not _is_line(value, limit):
        raise ValueError(f"{name} must be one printable line of at most {limit} characters")


def _as_severity(value: str) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        raise ValueError("CheckFinding.severity is not one of error, warn, info") from None


def _as_skip_kind(value: str) -> SkipKind:
    try:
        return SkipKind(value)
    except ValueError:
        raise ValueError(
            "CheckFinding.skip_kind is not one of not-applicable, missing-capability"
        ) from None


@dataclass(frozen=True, slots=True)
class CheckFinding:
    """One thing a check found, or one check that did not run (`skipped`)."""

    id: str
    severity: Severity
    skipped: bool
    skip_kind: SkipKind | None
    plugin: str | None
    path: str | None
    message: str
    fix: str | None

    def __post_init__(self) -> None:
        if _MK_CHECK_ID.fullmatch(self.id) is None:
            raise ValueError("CheckFinding.id is not of the form MK-nnn")
        object.__setattr__(self, "severity", _as_severity(self.severity))
        if self.skip_kind is not None:
            object.__setattr__(self, "skip_kind", _as_skip_kind(self.skip_kind))
        if (self.skip_kind is not None) != (self.skipped is True):
            raise ValueError("CheckFinding.skip_kind must be set exactly when skipped is true")
        if self.skipped and self.severity is not Severity.INFO and not self._is_strict_skip():
            raise ValueError("a skipped CheckFinding is info, or the strict-skips error shape")
        if not _is_line(self.message, MAX_MESSAGE_CHARS):
            raise ValueError("CheckFinding.message must be 1 to 400 printable characters")
        _optional_line(self.fix, "CheckFinding.fix", MAX_MESSAGE_CHARS)
        _optional_line(self.plugin, "CheckFinding.plugin", MAX_NAME_CHARS)
        if self.path is not None and not is_repo_relative_path(self.path):
            raise ValueError("CheckFinding.path must be a repo-relative posix path")

    def _is_strict_skip(self) -> bool:
        return (
            self.severity is Severity.ERROR
            and self.skip_kind is SkipKind.MISSING_CAPABILITY
            and self.message.startswith(STRICT_SKIPS_PREFIX)
        )


def finding(
    check_id: str,
    severity: Severity | str,
    message: str,
    *,
    plugin: str | None = None,
    path: str | None = None,
    fix: str | None = None,
) -> CheckFinding:
    """A finding of a check. The free text is cleaned first (see the module text)."""
    return CheckFinding(
        id=check_id,
        severity=_as_severity(severity),
        skipped=False,
        skip_kind=None,
        plugin=None if plugin is None else _one_line(plugin, MAX_NAME_CHARS),
        path=None if path is None else _safe_path(path),
        message=_one_line(message),
        fix=None if fix is None else _one_line(fix),
    )


def skipped(
    check_id: str,
    kind: SkipKind | str,
    message: str,
    *,
    plugin: str | None = None,
    path: str | None = None,
) -> CheckFinding:
    """A check that did not run: an `info` finding with `skipped` set and the reason `kind`."""
    return CheckFinding(
        id=check_id,
        severity=Severity.INFO,
        skipped=True,
        skip_kind=_as_skip_kind(kind),
        plugin=None if plugin is None else _one_line(plugin, MAX_NAME_CHARS),
        path=None if path is None else _safe_path(path),
        message=_one_line(message),
        fix=None,
    )


def strict_skips_error(item: CheckFinding) -> CheckFinding:
    """The `--strict-skips` form of a skipped finding.

    Only a skipped finding whose kind is a missing capability converts; every other finding, and
    one that already is an error, comes back as it is.
    """
    if (
        not item.skipped
        or item.skip_kind is not SkipKind.MISSING_CAPABILITY
        or item.severity is Severity.ERROR
    ):
        return item
    return CheckFinding(
        id=item.id,
        severity=Severity.ERROR,
        skipped=True,
        skip_kind=item.skip_kind,
        plugin=item.plugin,
        path=item.path,
        message=_one_line(STRICT_SKIPS_PREFIX + item.message),
        fix=item.fix,
    )


@dataclass(frozen=True, slots=True)
class ChangedPlugin:
    """A plugin the change touches: where it is, its tier and area, and its version either side."""

    name: str
    path: str
    tier: Tier
    area: str | None
    change: ChangeKind
    version_before: str | None
    version_after: str | None

    def __post_init__(self) -> None:
        if not _is_line(self.name, MAX_NAME_CHARS):
            raise ValueError("ChangedPlugin.name must be one printable line")
        if not is_repo_relative_path(self.path):
            raise ValueError("ChangedPlugin.path must be a repo-relative posix path")
        if not isinstance(self.tier, Tier):
            raise ValueError("ChangedPlugin.tier must be a Tier")
        if self.change not in CHANGE_KINDS:
            raise ValueError("ChangedPlugin.change is not one of CHANGE_KINDS")
        _optional_line(self.area, "ChangedPlugin.area", MAX_NAME_CHARS)
        _optional_line(self.version_before, "ChangedPlugin.version_before", MAX_NAME_CHARS)
        _optional_line(self.version_after, "ChangedPlugin.version_after", MAX_NAME_CHARS)


@dataclass(frozen=True, slots=True)
class CiSummary:
    """The counts of a report. `passed` is the number of registered checks with nothing to say."""

    errors: int
    warnings: int
    passed: int

    def __post_init__(self) -> None:
        for name in ("errors", "warnings", "passed"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"CiSummary.{name} must be a whole number of at least 0")


@dataclass(frozen=True, slots=True)
class CiReport:
    """The result of one CI run. `plugins_checked` is shown in text and markdown, never in JSON."""

    schema: str
    base: str | None
    head: str
    event: str
    pr: int | None
    changed_plugins: tuple[ChangedPlugin, ...]
    checks: tuple[CheckFinding, ...]
    summary: CiSummary
    plugins_checked: int

    def __post_init__(self) -> None:
        if self.schema != CI_SCHEMA:
            raise ValueError("CiReport.schema is not the CI report schema")
        if not isinstance(self.changed_plugins, tuple) or not isinstance(self.checks, tuple):
            raise TypeError("CiReport.changed_plugins and CiReport.checks must be tuples")
        _optional_line(self.base, "CiReport.base", MAX_PATH_CHARS)
        if not _is_line(self.head, MAX_PATH_CHARS) or not _is_line(self.event, MAX_NAME_CHARS):
            raise ValueError("CiReport.head and CiReport.event must be one printable line")
        if self.pr is not None and (type(self.pr) is not int or self.pr < 1):
            raise ValueError("CiReport.pr must be a pull request number of at least 1")
        if type(self.plugins_checked) is not int or self.plugins_checked < 0:
            raise ValueError("CiReport.plugins_checked must be a whole number of at least 0")
        errors = sum(1 for item in self.checks if item.severity is Severity.ERROR)
        warnings = sum(1 for item in self.checks if item.severity is Severity.WARN)
        if (self.summary.errors, self.summary.warnings) != (errors, warnings):
            raise ValueError("CiReport.summary does not count the findings of CiReport.checks")


def _sort_key(item: CheckFinding) -> tuple[int, str, str, str, str, str, bool, str]:
    return (
        _SEVERITY_ORDER.index(item.severity),
        item.id,
        item.plugin or "",
        item.path or "",
        item.message,
        item.fix or "",
        item.skipped,
        item.skip_kind or "",
    )


def sort_findings(items: Iterable[CheckFinding]) -> tuple[CheckFinding, ...]:
    """The findings in report order: severity, id, plugin, path, then the rest of the fields."""
    return tuple(sorted(items, key=_sort_key))


def _finding_object(item: CheckFinding) -> dict[str, object]:
    return {
        "id": item.id,
        "severity": item.severity.value,
        "skipped": item.skipped,
        "skip_kind": None if item.skip_kind is None else item.skip_kind.value,
        "plugin": item.plugin,
        "path": item.path,
        "message": item.message,
        "fix": item.fix,
    }


def _changed_object(item: ChangedPlugin) -> dict[str, object]:
    return {
        "name": item.name,
        "path": item.path,
        "tier": item.tier.value,
        "area": item.area,
        "change": item.change,
        "version_before": item.version_before,
        "version_after": item.version_after,
    }


def report_to_json(report: CiReport) -> str:
    """The report as JSON: fixed key order, two-space indent, one trailing newline.

    `plugins_checked` is not written. The checks are written in report order whatever order the
    record was built in, so two runs of the same input give the same bytes.
    """
    payload: dict[str, object] = {
        "schema": report.schema,
        "base": report.base,
        "head": report.head,
        "event": report.event,
        "pr": report.pr,
        "changed_plugins": [_changed_object(item) for item in report.changed_plugins],
        "checks": [_finding_object(item) for item in sort_findings(report.checks)],
        "summary": {
            "errors": report.summary.errors,
            "warnings": report.summary.warnings,
            "passed": report.summary.passed,
        },
    }
    return json.dumps(payload, indent=JSON_INDENT, ensure_ascii=False) + "\n"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def summary_line(report: CiReport) -> str:
    """For example `1 error, 0 warnings, 1 plugin checked`; exactly one takes the singular."""
    return (
        f"{_count(report.summary.errors, 'error')}, "
        f"{_count(report.summary.warnings, 'warning')}, "
        f"{_count(report.plugins_checked, 'plugin')} checked"
    )


def _text_line(item: CheckFinding) -> str:
    parts = [item.id, item.severity.value, item.plugin or "-"]
    if item.path is not None:
        parts.append(item.path)
    if item.skip_kind is not None:
        parts.append(f"[skipped: {item.skip_kind.value}]")
    return f"{' '.join(parts)}: {item.message}"


def render_text(report: CiReport) -> str:
    """One line per finding in report order, then the summary line, each ended by a newline."""
    lines = [_text_line(item) for item in sort_findings(report.checks)]
    lines.append(summary_line(report))
    return "\n".join(lines) + "\n"


def _md_cell(text: str | None) -> str:
    """A table cell: HTML and Markdown characters of the text are made literal."""
    if not text:
        return ""
    plain = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MK_MD_SPECIAL.sub(r"\\\1", plain)


def _md_severity(item: CheckFinding) -> str:
    if item.skip_kind is None:
        return item.severity.value
    return f"{item.severity.value} (skipped: {item.skip_kind.value})"


def render_summary_md(report: CiReport) -> str:
    """The report as a Markdown summary for a CI job page: a heading, the counts, a table."""
    lines = ["## yakiire market ci", "", summary_line(report), ""]
    lines.append(f"Checks that passed: {report.summary.passed}")
    lines.append("")
    items = sort_findings(report.checks)
    if not items:
        lines.append("No findings.")
    else:
        lines.append("| Check | Severity | Plugin | Path | Message | Fix |")
        lines.append("|---|---|---|---|---|---|")
        lines.extend(
            "| "
            + " | ".join(
                (
                    item.id,
                    _md_cell(_md_severity(item)),
                    _md_cell(item.plugin),
                    _md_cell(item.path),
                    _md_cell(item.message),
                    _md_cell(item.fix),
                )
            )
            + " |"
            for item in items
        )
    return "\n".join(lines) + "\n"
