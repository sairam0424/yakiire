"""The scan report: the scan-report/1 object of S12 4.2 and the line of JSON that prints it.

The object is what `ScanResult.to_dict` builds, key for key in the order of the spec, and its
`report_sha256` is the SHA-256 of the canonical JSON (`core.canonical_json`) of the same object
without that key: it is worked out from the result and never stored, so it cannot disagree with
what it covers. It holds no time stamp and does not depend on `--fail-on`, so two runs over one
tree, started from one folder, print the same bytes.

What is printed is one line per path: compact, keys sorted at every depth, and ASCII only. A name
or an excerpt that holds a bidirectional override, a zero-width character, an escape or a line
separator reaches the terminal as a `\\uXXXX` escape, never raw (so does the delete character,
U+007F). The same object read back and put through canonical JSON gives the same digest, so a
report can be checked from the line alone.

A plugin prints `{is_complete, plugin, recommendation, skills}` and a text scan prints
`{findings, is_complete, reasons}`; the spec gives neither a schema string.

The text report (`render_text` and its two relatives) is for people. A result is two lines, what
was scanned and what the scan says of it, then one row for each finding, most severe first (by
severity, file, line, column, rule and note), each column as wide as its widest value, two blanks
between columns and no blank at the end of a line:

    skill demo  folder_hash 8250...  (2 files, 136 bytes)
    DO_NOT_INSTALL  score 63 (HIGH)  scan_status fail  complete yes  risk R3  mode static  ...
    scripts/install.sh:2:1  critical  SCAN-EXEC-001  remote script execution  conf 0.9  +58.5  ...

A row's message is the title of its rule, followed by the note in brackets (the documentation
finding has a sentence of its own for each capability), and a suppressed finding says so where the
points would be. Everything that comes from the folder (names, paths, notes, excerpts, reasons)
goes through `core.terminal.printable` after it is cut to the limit of its kind, so no escape
reaches a terminal and no name makes a line longer than it is. Standard library only.
"""

import json
from collections.abc import Sequence
from typing import Final

from yakiire.core.terminal import printable
from yakiire.security.catalog import CATALOG
from yakiire.security.models import (
    EXCERPT_MAX,
    RULESET_VERSION,
    SCANNER_MODE,
    Finding,
    PluginScanResult,
    ScanResult,
    Severity,
    Target,
    TextScanResult,
)
from yakiire.security.names import NAME_MAX, PATH_SHOWN_MAX, shorten
from yakiire.security.rules.derived import DOC_MESSAGES

SEPARATOR: Final = "  "
BLOCK_SEPARATOR: Final = "\n\n"
SUPPRESSED: Final = "(suppressed)"
UNKNOWN_REFUSAL: Final = "unknown"
DOC_RULE_ID: Final = "SCAN-DOC-001"
PADDED_CELLS: Final = 6  # every cell of a row but the excerpt, which is last and not padded

_TITLES: Final = {spec.id: spec.title for spec in CATALOG}
_SEVERITY_RANK: Final = {severity: rank for rank, severity in enumerate(Severity)}


def to_report(result: ScanResult) -> dict[str, object]:
    """The scan-report/1 object of `result`, with its `report_sha256` last."""
    return result.to_dict()


def report_json(result: ScanResult) -> str:
    """The report of `result` as one line of JSON (see the module docstring)."""
    return _line(to_report(result))


def plugin_report(result: PluginScanResult) -> dict[str, object]:
    """The object `scan plugin` prints: the whole tree and each skill, each a scan report."""
    return result.to_dict()


def plugin_json(result: PluginScanResult) -> str:
    return _line(plugin_report(result))


def text_report(result: TextScanResult) -> dict[str, object]:
    """The object `scan text` prints."""
    return result.to_dict()


def text_json(result: TextScanResult) -> str:
    return _line(text_report(result))


def render_text(result: ScanResult) -> str:
    """The text report of one scan: the two header lines, then a row for each finding."""
    header = [_target_line(result.target), _verdict_line(result)]
    return "\n".join([*header, *_rows(result.findings)])


def render_plugin_text(result: PluginScanResult) -> str:
    """The text report of a plugin: the block of its whole tree, then one block for each skill,
    a blank line between two blocks."""
    return BLOCK_SEPARATOR.join(render_text(each) for each in (result.plugin, *result.skills))


def render_text_scan(result: TextScanResult) -> str:
    """The text report of `scan text`: one line of totals, then a row for each finding."""
    complete = _complete(result.is_complete, result.reasons)
    head = SEPARATOR.join(["text", f"findings {len(result.findings)}", f"complete {complete}"])
    return "\n".join([head.rstrip(), *_rows(result.findings)])


def _target_line(target: Target) -> str:
    if target.folder_hash is None:
        refusal = _shown(target.hash_refusal or UNKNOWN_REFUSAL, NAME_MAX)
        hashed = f"folder_hash refused ({refusal})"
    else:
        hashed = f"folder_hash {target.folder_hash}"
    counts = f"({target.file_count} files, {target.total_bytes} bytes)"
    return SEPARATOR.join([f"{target.kind} {_shown(target.name, NAME_MAX)}", hashed, counts])


def _verdict_line(result: ScanResult) -> str:
    risk, completeness = result.risk, result.completeness
    complete = _complete(completeness.is_complete, completeness.reasons)
    return SEPARATOR.join(
        [
            risk.recommendation.value,
            f"score {risk.score} ({risk.severity.value})",
            f"scan_status {risk.scan_status}",
            f"complete {complete}",
            f"risk {result.features.risk_class}",
            f"mode {SCANNER_MODE}",
            f"ruleset {RULESET_VERSION}",
        ]
    )


def _complete(is_complete: bool, reasons: Sequence[str]) -> str:
    """`yes`, or `no: reason,reason`, or `no` when nothing says why."""
    if is_complete:
        return "yes"
    if not reasons:
        return "no"
    return "no: " + ",".join(_shown(reason, NAME_MAX) for reason in reasons)


def _rows(findings: Sequence[Finding]) -> list[str]:
    """One line for each finding, most severe first, its cells padded to the widest of the rows."""
    rows = [_cells(each) for each in sorted(findings, key=_row_order)]
    widths = (
        [max(len(row[column]) for row in rows) for column in range(PADDED_CELLS)] if rows else []
    )
    return [
        SEPARATOR.join(
            [cell.ljust(width) for cell, width in zip(row[:PADDED_CELLS], widths, strict=True)]
            + row[PADDED_CELLS:]
        ).rstrip()
        for row in rows
    ]


def _row_order(finding: Finding) -> tuple[int, str, int, int, str, str]:
    return (
        _SEVERITY_RANK[finding.severity],
        finding.file,
        finding.line,
        finding.col,
        finding.rule_id,
        finding.note,
    )


def _cells(finding: Finding) -> list[str]:
    points = SUPPRESSED if finding.suppressed else f"+{finding.points:.1f}"
    return [
        f"{_shown(finding.file, PATH_SHOWN_MAX)}:{finding.line}:{finding.col}",
        finding.severity.value,
        finding.rule_id,
        _message(finding),
        f"conf {finding.confidence:g}",
        points,
        _shown(finding.excerpt, EXCERPT_MAX),
    ]


def _message(finding: Finding) -> str:
    """The title of the rule and the note in brackets, or the sentence a capability has."""
    if finding.rule_id == DOC_RULE_ID and finding.note in DOC_MESSAGES:
        return DOC_MESSAGES[finding.note]
    title = _TITLES[finding.rule_id]
    return f"{title} ({_shown(finding.note, NAME_MAX)})" if finding.note else title


def _shown(text: str, limit: int) -> str:
    """`text` cut to `limit` characters, with its unsafe characters shown as escapes."""
    return printable(shorten(text, limit))


def _line(document: dict[str, object]) -> str:
    """`document` as one compact line, keys sorted, with nothing a terminal could act on.

    `ensure_ascii` writes every character outside the printable ASCII range (U+0020 to U+007E)
    as a `\\uXXXX` escape: controls, the delete character, bidirectional and zero-width
    characters, lone surrogates and everything above. A NaN or an infinity is refused (it is not
    JSON); the digest of a report would refuse it first.
    """
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
