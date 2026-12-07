"""`lint check --record`: one run into the `cat_lint_*` tables of the store (S01 4.3, D-S01-16, 7).

`record_report` writes a finished report as one run row, one row per result and one per finding,
in one transaction: a failure leaves no row behind. Every key is a ULID made in the order the rows
are written (the run, then each result followed by its findings), so the keys sort in creation
order and the latest result of a content hash is the one with the greatest `run_id`
(`latest_result_for_hash`). The exit code is a column of the run, so the call is made after the
exit code is known; the two time stamps are UTC ISO-8601 texts ending in `Z`.

Text of an author or a tool is "at most an 80-character excerpt, through the redaction layer": the
`message` and the `hint` of a finding, each string inside its `data`, the name of a skill and the
version of `claude` go through the redactor of the context first and are cut to 80 characters after,
so a secret that straddles the cut is gone before it is made. A path, a hash, a rule id, a key of
`data` and a number are stored as they are; a lone surrogate (a file name the system could not
decode) is stored as its `\\udcXX` escape, because the database cannot hold one. `data` is stored
as canonical JSON.

Two decisions of ours. A folder that is both a skill and a plugin root gives two results with one
path, and the table keeps one row for a run and a path: the plugin result is stored under the path
of its manifest (`<path>/.claude-plugin/plugin.json`), the skill result under the folder. The
`stage1_tokens` column holds the tokens that stage 1 loads (`effective_tokens`: 0 for a skill that
disables model invocation), the number every threshold of the rules is about.

The writes are the ones the schema allows: a finding whose `source` is neither `yakiire` nor
`claude-plugin-validate`, two results with one path and any other refusal of the database are a
`RecordError`, with nothing written. Standard library plus the base modules.
"""

import sqlite3
from collections.abc import Mapping, Sequence
from typing import ClassVar, Final

from yakiire.core.canonical_json import canonical_json
from yakiire.core.clock import parse_utc
from yakiire.core.exitcodes import ExitCode
from yakiire.core.ids import new_ulid
from yakiire.core.lint.engine import MANIFEST_PATH
from yakiire.core.lint.models import Finding, LintContext, LintReport, SkillResult, thaw
from yakiire.core.lint.runner import shown_path
from yakiire.core.skillfmt.constants import RULESET_VERSION
from yakiire.core.skillfmt.errors import YakiireLintError
from yakiire.core.skillfmt.models import StageReport

STORED_TEXT_CHARS: Final = 80
_STAGE_COLUMNS: Final = (
    "stage1_tokens",
    "stage2_file_lines",
    "stage2_body_tokens",
    "stage3_files",
    "stage3_bytes",
)
# The latest run first; within a run a skill before a plugin (a folder that is both has one hash),
# then the one written last.
_LATEST_BY_HASH: Final = (
    "SELECT * FROM cat_lint_skill_result WHERE skill_sha256 = ? "
    "ORDER BY run_id DESC, scope DESC, id DESC LIMIT 1"
)


class RecordError(YakiireLintError):
    """The run could not be recorded: the database refused a write. Nothing was written (exit 2)."""

    exit_code: ClassVar[int] = int(ExitCode.USAGE)


# --- the calls -----------------------------------------------------------------------------------


def record_report(
    conn: sqlite3.Connection,
    report: LintReport,
    ctx: LintContext,
    *,
    exit_code: int,
    started_at: str,
    finished_at: str,
) -> str:
    """Write `report` into the tables over `conn` and return the id of the run.

    `exit_code` is the final exit code of the command; `started_at` and `finished_at` are UTC
    time stamps such as `2026-11-26T10:00:00Z` (ValueError for any other text, before anything is
    written). Raises RecordError when the database refuses a write.
    """
    parse_utc(started_at)
    parse_utc(finished_at)
    run_id = new_ulid()
    run = {
        "id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "ruleset_version": RULESET_VERSION,
        "tier": report.tier,
        "targets_json": canonical_json(list(report.targets)).decode("utf-8"),
        "claude_version": _optional_text(ctx, report.claude_version),
        "coverage": report.coverage,
        "skills_total": len(report.skills),
        "skills_gate_failed": report.totals.gate_failed,
        "exit_code": exit_code,
    }
    try:
        conn.execute("BEGIN")
        with conn:
            _insert(conn, "cat_lint_run", run)
            _write_results(conn, ctx, run_id, report.skills)
    except sqlite3.Error as error:
        raise RecordError(f"cannot record the run: {error}") from error
    return run_id


def latest_result_for_hash(conn: sqlite3.Connection, sha256: str) -> sqlite3.Row | None:
    """The result row of the latest run for the folder hash `sha256`, or None."""
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    row: sqlite3.Row | None = cursor.execute(_LATEST_BY_HASH, (sha256,)).fetchone()
    return row


# --- the rows ------------------------------------------------------------------------------------


def _insert(conn: sqlite3.Connection, table: str, values: Mapping[str, object]) -> None:
    columns = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", tuple(values.values()))


def _write_results(
    conn: sqlite3.Connection, ctx: LintContext, run_id: str, results: Sequence[SkillResult]
) -> None:
    skill_paths = {item.path for item in results if item.scope == "skill"}
    for result in results:
        result_id = new_ulid()
        is_shadowed = result.scope == "plugin" and result.path in skill_paths
        path = shown_path(result.path, MANIFEST_PATH) if is_shadowed else result.path
        _insert(conn, "cat_lint_skill_result", _result_row(ctx, run_id, result_id, result, path))
        for finding in result.findings:
            _insert(conn, "cat_lint_finding", _finding_row(ctx, result_id, finding))


def _result_row(
    ctx: LintContext, run_id: str, result_id: str, result: SkillResult, path: str
) -> dict[str, object]:
    summary = result.summary
    return {
        "id": result_id,
        "run_id": run_id,
        "scope": result.scope,
        "skill_path": _storable(path),
        "skill_name": _optional_text(ctx, result.name),
        "skill_sha256": result.skill_sha256,
        "gate": summary.gate,
        "errors": summary.errors,
        "warnings": summary.warnings,
        "infos": summary.infos,
        "blocking": summary.blocking,
        "suppressed": summary.suppressed,
        "rules_applicable": summary.rules_applicable,
        "rules_passed": summary.rules_passed,
        "nonblocking_applicable": summary.nonblocking_applicable,
        "nonblocking_passed": summary.nonblocking_passed,
        **_stage_columns(result.stages),
    }


def _stage_columns(stages: StageReport | None) -> dict[str, int | None]:
    if stages is None:
        return dict.fromkeys(_STAGE_COLUMNS)
    stage1, stage2 = stages.stage1, stages.stage2
    return {
        "stage1_tokens": None if stage1 is None else stage1.effective_tokens,
        "stage2_file_lines": None if stage2 is None else stage2.file_lines,
        "stage2_body_tokens": None if stage2 is None else stage2.body_tokens,
        "stage3_files": len(stages.stage3.files),
        "stage3_bytes": stages.stage3.total_bytes,
    }


def _finding_row(ctx: LintContext, result_id: str, finding: Finding) -> dict[str, object]:
    return {
        "id": new_ulid(),
        "result_id": result_id,
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "blocking": int(finding.blocking),
        "suppressed": int(finding.suppressed),
        "source": finding.source,
        "file": _storable(finding.file),
        "line": finding.line,
        "col": finding.col,
        "message": _text(ctx, finding.message),
        "hint": _optional_text(ctx, finding.hint),
        "data_json": canonical_json(_stored_value(ctx, thaw(finding.data))).decode("utf-8"),
    }


# --- the text ------------------------------------------------------------------------------------


def _text(ctx: LintContext, text: str) -> str:
    """`text` redacted, then made storable, then cut to `STORED_TEXT_CHARS` characters."""
    return _storable(ctx.redactor(text))[:STORED_TEXT_CHARS]


def _optional_text(ctx: LintContext, text: str | None) -> str | None:
    return None if text is None else _text(ctx, text)


def _storable(text: str) -> str:
    """`text` with each lone surrogate written as its escape (the database cannot hold one)."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _stored_value(ctx: LintContext, value: object) -> object:
    """A JSON value with every string inside it passed through `_text` (keys are only made
    storable); numbers, booleans and nulls are what they were."""
    if isinstance(value, str):
        return _text(ctx, value)
    if isinstance(value, dict):
        return {_storable(key): _stored_value(ctx, item) for key, item in value.items()}
    if isinstance(value, list):
        return [_stored_value(ctx, item) for item in value]
    return value
