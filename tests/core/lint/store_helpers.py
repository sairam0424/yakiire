"""Builders for the tests of the store: reports made by hand, with a number of their own in every
column, so that a column written with another column's value shows.

The counts of a summary are primes and the stages carry other primes, so no two columns of a row
can be swapped without a test noticing. A finding is made with `rule_finding`; a result with
`skill_result`; a report with `lint_report`. `record` writes a report with a context that keeps
text as it is (so a test sees exactly what the store cut), `rows` reads a table back.
"""

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from yakiire.core.db import open_db
from yakiire.core.lint.models import (
    DEFAULT_TARGETS,
    Coverage,
    Finding,
    Gate,
    LintContext,
    LintReport,
    ResultScope,
    SkillResult,
    Summary,
)
from yakiire.core.lint.store import record_report
from yakiire.core.skillfmt.constants import Severity, Target, Tier
from yakiire.core.skillfmt.models import (
    ResourceFile,
    Stage1Report,
    Stage2Report,
    Stage3Report,
    StageReport,
)

STARTED: Final = "2026-11-26T10:00:00Z"
FINISHED: Final = "2026-11-26T10:00:03Z"
SHA_A: Final = "a" * 64
SHA_B: Final = "b" * 64
TABLES: Final = ("cat_lint_run", "cat_lint_skill_result", "cat_lint_finding")


def keep_text(text: str) -> str:
    """A redactor that changes nothing, so the store's own cut is the only thing a test sees."""
    return text


def new_db() -> sqlite3.Connection:
    return open_db(":memory:")


def summary(
    *,
    errors: int = 2,
    warnings: int = 3,
    infos: int = 5,
    blocking: int = 7,
    suppressed: int = 11,
    gate: Gate = "fail",
    rules_applicable: int = 13,
    rules_passed: int = 17,
    nonblocking_applicable: int = 19,
    nonblocking_passed: int = 23,
    nonblocking_pass_ratio: float = 0.5,
) -> Summary:
    """A summary with a prime in every count; a keyword replaces its field."""
    return Summary(
        errors=errors,
        warnings=warnings,
        infos=infos,
        blocking=blocking,
        suppressed=suppressed,
        gate=gate,
        rules_applicable=rules_applicable,
        rules_passed=rules_passed,
        nonblocking_applicable=nonblocking_applicable,
        nonblocking_passed=nonblocking_passed,
        nonblocking_pass_ratio=nonblocking_pass_ratio,
    )


def stage_report(
    *, tokens: int = 31, effective: int = 29, with_stage1: bool = True, with_stage2: bool = True
) -> StageReport:
    files = (
        ResourceFile("scripts/a.sh", "scripts", 53, 3, 5, True),
        ResourceFile("references/b.md", "references", 59, 7, 11, False),
        ResourceFile("assets/c.bin", "assets", 61, None, None, False),
    )
    stage1 = Stage1Report(
        name_chars=2,
        description_chars=3,
        when_to_use_chars=5,
        listing_text_bytes=7,
        tokens=tokens,
        effective_tokens=effective,
        claude_code_truncated=False,
    )
    stage2 = Stage2Report(file_lines=37, body_lines=41, body_bytes=43, body_tokens=47)
    return StageReport(
        stage1=stage1 if with_stage1 else None,
        stage2=stage2 if with_stage2 else None,
        stage3=Stage3Report(files),
    )


def rule_finding(
    rule_id: str = "SK-TST-001",
    severity: Severity = "warn",
    *,
    message: str = "a message",
    file: str = "skills/demo/SKILL.md",
    line: int = 3,
    col: int = 5,
    hint: str | None = "a hint",
    data: Mapping[str, object] | None = None,
    blocking: bool = False,
    suppressed: bool = False,
    source: str = "yakiire",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file=file,
        line=line,
        col=col,
        hint=hint,
        data={"reason": "synthetic"} if data is None else data,
        blocking=blocking,
        suppressed=suppressed,
        source=source,
    )


def skill_result(
    path: str = "skills/demo",
    *,
    scope: ResultScope = "skill",
    name: str | None = "demo",
    sha: str | None = SHA_A,
    findings: Sequence[Finding] = (),
    stages: StageReport | None = None,
    summary_: Summary | None = None,
) -> SkillResult:
    return SkillResult(
        path=path,
        scope=scope,
        name=name,
        skill_sha256=sha,
        aliases=(),
        stages=stages,
        outcomes=(),
        findings=tuple(findings),
        summary=summary_ if summary_ is not None else summary(),
    )


def lint_report(
    *results: SkillResult,
    tier: Tier = "core",
    targets: tuple[Target, ...] = DEFAULT_TARGETS,
    coverage: Coverage = "partial",
    claude_version: str | None = "2.1.337",
) -> LintReport:
    return LintReport(
        tier=tier,
        targets=targets,
        generated_at=STARTED,
        coverage=coverage,
        skills=results,
        internal_errors=(),
        claude_version=claude_version,
    )


def context(redactor: Callable[[str], str] = keep_text) -> LintContext:
    return LintContext(redactor=redactor)


def record(
    conn: sqlite3.Connection,
    report: LintReport,
    *,
    ctx: LintContext | None = None,
    exit_code: int = 3,
    started_at: str = STARTED,
    finished_at: str = FINISHED,
) -> str:
    return record_report(
        conn,
        report,
        ctx if ctx is not None else context(),
        exit_code=exit_code,
        started_at=started_at,
        finished_at=finished_at,
    )


def rows(conn: sqlite3.Connection, table: str, order: str = "id") -> list[sqlite3.Row]:
    return list(conn.execute(f"SELECT * FROM {table} ORDER BY {order}"))


def counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {table: len(rows(conn, table)) for table in TABLES}


def dump(conn: sqlite3.Connection) -> str:
    """Every statement the database would be rebuilt from, as one text."""
    return "\n".join(conn.iterdump())
