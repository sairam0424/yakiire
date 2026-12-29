"""Running the rules of a run on one skill or one plugin root, and building the result.

`run_jobs` goes through the rules in id order. A rule that was not selected is `n/a`; one that lacks
its input (`needs`) is `skipped`. Before each rule that would run the run deadline is looked at
(`LINT_TIME_BUDGET_S` for the whole run) and the findings cap (`MAX_FINDINGS_PER_SKILL`): once one
of them is reached the rules still to run are `skipped` and the result is partial. A rule that
raises is `skipped` with an internal error and the others still run; a rule that says it cannot
give a verdict (`RuleSkipped`) or does not apply (`NotApplicable`) is `skipped` or `n/a` with no
error. `KeyboardInterrupt` and `SystemExit` are never caught.

`build_result` turns what ran into a `SkillResult`: each finding gets its suppression, its blocking
flag and the shown path, and the findings of the result come out sorted by file, line, column and
rule, with ties in the order the rules emitted them. What a result quotes from the files (the
name, and each finding's message, hint and data) is redacted here. A quote that is cut to a length
is redacted before the cut, where it is made (`fields.shown`).
"""

import dataclasses
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.core.clock import Clock
from yakiire.core.lint.gate import finding_blocks, outcome_status, summarise
from yakiire.core.lint.models import (
    Finding,
    InternalError,
    LintContext,
    NotApplicable,
    ResultScope,
    RuleOutcome,
    RuleSkipped,
    RuleSpec,
    SkillResult,
    Status,
)
from yakiire.core.lint.registry import Selection, resolve_selection
from yakiire.core.redact_quoted import redact_quoted
from yakiire.core.skillfmt.constants import LINT_TIME_BUDGET_S, MAX_FINDINGS_PER_SKILL
from yakiire.core.skillfmt.models import StageReport
from yakiire.core.terminal import printable

MS_PER_SECOND: Final = 1000
MAX_ERROR_CHARS: Final = 200
SAME_FOLDER: Final = "."

type Suppress = Callable[[Sequence[Finding]], tuple[Finding, ...]]
type RowState = Literal["ran", "n/a", "skipped"]


@dataclass(frozen=True, slots=True, eq=False)
class RunPlan:
    """What a whole run shares: the rules that take part and the clock time the run began and
    must end."""

    selection: Selection
    started_ms: int
    deadline_ms: int

    def expired(self, clock: Clock) -> bool:
        return clock.now_ms() >= self.deadline_ms


def make_plan(ctx: LintContext) -> RunPlan:
    """Resolve the rules of `ctx` and start the run clock. Raises UsageError for a bad selection."""
    selection = resolve_selection(
        ctx.select, ctx.ignore, ctx.tier, ctx.extra_rules, claude_validate=ctx.claude_validate
    )
    started = ctx.clock.now_ms()
    return RunPlan(selection, started, started + LINT_TIME_BUDGET_S * MS_PER_SECOND)


@dataclass(frozen=True, slots=True)
class Job:
    """One rule bound to the input it would run on: whether it takes part, whether the input has
    what it needs, and the call that produces its findings."""

    spec: RuleSpec
    selected: bool
    ready: bool
    call: Callable[[], Iterable[Finding]]


@dataclass(frozen=True, slots=True)
class Row:
    """What happened to one rule: it ran (with these findings), did not apply or was skipped."""

    spec: RuleSpec
    state: RowState
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True, slots=True)
class RunOutput:
    rows: tuple[Row, ...]
    errors: tuple[InternalError, ...]
    capped: bool
    timed_out: bool


# --- running the rules -------------------------------------------------------------------------


def run_jobs(jobs: Sequence[Job], plan: RunPlan, ctx: LintContext, error_file: str) -> RunOutput:
    """Run `jobs` (already in rule id order); `error_file` is the file an internal error names."""
    rows: list[Row] = []
    errors: list[InternalError] = []
    total = 0
    capped = timed_out = False
    for job in jobs:
        if not job.selected or not job.ready:
            rows.append(Row(job.spec, "n/a" if not job.selected else "skipped"))
            continue
        timed_out = timed_out or plan.expired(ctx.clock)
        if capped or timed_out:
            rows.append(Row(job.spec, "skipped"))
            continue
        row, error, cut = _execute(job, ctx, error_file, MAX_FINDINGS_PER_SKILL - total)
        rows.append(row)
        if error is not None:
            errors.append(error)
        total += len(row.findings)
        capped = capped or cut
    return RunOutput(tuple(rows), tuple(errors), capped, timed_out)


def _execute(
    job: Job, ctx: LintContext, error_file: str, room: int
) -> tuple[Row, InternalError | None, bool]:
    try:
        found = _collect(job.call)
    except NotApplicable:
        return Row(job.spec, "n/a"), None, False
    except RuleSkipped:
        return Row(job.spec, "skipped"), None, False
    except Exception as error:
        failure = InternalError(job.spec.id, error_file, _error_text(error, ctx))
        return Row(job.spec, "skipped"), failure, False
    cut = len(found) > room
    kept = tuple(found[:room]) if cut else tuple(found)
    return Row(job.spec, "skipped" if cut and not kept else "ran", kept), None, cut


def _collect(call: Callable[[], Iterable[Finding]]) -> list[Finding]:
    found = list(call())
    for item in found:
        if not isinstance(item, Finding):
            raise TypeError(f"a rule must return findings, got {type(item).__name__}")
    return found


def _error_text(error: Exception, ctx: LintContext) -> str:
    """`Type: message` with secrets redacted, control characters escaped, cut to 200 characters."""
    try:
        detail = str(error)
    except Exception:
        detail = "(the message cannot be shown)"
    return printable(ctx.redactor(f"{type(error).__name__}: {detail}"))[:MAX_ERROR_CHARS]


# --- building the result -----------------------------------------------------------------------


def shown_path(display: str, relative: str) -> str:
    """`relative` below the shown folder; the folder `.` adds no prefix."""
    return relative if display == SAME_FOLDER else f"{display}/{relative}"


def build_result(
    *,
    path: str,
    scope: ResultScope,
    name: str | None,
    skill_sha256: str | None,
    aliases: tuple[str, ...],
    stages: StageReport | None,
    ran: RunOutput,
    ctx: LintContext,
    suppress: Suppress,
    long_lines: int = 0,
    ignored_comments: int = 0,
) -> SkillResult:
    outcomes = tuple(_outcome(row, ctx, path, suppress) for row in ran.rows)
    findings = tuple(sorted((item for row in outcomes for item in row.findings), key=_sort_key))
    return SkillResult(
        path=path,
        scope=scope,
        name=None if name is None else redact_quoted(name),
        skill_sha256=skill_sha256,
        aliases=aliases,
        stages=stages,
        outcomes=outcomes,
        findings=findings,
        summary=summarise(outcomes, ctx.tier),
        internal_errors=ran.errors,
        notes=_notes(path, ran),
        partial=bool(ran.errors) or ran.capped or ran.timed_out,
        long_lines=long_lines,
        ignored_comments=ignored_comments,
    )


def _outcome(row: Row, ctx: LintContext, shown: str, suppress: Suppress) -> RuleOutcome:
    if row.state != "ran":
        status: Status = row.state
        return RuleOutcome(row.spec, status)
    finished = tuple(_finished(item, row.spec, ctx, shown) for item in suppress(row.findings))
    return RuleOutcome(row.spec, outcome_status(finished), finished)


def _finished(item: Finding, spec: RuleSpec, ctx: LintContext, shown: str) -> Finding:
    return dataclasses.replace(
        item,
        file=shown_path(shown, item.file),
        blocking=finding_blocks(item, spec, ctx.tier),
        message=redact_quoted(item.message),
        hint=None if item.hint is None else redact_quoted(item.hint),
        data={key: _redacted(value) for key, value in item.data.items()},
    )


def _redacted(value: object) -> object:
    """`value` with every text in it redacted, inside mappings, sequences and sets too."""
    if isinstance(value, str):
        return redact_quoted(value)
    if isinstance(value, Mapping):
        return {key: _redacted(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return tuple(_redacted(item) for item in value)
    if isinstance(value, set | frozenset):
        return frozenset(_redacted(item) for item in value)
    return value


def _sort_key(item: Finding) -> tuple[str, int, int, str]:
    return item.file, item.line, item.col, item.rule_id


def _notes(shown: str, ran: RunOutput) -> tuple[str, ...]:
    notes: list[str] = []
    if ran.capped:
        notes.append(
            f"{shown}: more than {MAX_FINDINGS_PER_SKILL:,} findings; the rest are not listed"
        )
    if ran.timed_out:
        notes.append(
            f"{shown}: the time budget of {LINT_TIME_BUDGET_S} s ended; rules were skipped"
        )
    return tuple(notes)
