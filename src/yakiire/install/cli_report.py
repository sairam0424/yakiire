"""What an install run shows: the plan of a dry run and the report of an apply (R-2).

Every line goes through `cli_out.say` or `cli_out.say_json`, so a name, a path, a warning subject
or an error message that carries an escape sequence, a bidirectional override or a newline is
shown as a visible escape on ONE line and can never forge an `error:` line of its own.

`print_plan` shows a plan as the text or the JSON of spec 4.1 (`plan_render`); both views already
hold `plan.warnings`, so a dry run prints them with the plan. `print_report` shows what an apply
did: one line per op, one `error:` line on stderr per failed op, the warnings of the report
(`report.warnings`, with the codes the planner and the apply path gave them: none is made up
here) and a summary line, and it RETURNS the exit status of the run. That status is
`ApplyReport.exit_status`, taken as it is: this module has no second rule that maps failed
outcomes to a status. A security failure is never hidden by the partial status, and the table
status of an error code is the one of `exitmap`.

PROPOSAL (the exit of a path escape): the table status of `E_PATH_ESCAPE`, `E_SYMLINK_IN_SKILL` and
`E_TARGET_NOT_MANAGED` is 1 (`exitmap`), so a run whose only failed outcome is one of them exits
1, not 3 and not the partial 4. The unit text that says one path-escape outcome "gives 3" is
superseded by the ruling that `ApplyReport.exit_status` decides (amendment B); the owner flips the
value in `exitmap` or `ApplyReport`, never here.

`merge_plans` and `merge_reports` join the results of several requests (several references or
agents) into one plan or one report, so the exit status is decided once over every outcome.

Engine types are imported for type checking, or inside the function that needs them (IC-13).
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import TYPE_CHECKING

from yakiire.install.cli_out import say, say_json

if TYPE_CHECKING:
    from yakiire.install.apply_report import ApplyReport, OpOutcome
    from yakiire.install.plan_model import InstallPlan, PlanWarning
    from yakiire.install.roots import Roots

__all__ = ["merge_plans", "merge_reports", "print_plan", "print_report"]


def merge_plans(plans: Iterable[InstallPlan]) -> InstallPlan:
    """One plan holding the ops and the warnings of every plan, in order."""
    from yakiire.install.plan_model import InstallPlan

    joined = tuple(plans)
    return InstallPlan(
        tuple(op for plan in joined for op in plan.ops),
        tuple(warning for plan in joined for warning in plan.warnings),
    )


def merge_reports(reports: Iterable[ApplyReport]) -> ApplyReport:
    """One report holding every outcome, warning and event id of every report, in order."""
    from yakiire.install.apply_report import ApplyReport

    joined = tuple(reports)
    return ApplyReport(
        tuple(outcome for report in joined for outcome in report.outcomes),
        tuple(warning for report in joined for warning in report.warnings),
        tuple(event for report in joined for event in report.event_ids),
        any(report.state_refreshed for report in joined),
    )


def print_plan(plan: InstallPlan, roots: Roots, *, as_json: bool) -> None:
    """Show `plan` (its warnings with it) as spec 4.1 text, or as one line of JSON."""
    from yakiire.install.plan_render import render_plan_json, render_plan_text

    if as_json:
        say_json(json.loads(render_plan_json(plan, roots)))
        return
    for line in render_plan_text(plan, roots).splitlines():
        say(line)


def _warning_json(warning: PlanWarning) -> dict[str, object]:
    return {
        "code": warning.code,
        "agent": warning.agent,
        "item": warning.item,
        "subject": warning.subject,
    }


def _warning_line(warning: PlanWarning) -> str:
    return f"warn     {warning.agent or '-':<8} {warning.code} {warning.subject} ({warning.item})"


def _failure_text(outcome: OpOutcome) -> str:
    return str(outcome.error) if outcome.error is not None else str(outcome.reason)


def _outcome_json(outcome: OpOutcome) -> dict[str, object]:
    op = outcome.op
    return {
        "status": outcome.status,
        "op": op.op,
        "agent": op.agent,
        "kind": op.kind,
        "name": op.name,
        "scope": op.scope,
        "error": _failure_text(outcome) if outcome.status == "failed" else None,
        "code": outcome.error.code if outcome.error is not None else None,
    }


def _outcome_line(outcome: OpOutcome) -> str:
    op = outcome.op
    return f"{outcome.status:<11} {op.agent:<8} {op.kind} {op.name} ({op.scope})"


def _summary(report: ApplyReport) -> str:
    counts = {status: 0 for status in ("applied", "noop", "skipped", "would_apply", "failed")}
    for outcome in report.outcomes:
        counts[outcome.status] += 1
    return (
        f"done: {counts['applied']} applied, {counts['noop']} unchanged, "
        f"{counts['skipped']} skipped, {counts['failed']} failed"
    )


def print_report(report: ApplyReport, *, as_json: bool, quiet: bool = False) -> int:
    """Show what the apply did and return the exit status of the run (`ApplyReport.exit_status`).

    `quiet` leaves out the lines of ops that went well and the summary; failures and warnings are
    always shown.
    """
    status = report.exit_status
    if as_json:
        say_json(
            {
                "outcomes": [_outcome_json(outcome) for outcome in report.outcomes],
                "warnings": [_warning_json(warning) for warning in report.warnings],
                "exit_status": status,
            }
        )
        return status
    for outcome in report.outcomes:
        failed = outcome.status == "failed"
        if failed or not quiet:
            say(_outcome_line(outcome))
        if failed:
            say(f"error: {_failure_text(outcome)}", err=True)
    for warning in report.warnings:
        say(_warning_line(warning))
    if not quiet:
        say(_summary(report))
    return status
