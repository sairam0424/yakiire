"""SK-WF-001 to SK-WF-004: is the body a procedure that can be followed and checked (S01 5.5).

WF-001 wants numbered steps, 1 to n, of at most three actions each and each with a soft-verify cue
(Uber's first check); WF-002 wants a concrete command in every step and a check of its result after
it (the second); WF-003 wants an error-recovery section with a table of at least two rows whose fix
says more than "try again" (the third); WF-004 is an info that asks a procedure of five steps or
more for a checklist and a body of more than 100 lines for a Gotchas heading. They are string
heuristics, advisory below tier core: the reading of the body is in `workflow_steps`, which this
module only turns into findings.

A skill whose `metadata` holds `yakiire.kind: reference` has no procedure, so none of the four
applies (`n/a`, D-S01-11). A body with no steps fails WF-001 and WF-002 once, at line 1, column 1.
A finding about a step is at column 1 of its first line and covers the lines of the step, so a
`yakiire:ignore` comment inside the step suppresses it; a numbering finding is at the first step of
its numbered run and only a comment on that line suppresses it; the absence of steps, of the
section, of a checklist and of a Gotchas heading is at line 1, column 1 (WF-003 is file-scoped, so
a comment anywhere in the body suppresses all of its findings). No finding shows a word of the
author: a step is named by its place, so a heading or a step of any length changes nothing printed.
A body over the cap of `workflow_steps` gives no verdict (the rules raise `WorkflowBodyTooLarge`,
the engine records an internal error and the run is partial).
"""

from collections.abc import Iterable, Iterator, Mapping
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, NotApplicable, Rule, SkillFacts
from yakiire.core.lint.rules.bounded import capped, located_body
from yakiire.core.lint.rules.common import finding, skill_rule
from yakiire.core.lint.rules.fields import file_finding, skill_file
from yakiire.core.lint.rules.workflow_steps import (
    MAX_FOUND_NUMBERS,
    WF_CHECKLIST_MIN_STEPS,
    WF_LONG_BODY_LINES,
    NumberRun,
    Step,
    StepExtraction,
    count_actions,
    error_table_state,
    extract_steps,
    find_command,
    has_checklist,
    has_gotchas_heading,
    has_result_check,
    has_verify_cue,
)
from yakiire.core.skillfmt.constants import MAX_ACTIONS_PER_STEP, MIN_TABLE_DATA_ROWS
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.core.skillfmt.tokens import count_lines

KIND_KEY: Final = "yakiire.kind"
REFERENCE_KIND: Final = "reference"

NO_STEPS: Final = "no numbered steps found"
NO_STEPS_HINT: Final = "write the procedure as a numbered list or as Step 1, Step 2 headings"
NUMBERING_HINT: Final = "number the steps 1, 2, 3 in order, with no gaps"
ACTIONS_HINT: Final = "split the step so that each one asks for a single thing"
CUE_HINT: Final = "say how to tell the step worked, for example 'Expect ...' or 'Confirm that ...'"
COMMAND_HINT: Final = "put the command in a bash code block"
RESULT_HINT: Final = (
    "after the command, say what the result should be, for example 'Expect exit code 0'"
)
SECTION_MESSAGE: Final = "no error-recovery section with a table of failures and fixes"
SECTION_HINT: Final = (
    "add an 'Error recovery' heading followed by a table with a Failure and a Fix column"
)
NO_TABLE_MESSAGE: Final = "the error-recovery section has no table of failures and fixes"
NO_TABLE_HINT: Final = "add a table with a Failure and a Fix column under the heading"
ROWS_HINT: Final = (
    "give each row a failure and a fix of at least two words; 'try again' does not count"
)
CHECKLIST_HINT: Final = "add a checklist the model can tick off, one - [ ] line for each step"
GOTCHAS_HINT: Final = "add a Gotchas heading for the pitfalls and the mistakes seen so far"
ELLIPSIS: Final = ", ..."


def _require_procedure(parsed: ParsedSkill) -> None:
    """Raise NotApplicable for a skill that declares itself a reference (D-S01-11)."""
    metadata = (parsed.frontmatter or {}).get("metadata")
    if isinstance(metadata, Mapping) and metadata.get(KIND_KEY) == REFERENCE_KIND:
        raise NotApplicable


def _steps_of(facts: SkillFacts) -> StepExtraction:
    _require_procedure(facts.parsed)
    body, first_line = located_body(facts.parsed)
    return extract_steps(body, first_line)


def _no_steps(parsed: ParsedSkill, rule_id: str) -> Finding:
    return file_finding(parsed, rule_id, "warn", NO_STEPS, "no_steps", hint=NO_STEPS_HINT)


def _step_finding(
    parsed: ParsedSkill,
    rule_id: str,
    step: Step,
    message: str,
    reason: str,
    hint: str,
    count: int | None = None,
) -> Finding:
    data: dict[str, object] = {"step": step.ordinal, "reason": reason}
    if count is not None:
        data["count"] = count
    return finding(
        rule_id,
        "warn",
        f"step {step.ordinal}: {message}",
        file=skill_file(parsed),
        line=step.line,
        col=1,
        hint=hint,
        data=data,
        span=(step.line, step.last_line),
    )


# --- SK-WF-001: numbered, small, checkable steps ------------------------------------------------


def wf_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-WF-001: the steps are numbered 1 to n, have at most three actions and a verify cue."""
    found = _steps_of(facts)
    if not found.steps:
        return (_no_steps(facts.parsed, "SK-WF-001"),)
    return capped(_wf_001_findings(facts.parsed, found))


def _wf_001_findings(parsed: ParsedSkill, found: StepExtraction) -> Iterator[Finding]:
    for run in found.runs:
        if run.numbers != tuple(range(1, len(run.numbers) + 1)):
            yield _numbering_finding(parsed, run)
    for step in found.steps:
        actions = count_actions(step)
        if actions > MAX_ACTIONS_PER_STEP:
            message = f"{actions} actions; at most {MAX_ACTIONS_PER_STEP} are allowed"
            yield _step_finding(
                parsed, "SK-WF-001", step, message, "too_many_actions", ACTIONS_HINT, actions
            )
        if not has_verify_cue(step):
            yield _step_finding(
                parsed, "SK-WF-001", step, "no soft-verify cue", "no_verify_cue", CUE_HINT
            )


def _numbering_finding(parsed: ParsedSkill, run: NumberRun) -> Finding:
    shown = run.numbers[:MAX_FOUND_NUMBERS]
    cut = len(run.numbers) > MAX_FOUND_NUMBERS
    listed = ", ".join(map(str, shown)) + (ELLIPSIS if cut else "")
    data: dict[str, object] = {"reason": "numbering", "found": shown}
    if cut:
        data["count"] = len(run.numbers)
    return finding(
        "SK-WF-001",
        "warn",
        f"the steps are numbered {listed}; they must be numbered 1 to {len(run.numbers)}",
        file=skill_file(parsed),
        line=run.line,
        col=1,
        hint=NUMBERING_HINT,
        data=data,
    )


# --- SK-WF-002: a command and a check of its result ---------------------------------------------


def wf_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-WF-002: every step has a concrete command and a result check after the first one."""
    found = _steps_of(facts)
    if not found.steps:
        return (_no_steps(facts.parsed, "SK-WF-002"),)
    return capped(_wf_002_findings(facts.parsed, found.steps))


def _wf_002_findings(parsed: ParsedSkill, steps: Iterable[Step]) -> Iterator[Finding]:
    for step in steps:
        command = find_command(step)
        if command is None:
            yield _step_finding(
                parsed, "SK-WF-002", step, "no concrete command", "no_command", COMMAND_HINT
            )
        elif not has_result_check(step, command):
            message = "no result check after the command"
            yield _step_finding(parsed, "SK-WF-002", step, message, "no_result_check", RESULT_HINT)


# --- SK-WF-003: an error-recovery table ---------------------------------------------------------


def wf_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-WF-003: an error-recovery section holds a table with at least two valid rows."""
    parsed = facts.parsed
    _require_procedure(parsed)
    body, first_line = located_body(parsed)
    state = error_table_state(body, first_line)
    if state.kind == "ok":
        return ()
    if state.kind == "no_section":
        return (
            file_finding(
                parsed,
                "SK-WF-003",
                "warn",
                SECTION_MESSAGE,
                "no_error_recovery_section",
                hint=SECTION_HINT,
            ),
        )
    if state.kind == "no_table":
        return (
            finding(
                "SK-WF-003",
                "warn",
                NO_TABLE_MESSAGE,
                file=skill_file(parsed),
                line=state.line,
                hint=NO_TABLE_HINT,
                data={"reason": "no_table"},
            ),
        )
    message = (
        f"valid rows in the error-recovery table: {state.valid} of {state.total}; "
        f"at least {MIN_TABLE_DATA_ROWS} are needed"
    )
    return (
        finding(
            "SK-WF-003",
            "warn",
            message,
            file=skill_file(parsed),
            line=state.line,
            hint=ROWS_HINT,
            data={"reason": "too_few_valid_rows", "valid": state.valid, "total": state.total},
        ),
    )


# --- SK-WF-004: a checklist and a Gotchas heading -----------------------------------------------


def wf_004(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-WF-004: five steps or more have a checklist, and more than 100 lines a Gotchas heading."""
    parsed = facts.parsed
    steps = _steps_of(facts).steps
    body, _ = located_body(parsed)
    found: list[Finding] = []
    if len(steps) >= WF_CHECKLIST_MIN_STEPS and not has_checklist(body):
        found.append(
            file_finding(
                parsed,
                "SK-WF-004",
                "info",
                f"{len(steps)} steps and no - [ ] checklist",
                "no_checklist",
                hint=CHECKLIST_HINT,
                extra={"steps": len(steps)},
            )
        )
    lines = count_lines(body)
    if lines > WF_LONG_BODY_LINES and not has_gotchas_heading(body):
        found.append(
            file_finding(
                parsed,
                "SK-WF-004",
                "info",
                f"the body has {lines} lines and no Gotchas section",
                "no_gotchas",
                hint=GOTCHAS_HINT,
                extra={"lines": lines, "limit": WF_LONG_BODY_LINES},
            )
        )
    return tuple(found)


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-WF-001", wf_001, needs="body"),
    skill_rule("SK-WF-002", wf_002, needs="body"),
    skill_rule("SK-WF-003", wf_003, needs="body"),
    skill_rule("SK-WF-004", wf_004, needs="body"),
)
