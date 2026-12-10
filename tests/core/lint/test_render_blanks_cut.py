"""The two classes of input every verifier round found a gap in, for the text of a run.

Blank-only text (one space, one tab, one newline) in a message, a hint, a path, a note or a name is
shown exactly as it is, with the tab and the newline as visible escapes; and a very long text is
shown whole, because a rule cuts what it quotes and the renderer must never cut it again.
"""

import dataclasses
from typing import Final

import pytest

from tests.core.lint.store_helpers import (
    lint_report,
    rule_finding,
    skill_result,
    stage_report,
    summary,
)
from yakiire.core.lint.models import InternalError
from yakiire.core.lint.render import render_report, render_stages
from yakiire.core.lint.report import StageEntry

CLEAN: Final = summary(errors=0, warnings=0, infos=0, blocking=0, suppressed=0, gate="pass")
BLANKS: Final = [(" ", " "), ("\t", "\\t"), ("\n", "\\n"), ("  ", "  "), (" \t ", " \\t ")]
LONG: Final = 100_000


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_message_is_shown_as_it_is(blank: str, shown: str) -> None:
    result = skill_result(findings=[rule_finding(message=blank, hint=None)], summary_=CLEAN)
    lines = render_report(lint_report(result), max_findings=10).lines
    assert lines[0] == f"skills/demo/SKILL.md:3:5: warn SK-TST-001 {shown}"
    assert len(lines) == 2


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_hint_is_shown_as_it_is(blank: str, shown: str) -> None:
    result = skill_result(findings=[rule_finding(hint=blank)], summary_=CLEAN)
    lines = render_report(lint_report(result), max_findings=10).lines
    assert lines[1] == f"  hint: {shown}"
    assert len(lines) == 3


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_path_is_shown_as_it_is(blank: str, shown: str) -> None:
    result = skill_result(findings=[rule_finding(file=blank, hint=None)], summary_=CLEAN)
    lines = render_report(lint_report(result), max_findings=10).lines
    assert lines[0] == f"{shown}:3:5: warn SK-TST-001 a message"


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_note_is_shown_as_it_is(blank: str, shown: str) -> None:
    report = dataclasses.replace(lint_report(skill_result(summary_=CLEAN)), notes=(blank,))
    assert render_report(report, max_findings=10).notes == (f"note: {shown}",)


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_internal_error_is_shown_as_it_is(blank: str, shown: str) -> None:
    error = InternalError("SK-TST-001", blank, blank)
    report = dataclasses.replace(
        lint_report(skill_result(summary_=CLEAN)), internal_errors=(error,)
    )
    assert render_report(report, max_findings=10).notes == (
        f"note: rule SK-TST-001 failed on {shown}: {shown}",
    )


@pytest.mark.parametrize(("blank", "shown"), BLANKS)
def test_a_blank_only_name_is_shown_as_it_is(blank: str, shown: str) -> None:
    (line,) = render_stages([StageEntry("s", blank, stage_report())]).lines
    assert line.startswith(f"{shown}  stage1 ")


def test_a_very_long_message_is_shown_whole() -> None:
    message = "m" * LONG
    result = skill_result(findings=[rule_finding(message=message, hint=None)], summary_=CLEAN)
    lines = render_report(lint_report(result), max_findings=10).lines
    assert lines[0] == f"skills/demo/SKILL.md:3:5: warn SK-TST-001 {message}"


def test_a_very_long_hint_is_shown_whole() -> None:
    hint = "h" * LONG
    result = skill_result(findings=[rule_finding(hint=hint)], summary_=CLEAN)
    assert render_report(lint_report(result), max_findings=10).lines[1] == f"  hint: {hint}"


def test_a_very_long_path_is_shown_whole() -> None:
    name = "p" * LONG
    result = skill_result(findings=[rule_finding(file=name, hint=None)], summary_=CLEAN)
    assert render_report(lint_report(result), max_findings=10).lines[0].startswith(f"{name}:3:5:")


def test_a_very_long_note_is_shown_whole() -> None:
    report = dataclasses.replace(lint_report(skill_result(summary_=CLEAN)), notes=("n" * LONG,))
    assert render_report(report, max_findings=10).notes == (f"note: {'n' * LONG}",)


def test_a_very_long_name_is_shown_whole() -> None:
    (line,) = render_stages([StageEntry("s", "x" * LONG, stage_report())]).lines
    assert line.startswith("x" * LONG + "  stage1 ")


def test_a_message_of_a_single_character_is_not_taken_for_blank() -> None:
    result = skill_result(findings=[rule_finding(message="x", hint=None)], summary_=CLEAN)
    assert render_report(lint_report(result), max_findings=10).lines[0].endswith(" SK-TST-001 x")
