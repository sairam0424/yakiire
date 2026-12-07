"""The text of `lint check`, `lint rules`, `lint explain` and `lint stages` (S01 4.1).

A finding is one line, `<path>:<line>:<col>: <severity> <rule_id> <message>`, with ` [blocking at
<tier>]` after a warn that blocks (the tier of the run) and ` [suppressed]` after one a comment
silenced, and an indented `hint:` line when it has one. The last line counts everything:
`N skill(s), E error(s), W warning(s), I info(s); blocking B; gate PASS|FAIL (tier T)`, with
`, P plugin(s)` after the skills when a plugin root was checked. `--max-findings` cuts the printed
findings, never the counts, and the note that says so goes to the notes (stderr), as does every
note of the run. Every path, message, hint and name the author controls is shown through
`printable`.
"""

import dataclasses
from typing import Final

import pytest

from tests.core.lint.store_helpers import (
    lint_report,
    rule_finding,
    skill_result,
    summary,
)
from yakiire.core.lint.models import (
    Finding,
    InternalError,
    LintReport,
    SkillResult,
    Summary,
)
from yakiire.core.lint.render import (
    RenderedText,
    render_notes,
    render_report,
)
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.terminal import printable

CLEAN: Final = summary(
    errors=0, warnings=0, infos=0, blocking=0, suppressed=0, gate="pass", rules_applicable=44
)
UNSAFE: Final = "evil\x1b[2J‮ \x07end"
FORBIDDEN: Final = frozenset(
    [chr(code) for code in (*range(0, 9), *range(0x0B, 0x20), *range(0x7F, 0xA0))]
    + [
        chr(code)
        for code in (*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2066, 0x206A))
    ]
)


def _report(*results: SkillResult, tier: Tier = "domain") -> LintReport:
    return lint_report(*results, tier=tier, coverage="complete")


def _one(*findings: Finding, tier: Tier = "domain", counts: Summary = CLEAN) -> LintReport:
    return _report(skill_result(findings=findings, summary_=counts), tier=tier)


def _lines(report: LintReport, limit: int = 200) -> tuple[str, ...]:
    return render_report(report, max_findings=limit).lines


def _is_safe(text: str) -> bool:
    return not any(char in FORBIDDEN for char in text)


# --- a finding line ----------------------------------------------------------------------------


def test_a_finding_is_one_line_with_path_position_severity_rule_and_message() -> None:
    report = _one(rule_finding("SK-TST-001", "warn", hint=None))
    assert _lines(report)[0] == "skills/demo/SKILL.md:3:5: warn SK-TST-001 a message"


def test_a_hint_is_an_indented_line_below_the_finding() -> None:
    lines = _lines(_one(rule_finding("SK-TST-001", "error", hint="do this instead")))
    assert lines[:2] == (
        "skills/demo/SKILL.md:3:5: error SK-TST-001 a message",
        "  hint: do this instead",
    )


def test_no_hint_means_no_hint_line() -> None:
    lines = _lines(_one(rule_finding(hint=None), rule_finding("SK-TST-002", hint=None)))
    assert len(lines) == 3 and not any("hint" in line for line in lines)


def test_an_empty_hint_still_prints_its_line() -> None:
    assert _lines(_one(rule_finding(hint="")))[1] == "  hint: "


def test_each_severity_is_written_as_it_is() -> None:
    lines = _lines(
        _one(
            rule_finding("SK-TST-001", "error", hint=None),
            rule_finding("SK-TST-002", "warn", hint=None),
            rule_finding("SK-TST-003", "info", hint=None),
        )
    )
    assert [line.split(" ")[1] for line in lines[:3]] == ["error", "warn", "info"]


def test_a_blocking_warn_ends_with_the_tier_of_the_run() -> None:
    report = _one(rule_finding("SK-TST-001", "warn", hint=None, blocking=True), tier="core")
    assert _lines(report)[0].endswith("a message [blocking at core]")
    report = _one(rule_finding("SK-TST-001", "warn", hint=None, blocking=True), tier="always-on")
    assert _lines(report)[0].endswith("a message [blocking at always-on]")


def test_a_blocking_error_has_no_suffix() -> None:
    report = _one(rule_finding("SK-TST-001", "error", hint=None, blocking=True), tier="core")
    assert _lines(report)[0].endswith("a message")


def test_a_warn_that_does_not_block_has_no_suffix() -> None:
    report = _one(rule_finding("SK-TST-001", "warn", hint=None, blocking=False), tier="core")
    assert _lines(report)[0].endswith("a message")


def test_an_info_has_no_suffix() -> None:
    report = _one(rule_finding("SK-TST-001", "info", hint=None, blocking=False))
    assert _lines(report)[0].endswith("a message")


def test_a_suppressed_finding_is_shown_and_says_so() -> None:
    report = _one(rule_finding("SK-TST-001", "warn", hint=None, suppressed=True), tier="core")
    assert _lines(report)[0] == "skills/demo/SKILL.md:3:5: warn SK-TST-001 a message [suppressed]"


def test_the_findings_of_a_result_keep_the_order_the_result_holds() -> None:
    report = _one(
        rule_finding("SK-TST-002", hint=None, line=9),
        rule_finding("SK-TST-001", hint=None, line=2),
    )
    assert [line.split(" ")[2] for line in _lines(report)[:2]] == ["SK-TST-002", "SK-TST-001"]


def test_the_findings_of_two_results_follow_each_other_in_report_order() -> None:
    first = skill_result("skills/a", findings=[rule_finding(file="skills/a/SKILL.md", hint=None)])
    second = skill_result("skills/b", findings=[rule_finding(file="skills/b/SKILL.md", hint=None)])
    lines = _lines(_report(first, second))
    assert lines[0].startswith("skills/a/SKILL.md:") and lines[1].startswith("skills/b/SKILL.md:")


def test_the_position_is_line_then_column() -> None:
    report = _one(rule_finding(hint=None, line=12, col=34))
    assert _lines(report)[0].startswith("skills/demo/SKILL.md:12:34: ")


# --- the summary line --------------------------------------------------------------------------


def test_the_summary_of_a_skill_with_one_error() -> None:
    counts = summary(errors=1, warnings=0, infos=0, blocking=1, gate="fail")
    assert _lines(_one(counts=counts))[-1] == (
        "1 skill, 1 error, 0 warnings, 0 infos; blocking 1; gate FAIL (tier domain)"
    )


def test_the_summary_of_a_skill_with_three_warnings_at_tier_core() -> None:
    counts = summary(errors=0, warnings=3, infos=0, blocking=3, gate="fail")
    assert _lines(_one(counts=counts, tier="core"))[-1] == (
        "1 skill, 0 errors, 3 warnings, 0 infos; blocking 3; gate FAIL (tier core)"
    )


def test_the_summary_is_plural_for_everything_but_one() -> None:
    counts = summary(errors=2, warnings=1, infos=1, blocking=0, gate="pass")
    assert _lines(_one(counts=counts))[-1] == (
        "1 skill, 2 errors, 1 warning, 1 info; blocking 0; gate PASS (tier domain)"
    )
    counts = summary(errors=0, warnings=2, infos=2, blocking=0, gate="pass")
    assert _lines(_one(counts=counts))[-1] == (
        "1 skill, 0 errors, 2 warnings, 2 infos; blocking 0; gate PASS (tier domain)"
    )


def test_the_summary_adds_up_every_result() -> None:
    first = skill_result(
        "a", summary_=summary(errors=1, warnings=2, infos=3, blocking=4, gate="pass")
    )
    second = skill_result(
        "b", summary_=summary(errors=5, warnings=6, infos=7, blocking=8, gate="pass")
    )
    third = skill_result("c", summary_=summary(errors=0, warnings=0, infos=0, blocking=0))
    assert _lines(_report(first, second, third))[-1] == (
        "3 skills, 6 errors, 8 warnings, 10 infos; blocking 12; gate FAIL (tier domain)"
    )


def test_the_gate_fails_when_one_result_fails_and_passes_when_none_does() -> None:
    passing = skill_result("a", summary_=summary(gate="pass"))
    failing = skill_result("b", summary_=summary(gate="fail"))
    assert _lines(_report(passing, passing))[-1].endswith("gate PASS (tier domain)")
    assert _lines(_report(passing, failing))[-1].endswith("gate FAIL (tier domain)")
    assert _lines(_report(failing, passing))[-1].endswith("gate FAIL (tier domain)")


def test_plugin_roots_are_counted_apart_after_the_skills() -> None:
    skill = skill_result("skills/a", summary_=CLEAN)
    plugin = skill_result("plug", scope="plugin", name=None, summary_=CLEAN)
    assert _lines(_report(skill, plugin))[-1] == (
        "1 skill, 1 plugin, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)"
    )
    two = skill_result("plug2", scope="plugin", name=None, summary_=CLEAN)
    assert _lines(_report(skill, plugin, two))[-1].startswith("1 skill, 2 plugins, 0 errors")


def test_a_run_of_only_a_plugin_root_says_zero_skills() -> None:
    plugin = skill_result("plug", scope="plugin", name=None, summary_=CLEAN)
    assert _lines(_report(plugin))[-1].startswith("0 skills, 1 plugin, ")


def test_the_findings_of_a_plugin_result_are_listed_like_the_others() -> None:
    plugin = skill_result(
        "plug",
        scope="plugin",
        name=None,
        findings=[
            rule_finding("SK-SEC-001", "error", file="plug/.mcp.json", line=1, col=1, hint=None)
        ],
        summary_=summary(errors=1, warnings=0, infos=0, blocking=1, gate="fail"),
    )
    lines = _lines(_report(plugin))
    assert lines[0] == "plug/.mcp.json:1:1: error SK-SEC-001 a message"


def test_a_run_with_no_result_has_only_the_summary() -> None:
    assert _lines(_report()) == (
        "0 skills, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)",
    )


def test_the_summary_is_the_last_line_after_the_findings() -> None:
    lines = _lines(_one(rule_finding(hint="h"), rule_finding("SK-TST-002", hint=None)))
    assert len(lines) == 4 and lines[-1].startswith("1 skill, ")
    assert not any(line.startswith("1 skill") for line in lines[:-1])


# --- --max-findings ----------------------------------------------------------------------------


def _many(count: int) -> LintReport:
    found = [rule_finding("SK-TST-001", hint="h", line=index + 1) for index in range(count)]
    return _one(*found, counts=summary(errors=0, warnings=count, infos=0, blocking=0, gate="pass"))


def test_findings_over_the_limit_are_cut_and_the_summary_still_counts_all() -> None:
    rendered = render_report(_many(5), max_findings=2)
    finding_lines = [line for line in rendered.lines if "SK-TST-001" in line]
    assert [line.split(":")[1] for line in finding_lines] == ["1", "2"]
    assert rendered.lines[-1].startswith("1 skill, 0 errors, 5 warnings")
    assert rendered.notes == (
        "note: showing the first 2 of 5 findings (--max-findings 2); "
        "the summary counts all of them",
    )


def test_a_hint_line_does_not_count_against_the_limit() -> None:
    rendered = render_report(_many(3), max_findings=2)
    assert [line for line in rendered.lines if line.startswith("  hint:")] == ["  hint: h"] * 2
    assert len(rendered.lines) == 5


def test_a_limit_of_zero_shows_no_finding_and_says_so() -> None:
    rendered = render_report(_many(2), max_findings=0)
    assert len(rendered.lines) == 1
    assert rendered.notes == (
        "note: showing the first 0 of 2 findings (--max-findings 0); "
        "the summary counts all of them",
    )


def test_a_limit_equal_to_the_number_of_findings_cuts_nothing() -> None:
    rendered = render_report(_many(3), max_findings=3)
    assert len(rendered.lines) == 7 and rendered.notes == ()


def test_a_limit_above_the_number_of_findings_cuts_nothing() -> None:
    rendered = render_report(_many(3), max_findings=4)
    assert len(rendered.lines) == 7 and rendered.notes == ()


def test_a_limit_one_below_the_number_of_findings_cuts_the_last_one() -> None:
    rendered = render_report(_many(3), max_findings=2)
    assert len(rendered.lines) == 5
    assert "showing the first 2 of 3 findings" in rendered.notes[0]


def test_the_limit_counts_across_results() -> None:
    first = skill_result(
        "a", findings=[rule_finding(hint=None, line=1), rule_finding(hint=None, line=2)]
    )
    second = skill_result("b", findings=[rule_finding(hint=None, line=3)])
    rendered = render_report(_report(first, second), max_findings=3)
    assert [line.split(":")[1] for line in rendered.lines[:3]] == ["1", "2", "3"]
    cut = render_report(_report(first, second), max_findings=1)
    assert [line.split(":")[1] for line in cut.lines[:-1]] == ["1"]
    assert "showing the first 1 of 3" in cut.notes[0]


def test_the_thousands_of_a_note_are_written_without_a_separator() -> None:
    rendered = render_report(_many(1500), max_findings=1000)
    assert rendered.notes == (
        "note: showing the first 1000 of 1500 findings (--max-findings 1000); "
        "the summary counts all of them",
    )


# --- the notes of the run ----------------------------------------------------------------------


def test_the_notes_of_the_report_become_notes_of_the_text() -> None:
    report = dataclasses.replace(_one(), notes=("first thing", "second thing"))
    assert render_report(report, max_findings=10).notes == (
        "note: first thing",
        "note: second thing",
    )


def test_a_cut_note_comes_after_the_notes_of_the_report() -> None:
    report = dataclasses.replace(_many(3), notes=("from the run",))
    notes = render_report(report, max_findings=1).notes
    assert notes[0] == "note: from the run" and "showing the first 1 of 3" in notes[1]


def test_an_internal_error_is_a_note() -> None:
    error = InternalError("SK-TST-001", "skills/demo/SKILL.md", "ValueError: boom")
    report = dataclasses.replace(_one(), internal_errors=(error,))
    assert render_report(report, max_findings=10).notes == (
        "note: rule SK-TST-001 failed on skills/demo/SKILL.md: ValueError: boom",
    )


def test_two_internal_errors_are_two_notes_in_order() -> None:
    errors = (
        InternalError("SK-TST-001", "a/SKILL.md", "ValueError: one"),
        InternalError("SK-TST-002", "b/SKILL.md", "KeyError: two"),
    )
    notes = render_report(dataclasses.replace(_one(), internal_errors=errors), max_findings=1).notes
    assert [note.split(" ")[2] for note in notes] == ["SK-TST-001", "SK-TST-002"]


def test_a_clean_report_has_no_notes() -> None:
    assert render_report(_one(), max_findings=10).notes == ()


# --- text that the author controls -------------------------------------------------------------


def test_the_path_the_message_and_the_hint_are_shown_escaped() -> None:
    hostile = rule_finding(
        "SK-TST-001", "warn", message=UNSAFE, hint=UNSAFE, file=f"skills/{UNSAFE}/SKILL.md"
    )
    lines = _lines(_one(hostile))
    assert len(lines) == 3
    assert all(_is_safe(line) for line in lines)
    escaped = printable(UNSAFE)
    assert lines[0] == f"skills/{escaped}/SKILL.md:3:5: warn SK-TST-001 {escaped}"
    assert lines[1] == f"  hint: {escaped}"


def test_a_newline_in_a_message_cannot_forge_a_second_finding() -> None:
    forged = "real\nother/SKILL.md:1:1: error SK-FM-001 forged"
    lines = _lines(_one(rule_finding(message=forged, hint=None)))
    assert len(lines) == 2
    assert lines[0].endswith("real\\nother/SKILL.md:1:1: error SK-FM-001 forged")


def test_a_carriage_return_and_a_tab_are_escaped_too() -> None:
    lines = _lines(_one(rule_finding(message="a\rb\tc", hint="d\re")))
    assert lines[0].endswith("a\\rb\\tc") and lines[1] == "  hint: d\\re"


def test_the_notes_and_the_internal_errors_are_shown_escaped() -> None:
    error = InternalError("SK-TST-001", f"skills/{UNSAFE}/SKILL.md", f"ValueError: {UNSAFE}")
    report = dataclasses.replace(_one(), notes=(f"look: {UNSAFE}",), internal_errors=(error,))
    notes = render_report(report, max_findings=10).notes
    assert len(notes) == 2 and all(_is_safe(note) for note in notes)
    assert notes[0] == f"note: look: {printable(UNSAFE)}"
    assert printable(UNSAFE) in notes[1]


def test_every_forbidden_character_of_the_matrix_is_escaped_in_a_finding() -> None:
    every = "".join(sorted(FORBIDDEN))
    lines = _lines(_one(rule_finding(message=every, hint=every, file=every)))
    assert len(lines) == 3 and all(_is_safe(line) for line in lines)


# --- RenderedText ------------------------------------------------------------------------------


def test_rendered_text_joins_its_lines_with_newlines() -> None:
    made = RenderedText(("one", "two"), ("note: x",))
    assert made.stdout == "one\ntwo"
    assert made.notes == ("note: x",)
    assert RenderedText(("only",)).notes == ()


def test_rendered_text_is_frozen_and_slotted() -> None:
    made = RenderedText(("one",))
    assert not hasattr(made, "__dict__")
    for name in ("lines", "notes"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(made, name, ())


# --- the notes alone ---------------------------------------------------------------------------


def test_the_notes_alone_are_the_notes_of_the_report_then_its_internal_errors() -> None:
    error = InternalError("SK-TST-001", "skills/demo/SKILL.md", "ValueError: boom")
    report = dataclasses.replace(_many(3), notes=("from the run",), internal_errors=(error,))
    assert render_notes(report) == (
        "note: from the run",
        "note: rule SK-TST-001 failed on skills/demo/SKILL.md: ValueError: boom",
    )
    assert render_report(report, max_findings=1).notes[:2] == render_notes(report)


def test_the_notes_alone_have_no_cut_note_and_no_notes_when_the_run_has_none() -> None:
    assert render_notes(_many(3)) == ()


# --- the limit ---------------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [-1, -200])
def test_a_negative_limit_is_a_value_error_that_says_so(limit: int) -> None:
    with pytest.raises(ValueError, match=f"max_findings must not be negative, got {limit}"):
        render_report(_one(), max_findings=limit)


def test_a_rule_id_with_a_control_code_is_shown_escaped_in_a_finding_and_in_a_note() -> None:
    hostile = "SK-TST-001\x1b[2J"
    lines = _lines(_one(rule_finding(hostile, hint=None)))
    assert lines[0] == "skills/demo/SKILL.md:3:5: warn SK-TST-001\\x1b[2J a message"
    error = InternalError(hostile, "skills/demo/SKILL.md", "ValueError: boom")
    notes = render_notes(dataclasses.replace(_one(), internal_errors=(error,)))
    assert notes == (
        "note: rule SK-TST-001\\x1b[2J failed on skills/demo/SKILL.md: ValueError: boom",
    )
