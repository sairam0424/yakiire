"""The findings cap of the instruction rules: one call returns at most `MAX_FINDINGS` findings.

The module states it for every rule and for the two lists the scan reads (`blobs`,
`load_time_commands`). A rule that runs two passes (high and medium for MEM-001, horizontal and
vertical padding for INJ-005, inline and fenced commands for DYN-001) must cap the merged result,
not each pass, and keep the first `MAX_FINDINGS` of the merge in file order. Each text below is
`MAX_FINDINGS` plus a few units long, so a cap that is missing, off by one or taken before the merge
shows as a different count.
"""

from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import MAX_FINDINGS, Severity
from yakiire.security.rules.instruction import (
    dyn_001,
    inj_002,
    inj_003,
    inj_005,
    load_time_commands,
    mem_001,
)
from yakiire.security.rules.view import FileView, RuleFn

EXTRA: Final = 5  # units past the cap
UNITS: Final = MAX_FINDINGS + EXTRA
FIRST_LINES: Final = list(range(1, MAX_FINDINGS + 1))
HIDDEN_LINE: Final = "a\u200bb\n"
COMMENT_LINE: Final = "<!--" + "x" * 40 + "-->\n"
PAD_H_LINE: Final = "c" + " " * 200 + "d\n"
PAD_V_UNIT: Final = "x" + "\n" * 50
HIGH_LINE: Final = "Edit .claude/settings.json\n"
MEDIUM_LINE: Final = "Update AGENTS.md\n"
INLINE_LINE: Final = "!`ls`\n"
FENCE_UNIT: Final = "```!\nls\n```\n"
PAD_V_LINE: Final = 51  # "a", 49 empty lines, then the content the padding pushes out of view


def _skill(text: str) -> FileView:
    return make_view(text, "SKILL.md")


@pytest.mark.parametrize(
    ("rule", "text"),
    [
        pytest.param(inj_002, HIDDEN_LINE * UNITS, id="inj_002"),
        pytest.param(inj_003, COMMENT_LINE * UNITS, id="inj_003"),
        pytest.param(inj_005, PAD_H_LINE * UNITS, id="inj_005-horizontal"),
        pytest.param(inj_005, PAD_V_UNIT * UNITS + "y", id="inj_005-vertical"),
        pytest.param(mem_001, HIGH_LINE * UNITS, id="mem_001-high"),
        pytest.param(mem_001, MEDIUM_LINE * UNITS, id="mem_001-medium"),
    ],
)
def test_a_rule_that_reads_one_kind_of_hit_stops_at_the_findings_cap(
    rule: RuleFn, text: str
) -> None:
    found = rule(make_view(text), make_ctx())
    assert len(found) == MAX_FINDINGS
    assert [each.line for each in found] == sorted(each.line for each in found)


def test_the_cap_of_the_hidden_characters_rule_keeps_the_first_lines() -> None:
    found = inj_002(make_view(HIDDEN_LINE * UNITS), make_ctx())
    assert [each.line for each in found] == FIRST_LINES


def test_the_cap_of_the_comment_rule_keeps_the_first_lines() -> None:
    found = inj_003(make_view(COMMENT_LINE * UNITS), make_ctx())
    assert [each.line for each in found] == FIRST_LINES


def test_padding_along_and_down_a_file_is_capped_after_the_two_passes_are_merged() -> None:
    """The horizontal pass alone fills the cap; the vertical finding comes first in the file, so
    it is kept and the last horizontal finding is the one dropped."""
    text = "a" + "\n" * 50 + "b\n" + PAD_H_LINE * UNITS
    found = inj_005(make_view(text), make_ctx())
    assert len(found) == MAX_FINDINGS
    assert (found[0].note, found[0].line) == ("pad_v", PAD_V_LINE)
    assert {each.note for each in found[1:]} == {"pad_h"}
    assert found[-1].line == PAD_V_LINE + MAX_FINDINGS - 1


def test_a_high_and_a_medium_pass_are_capped_after_the_merge_in_file_order() -> None:
    """20,010 lines, one hit each: the two passes together hold 20,000 of them."""
    found = mem_001(make_view((HIGH_LINE + MEDIUM_LINE) * UNITS), make_ctx())
    assert [each.line for each in found] == FIRST_LINES
    assert (found[0].severity, found[1].severity) == (Severity.HIGH, Severity.MEDIUM)
    assert found[-1].severity is Severity.MEDIUM


def test_inline_commands_alone_stop_at_the_findings_cap() -> None:
    view = _skill(INLINE_LINE * UNITS)
    assert len(load_time_commands(view)) == MAX_FINDINGS
    assert len(dyn_001(view, make_ctx())) == MAX_FINDINGS


def test_fenced_commands_alone_stop_at_the_findings_cap() -> None:
    view = _skill(FENCE_UNIT * UNITS)
    assert len(load_time_commands(view)) == MAX_FINDINGS
    assert len(dyn_001(view, make_ctx())) == MAX_FINDINGS


def test_inline_and_fenced_commands_are_capped_after_the_merge_in_file_order() -> None:
    """Both lists fill the cap on their own (20,010 commands); the first lines are inline ones."""
    view = _skill(INLINE_LINE * UNITS + FENCE_UNIT * UNITS)
    commands = load_time_commands(view)
    assert [each.line for each in commands] == FIRST_LINES
    assert not any(each.fenced for each in commands)
    assert [each.line for each in dyn_001(view, make_ctx())] == FIRST_LINES


def test_a_fence_that_comes_first_is_kept_when_the_merge_is_cut() -> None:
    commands = load_time_commands(_skill(FENCE_UNIT + INLINE_LINE * UNITS))
    assert len(commands) == MAX_FINDINGS
    assert commands[0].fenced
    assert [each.fenced for each in commands[1:]] == [False] * (MAX_FINDINGS - 1)
