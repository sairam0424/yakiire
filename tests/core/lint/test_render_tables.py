"""The rules table, the explanation of one rule and the stage lines (S01 4.1).

`lint rules` prints `ID  SEVERITY  BLOCKS-AT  TAGS  TITLE`: columns padded to the widest value, two
spaces between them, the title last and never padded, so no line ends in a blank. `lint explain`
prints the id and title, then one labelled line each for severity, tier, tags, scope, the severities
of other targets, the rationale, the failing and the passing example, the fix and the citations.
`lint stages` prints one line per skill with the three stages of its loading.
"""

import dataclasses
from typing import Final

import pytest

from tests.core.lint.helpers import spec
from tests.core.lint.store_helpers import stage_report
from yakiire.core.lint.catalog import BY_ID, CATALOG
from yakiire.core.lint.render import render_explain, render_rules, render_stages
from yakiire.core.lint.report import StageEntry
from yakiire.core.skillfmt.constants import TIERS
from yakiire.core.skillfmt.models import (
    ResourceFile,
    Stage1Report,
    Stage2Report,
    Stage3Report,
    StageReport,
)
from yakiire.core.terminal import printable

SEP: Final = "  "
TWO_RULES: Final = (
    spec("SK-TST-001", "warn", "core", tags=("@ours",)),
    spec("SK-TST-002", "error", None, tags=("@spec", "@ours")),
)


def _stage1(*, tokens: int = 33, effective: int | None = None, size: int = 131) -> Stage1Report:
    return Stage1Report(
        name_chars=10,
        description_chars=119,
        when_to_use_chars=0,
        listing_text_bytes=size,
        tokens=tokens,
        effective_tokens=tokens if effective is None else effective,
        claude_code_truncated=False,
    )


def _stages(
    *,
    stage1: Stage1Report | None = None,
    stage2: Stage2Report | None = None,
    files: int = 0,
    with_stage1: bool = True,
    with_stage2: bool = True,
) -> StageReport:
    listed = tuple(ResourceFile(f"scripts/{n}.sh", "scripts", 5, 1, 2, False) for n in range(files))
    return StageReport(
        stage1=(stage1 or _stage1()) if with_stage1 else None,
        stage2=(stage2 or Stage2Report(8, 4, 106, 27)) if with_stage2 else None,
        stage3=Stage3Report(listed),
    )


# --- the rules table ---------------------------------------------------------------------------


def test_the_table_pads_each_column_to_its_widest_value() -> None:
    lines = render_rules(TWO_RULES).lines
    assert lines == (
        "ID" + " " * 10 + "SEVERITY" + SEP + "BLOCKS-AT" + SEP + "TAGS" + " " * 9 + "TITLE",
        "SK-TST-001"
        + SEP
        + "warn"
        + " " * 6
        + "core"
        + " " * 7
        + "@ours"
        + " " * 8
        + "synthetic rule SK-TST-001",
        "SK-TST-002"
        + SEP
        + "error"
        + " " * 5
        + "-"
        + " " * 10
        + "@spec,@ours"
        + SEP
        + "synthetic rule SK-TST-002",
    )


def test_a_blocks_at_of_none_is_a_dash_and_tags_are_joined_by_commas() -> None:
    row = render_rules(TWO_RULES).lines[2].split()
    assert row[:4] == ["SK-TST-002", "error", "-", "@spec,@ours"]


def test_the_title_is_last_and_no_line_ends_in_a_blank() -> None:
    lines = render_rules(CATALOG).lines
    assert all(line == line.rstrip() for line in lines)


def test_a_column_is_as_wide_as_its_header_when_every_value_is_shorter() -> None:
    one = (spec("SK-TST-001", "info", None, tags=("@ours",)),)
    header = render_rules(one).lines[0]
    assert header.startswith("ID" + " " * 10 + "SEVERITY" + SEP + "BLOCKS-AT" + SEP + "TAGS")


def test_a_table_of_no_rule_is_the_header_alone() -> None:
    assert render_rules(()).lines == ("ID  SEVERITY  BLOCKS-AT  TAGS  TITLE",)


def test_the_whole_catalog_is_a_header_and_46_rows_in_the_order_given() -> None:
    lines = render_rules(CATALOG).lines
    assert len(lines) == 47
    assert lines[0].split() == ["ID", "SEVERITY", "BLOCKS-AT", "TAGS", "TITLE"]
    assert [line.split()[0] for line in lines[1:]] == [item.id for item in CATALOG]


def test_a_row_of_the_catalog_has_the_values_of_its_rule() -> None:
    lines = render_rules(CATALOG).lines
    row = next(line for line in lines if line.startswith("SK-SEC-001"))
    cells = row.split()
    assert cells[1:4] == ["error", "-", "@uber,@ours"]
    assert row.endswith(BY_ID["SK-SEC-001"].title)
    warn = next(line for line in lines if line.startswith("SK-WF-003")).split()
    assert warn[1:4] == ["warn", "core", "@uber"]


def test_a_table_has_no_notes() -> None:
    assert render_rules(CATALOG).notes == ()


def test_the_catalog_prose_holds_nothing_a_terminal_would_act_on() -> None:
    """The tables and explanations print the catalog as it is, so it must be safe as it is."""
    for item in CATALOG:
        texts = [item.title, item.rationale, item.fix, item.example_fail, item.example_pass]
        for text in (*texts, *item.citations):
            assert printable(text.replace("\\", "")) == text.replace("\\", ""), item.id


# --- one rule ----------------------------------------------------------------------------------


def test_an_explanation_has_a_labelled_line_for_each_part_of_the_rule() -> None:
    item = BY_ID["SK-WF-003"]
    lines = render_explain(item).lines
    assert lines == (
        f"SK-WF-003  {item.title}",
        "severity: warn",
        "blocks at: core",
        f"tags: {', '.join(item.tags)}",
        "scope: skill",
        f"rationale: {item.rationale}",
        f"fail example: {item.example_fail}",
        f"pass example: {item.example_pass}",
        f"fix: {item.fix}",
        f"citations: {', '.join(item.citations)}",
    )


def test_an_error_rule_blocks_at_a_dash() -> None:
    assert "blocks at: -" in render_explain(BY_ID["SK-FM-001"]).lines


def test_a_rule_with_a_severity_for_a_target_says_so_after_the_scope() -> None:
    item = BY_ID["SK-PORT-001"]
    lines = render_explain(item).lines
    assert dict(item.severity_by_target) == {"claude-ai": "error"}
    at = lines.index("scope: skill")
    assert lines[at + 1] == "severity by target: claude-ai error"


def test_two_targets_are_listed_in_the_order_the_rule_holds_them() -> None:
    both = dataclasses.replace(
        TWO_RULES[0], severity_by_target={"codex": "error", "claude-ai": "warn"}
    )
    lines = render_explain(both).lines
    assert "severity by target: codex error, claude-ai warn" in lines


def test_a_rule_without_a_target_severity_has_no_such_line() -> None:
    assert not any(
        line.startswith("severity by target") for line in render_explain(TWO_RULES[0]).lines
    )


def test_tags_and_citations_are_joined_by_a_comma_and_a_space() -> None:
    item = dataclasses.replace(TWO_RULES[1], tags=("@spec", "@ours"), citations=("A:1", "B:2"))
    lines = render_explain(item).lines
    assert "tags: @spec, @ours" in lines and "citations: A:1, B:2" in lines


def test_a_rule_with_no_tag_or_citation_shows_a_dash() -> None:
    bare = dataclasses.replace(TWO_RULES[0], tags=(), citations=())
    lines = render_explain(bare).lines
    assert "tags: -" in lines and "citations: -" in lines


def test_an_explanation_keeps_a_backslash_of_the_catalog_as_written() -> None:
    lines = render_explain(BY_ID["SK-REF-004"]).lines
    assert f"fail example: {BY_ID['SK-REF-004'].example_fail}" in lines
    assert "\\" in BY_ID["SK-REF-004"].example_fail
    assert "\\\\" not in BY_ID["SK-REF-004"].example_fail


@pytest.mark.parametrize("rule_id", sorted(BY_ID))
def test_every_rule_of_the_catalog_explains_itself_in_ten_or_eleven_lines(rule_id: str) -> None:
    item = BY_ID[rule_id]
    lines = render_explain(item).lines
    assert len(lines) == (11 if item.severity_by_target else 10)
    assert lines[0] == f"{item.id}  {item.title}"
    assert f"blocks at: {item.blocking_at or '-'}" in lines
    assert all(line == line.rstrip() for line in lines)
    assert item.blocking_at is None or item.blocking_at in TIERS


def test_an_explanation_has_no_notes() -> None:
    assert render_explain(BY_ID["SK-WF-003"]).notes == ()


# --- the stage lines ---------------------------------------------------------------------------


def test_a_stage_line_is_the_one_of_the_spec() -> None:
    lines = render_stages([StageEntry("skills/plug-skill", "plug-skill", _stages())]).lines
    assert lines == (
        "plug-skill  stage1 33 tok (131 B; target 100)  "
        "stage2 8 lines / 27 body tok (limit < 500 lines, 5000 tok)  stage3 0 files",
    )


def test_a_skill_that_disables_model_invocation_loads_no_tokens_at_stage_one() -> None:
    entry = StageEntry("s", "plug-skill", _stages(stage1=_stage1(tokens=33, effective=0)))
    (line,) = render_stages([entry]).lines
    assert line.startswith(
        "plug-skill  stage1 0 tok (131 B; target 100; model invocation disabled)  stage2 "
    )


def test_the_tokens_and_bytes_of_stage_one_are_the_ones_of_its_report() -> None:
    entry = StageEntry("s", "x", _stages(stage1=_stage1(tokens=52, size=205)))
    (line,) = render_stages([entry]).lines
    assert "stage1 52 tok (205 B; target 100)" in line


def test_the_lines_and_body_tokens_of_stage_two_are_the_ones_of_its_report() -> None:
    entry = StageEntry("s", "x", _stages(stage2=Stage2Report(42, 38, 1019, 255)))
    (line,) = render_stages([entry]).lines
    assert "stage2 42 lines / 255 body tok (limit < 500 lines, 5000 tok)" in line


def test_a_stage_one_that_cannot_be_formed_is_not_available() -> None:
    (line,) = render_stages([StageEntry("s", "x", _stages(with_stage1=False))]).lines
    assert line.startswith("x  stage1 n/a  stage2 8 lines / 27 body tok")


def test_a_stage_two_that_cannot_be_formed_is_not_available() -> None:
    (line,) = render_stages([StageEntry("s", "x", _stages(with_stage2=False))]).lines
    assert line == "x  stage1 33 tok (131 B; target 100)  stage2 n/a  stage3 0 files"


def test_both_stages_missing_leave_only_the_third() -> None:
    entry = StageEntry("s", "x", _stages(with_stage1=False, with_stage2=False))
    assert render_stages([entry]).lines == ("x  stage1 n/a  stage2 n/a  stage3 0 files",)


@pytest.mark.parametrize(("count", "words"), [(0, "0 files"), (1, "1 file"), (2, "2 files")])
def test_stage_three_counts_its_files(count: int, words: str) -> None:
    (line,) = render_stages([StageEntry("s", "x", _stages(files=count))]).lines
    assert line.endswith(f"  stage3 {words}")


def test_each_skill_is_a_line_in_the_order_given() -> None:
    items = [
        StageEntry("b", "second", stage_report()),
        StageEntry("a", "first", stage_report()),
    ]
    lines = render_stages(items).lines
    assert [line.split("  ")[0] for line in lines] == ["second", "first"]


def test_no_skill_gives_no_line() -> None:
    assert render_stages(()).lines == ()


def test_a_name_with_a_control_code_is_shown_escaped() -> None:
    (line,) = render_stages([StageEntry("s", "evil\x1b[2J‮", _stages())]).lines
    assert line.startswith("evil\\x1b[2J\\u202e  stage1 ")
    assert "\x1b" not in line and "‮" not in line


def test_the_stage_lines_have_no_notes() -> None:
    assert render_stages([StageEntry("s", "x", _stages())]).notes == ()


@pytest.mark.parametrize("title", ["", " ", "\t", "  "])
def test_a_row_whose_title_is_blank_ends_at_its_last_column_not_in_blanks(title: str) -> None:
    blank = dataclasses.replace(TWO_RULES[0], title=title)
    (row,) = render_rules([blank]).lines[1:]
    assert row == "SK-TST-001  warn      core       @ours"
