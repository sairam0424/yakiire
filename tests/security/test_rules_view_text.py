"""The exact layout of `scan explain`: the width of its label column and the run rule of examples.

`test_cli_rules.py` runs the commands and looks for what they must say. Two numbers of the layout
were left unpinned: the width of the column that holds the labels (`severity`, `confidence` ...),
and the length at which a run of one character in an example is shown as a count instead of
as itself (20, so that a 200-space example stays readable but a run of 19 is not touched).
"""

import json
import re

import pytest

from yakiire.security.catalog import CATALOG, RuleSpec
from yakiire.security.rules_view import (
    LABEL_WIDTH,
    RUN_MIN,
    explain_json,
    explain_text,
    rules_json,
    rules_text,
)

LABELS = (
    "severity",
    "confidence",
    "where",
    "category",
    "ast",
    "method",
    "detection",
    "basis",
)
VALUE_COLUMN = 12  # the label column of the layout, as the spec of `scan explain` draws it


def spec_with(positive: tuple[str, ...], negative: tuple[str, ...] = ()) -> RuleSpec:
    return RuleSpec(
        id="SCAN-TEST-001",
        title="a title",
        severity="high",
        confidence="0.5",
        where="all",
        category="structure",
        ast=None,
        method="a method",
        detection="a detection",
        basis=("one", "two"),
        patterns=(),
        positive=positive,
        negative=negative,
    )


def example_lines(text: str, heading: str) -> list[str]:
    lines = text.splitlines()
    start = lines.index(heading) + 1
    found: list[str] = []
    for line in lines[start:]:
        if not line.startswith("  "):
            break
        found.append(line[2:])
    return found


def test_the_label_column_is_twelve_wide_and_the_values_all_start_in_it() -> None:
    assert (LABEL_WIDTH, RUN_MIN) == (VALUE_COLUMN, 20)
    shown = explain_text(CATALOG[0]).splitlines()
    rows = [line for line in shown if line.split(" ", 1)[0] in LABELS]
    assert [line.split(" ", 1)[0] for line in rows] == list(LABELS)
    for line in rows:
        assert re.fullmatch(r"[a-z]+ +\S.*", line), line
        assert line[VALUE_COLUMN - 1] == " " and line[VALUE_COLUMN] != " ", line


def test_the_fields_of_a_rule_are_printed_with_their_labels_and_values() -> None:
    shown = explain_text(spec_with(("x",))).splitlines()
    assert shown[:3] == ["SCAN-TEST-001  a title", "ruleset 1.0.0", ""]
    assert shown[3:11] == [
        "severity    high",
        "confidence  0.5",
        "where       all",
        "category    structure",
        "ast         -",
        "method      a method",
        "detection   a detection",
        "basis       one, two",
    ]


@pytest.mark.parametrize("length", [1, 2, 19])
def test_a_run_shorter_than_the_limit_is_shown_as_it_is(length: int) -> None:
    text = explain_text(spec_with(("a" + "b" * length + "c",)))
    assert example_lines(text, "positive examples") == ["a" + "b" * length + "c"]


@pytest.mark.parametrize("length", [20, 21, 200])
def test_a_run_of_the_limit_or_more_is_shown_as_a_count(length: int) -> None:
    text = explain_text(spec_with(("a" + "b" * length + "c",)))
    assert example_lines(text, "positive examples") == [f"a[{length} x b]c"]


@pytest.mark.parametrize(
    ("char", "name"),
    [(" ", "space"), ("\t", "tab"), ("\n", "newline"), ("\x1b", "\\x1b"), ("\u200b", "\\u200b")],
)
def test_a_long_run_of_a_blank_or_a_control_is_named(char: str, name: str) -> None:
    text = explain_text(spec_with(("a" + char * RUN_MIN + "b",), ("c" + char * (RUN_MIN - 1),)))
    assert example_lines(text, "positive examples") == [f"a[{RUN_MIN} x {name}]b"]
    assert len(example_lines(text, "negative examples")) == 1


def test_two_runs_in_one_example_are_each_counted() -> None:
    text = explain_text(spec_with(("a" * 25 + "-" + "b" * 30,)))
    assert example_lines(text, "positive examples") == ["[25 x a]-[30 x b]"]


def test_a_scan_function_is_listed_as_one_and_a_regex_with_its_source() -> None:
    by_id = {spec.id: spec for spec in CATALOG}
    inj_003 = explain_text(by_id["SCAN-INJ-003"]).splitlines()
    assert (
        inj_003[inj_003.index("patterns") + 1]
        == "  html_comment_spans  (a scan function, not a regex)"
    )
    dyn_001 = explain_text(by_id["SCAN-DYN-001"]).splitlines()
    at = dyn_001.index("patterns")
    assert dyn_001[at + 1].startswith("  DYN_INLINE[0]  ")
    assert dyn_001[at + 2] == "  fence_command_spans  (a scan function, not a regex)"


def test_a_rule_without_a_regex_or_a_scan_has_no_patterns_section() -> None:
    assert "patterns" not in explain_text(spec_with(("x",))).splitlines()


def test_each_section_of_an_explanation_is_set_off_by_one_blank_line() -> None:
    by_id = {spec.id: spec for spec in CATALOG}
    for rule_id in ("SCAN-EXEC-001", "SCAN-DYN-001"):
        lines = explain_text(by_id[rule_id]).splitlines()
        for heading in ("patterns", "positive examples", "negative examples"):
            at = lines.index(heading)
            assert lines[at - 1] == "", (rule_id, heading)
            assert lines[at - 2] != "", (rule_id, heading)


def test_the_json_of_the_catalogue_is_compact_and_one_line() -> None:
    for text in (rules_json(CATALOG), explain_json(CATALOG[0])):
        assert "\n" not in text
        assert text == json.dumps(json.loads(text), separators=(",", ":"))


def test_an_empty_list_of_rules_prints_only_the_count() -> None:
    assert rules_text(()) == "0 rules, ruleset 1.0.0"
    assert json.loads(rules_json(())) == {"ruleset_version": "1.0.0", "rules": []}


def test_the_table_of_rules_has_one_row_a_rule_and_the_count_last() -> None:
    lines = rules_text(CATALOG[:2]).splitlines()
    assert len(lines) == 3
    assert lines[-1] == "2 rules, ruleset 1.0.0"
    assert lines[0].startswith("SCAN-AST-001  critical  1.0  config  supply_chain  AST02  ")
