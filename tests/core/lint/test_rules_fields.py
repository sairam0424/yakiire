"""The helpers the first families of rules share (`rules/fields.py`, S01 5.4 notes).

A rule shows a piece of the author's text only through `shown` (cut to 80 characters) and the
words of `kind_of` and `found_text`; it reads a field through `required_text`, which skips the rule
instead of reporting a fault that SK-FM-004 or SK-FM-006 already owns; it anchors a finding with
`key_finding` (the line of the key, else the first frontmatter line) or `file_finding` (1:1); it
turns a parser diagnostic into a finding with `diagnostic_findings`; and it asks `escalated` whether
a target of the run makes a finding an error.
"""

import datetime
from pathlib import Path

import pytest

from tests.core.lint.helpers import GOOD_SKILL, parsed, skill_text, write_files
from yakiire.core.lint.models import RuleSkipped
from yakiire.core.lint.rules.fields import (
    SHOWN_LIMIT,
    diagnostic_findings,
    escalated,
    file_finding,
    found_text,
    key_finding,
    kind_of,
    required_text,
    shown,
    skill_file,
)
from yakiire.core.skillfmt.parser import parse_skill

# --- shown ------------------------------------------------------------------------------------


def test_a_text_up_to_the_limit_is_shown_whole() -> None:
    assert SHOWN_LIMIT == 80
    assert shown("") == ""
    assert shown("abc") == "abc"
    assert shown("a" * 80) == "a" * 80


def test_a_longer_text_is_cut_to_the_limit_and_ends_in_an_ellipsis() -> None:
    assert shown("a" * 81) == "a" * 80 + "..."
    assert shown("a" * 5000) == "a" * 80 + "..."


def test_the_limit_can_be_changed_by_the_caller() -> None:
    assert shown("abcdef", 5) == "abcde..."
    assert shown("abcde", 5) == "abcde"


def test_a_cut_never_adds_a_character_the_text_did_not_have() -> None:
    assert shown("é" * 100) == "é" * 80 + "..."


# --- kind_of and found_text -------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, kind",
    [
        (None, "null"),
        (True, "a boolean"),
        (False, "a boolean"),
        (0, "a number"),
        (3, "a number"),
        (2.5, "a number"),
        ("text", "text"),
        ("", "text"),
        ([1], "a list"),
        ((1, 2), "a list"),
        ({"a": 1}, "a mapping"),
        (datetime.date(2026, 1, 1), "something else"),
        (b"bytes", "something else"),
    ],
)
def test_the_kind_of_a_value_is_named_in_plain_words(value: object, kind: str) -> None:
    assert kind_of(value) == kind


@pytest.mark.parametrize(
    "value, found",
    [
        ("maybe", '"maybe"'),
        ("", '""'),
        (None, "null"),
        (True, "a boolean"),
        (7, "a number"),
        ([1], "a list"),
        ({"a": 1}, "a mapping"),
    ],
)
def test_a_found_value_shows_text_in_quotes_and_names_every_other_kind(
    value: object, found: str
) -> None:
    assert found_text(value) == found


def test_a_found_text_is_cut_when_it_is_long() -> None:
    assert found_text("w" * 200) == '"' + "w" * 80 + '..."'


# --- the file a finding is reported in --------------------------------------------------------


def test_a_skill_from_text_has_its_file_named_skill_md() -> None:
    assert skill_file(parsed()) == "SKILL.md"


def test_a_skill_file_in_lower_case_is_reported_under_the_name_the_folder_lists(
    tmp_path: Path,
) -> None:
    root = write_files(tmp_path / "demo", {"skill.md": GOOD_SKILL})
    assert skill_file(parse_skill(root)) == "skill.md"


def test_a_folder_with_no_skill_file_reports_under_the_standard_name(tmp_path: Path) -> None:
    root = tmp_path / "demo"
    root.mkdir()
    assert skill_file(parse_skill(root)) == "SKILL.md"


# --- findings at a key and at the start of the file -------------------------------------------


def test_a_key_finding_is_at_the_line_and_column_of_the_key() -> None:
    skill = parsed(skill_text("name: demo\ndescription: d\nlicense: MIT"))
    made = key_finding(skill, "license", "SK-FM-006", "error", "message", "wrong_type")
    assert (made.rule_id, made.severity, made.message) == ("SK-FM-006", "error", "message")
    assert (made.file, made.line, made.col, made.hint) == ("SKILL.md", 4, 1, None)
    assert dict(made.data) == {"reason": "wrong_type"}


def test_a_key_finding_carries_the_hint_and_the_extra_data_after_the_reason() -> None:
    skill = parsed()
    made = key_finding(
        skill,
        "name",
        "SK-NAME-002",
        "warn",
        "m",
        "too_long",
        hint="shorten it",
        extra={"length": 70},
    )
    assert made.hint == "shorten it"
    assert dict(made.data) == {"reason": "too_long", "length": 70}
    assert list(made.data) == ["reason", "length"]


def test_a_key_that_the_block_does_not_have_is_reported_at_the_first_frontmatter_line() -> None:
    made = key_finding(parsed(), "license", "SK-FM-004", "error", "m", "missing_key")
    assert (made.line, made.col) == (2, 1)


def test_a_file_finding_is_at_line_one_column_one() -> None:
    made = file_finding(parsed(), "SK-BODY-003", "warn", "the body is empty", "empty_body")
    assert (made.rule_id, made.severity, made.file, made.line, made.col) == (
        "SK-BODY-003",
        "warn",
        "SKILL.md",
        1,
        1,
    )
    assert dict(made.data) == {"reason": "empty_body"}


def test_a_file_finding_carries_hint_and_extra_data() -> None:
    made = file_finding(
        parsed(), "SK-BODY-001", "warn", "m", "too_many_lines", hint="h", extra={"lines": 500}
    )
    assert made.hint == "h"
    assert dict(made.data) == {"reason": "too_many_lines", "lines": 500}


def test_both_kinds_of_finding_name_the_file_the_folder_lists(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"skill.md": GOOD_SKILL})
    skill = parse_skill(root)
    assert key_finding(skill, "name", "SK-NAME-001", "error", "m", "r").file == "skill.md"
    assert file_finding(skill, "SK-BODY-003", "warn", "m", "r").file == "skill.md"


# --- diagnostics ------------------------------------------------------------------------------


def test_a_diagnostic_of_the_rule_becomes_an_error_finding_with_everything_it_carried() -> None:
    skill = parsed("---\nname: [a\n---\nbody\n")
    (made,) = diagnostic_findings(skill, "SK-FM-003")
    (diagnostic,) = skill.diagnostics
    assert (made.rule_id, made.severity, made.message) == (
        "SK-FM-003",
        "error",
        diagnostic.message,
    )
    assert (made.line, made.col, made.hint) == (diagnostic.line, diagnostic.col, diagnostic.hint)
    assert dict(made.data) == {"reason": diagnostic.reason, **diagnostic.data}
    assert made.file == "SKILL.md"


def test_the_data_of_a_diagnostic_follows_its_reason() -> None:
    (made,) = diagnostic_findings(parsed("---\nname: [a\n---\n" + "x"), "SK-FM-003")
    assert list(made.data)[0] == "reason"


def test_only_the_diagnostics_of_the_named_rule_are_taken() -> None:
    skill = parsed("# no frontmatter\n")
    assert diagnostic_findings(skill, "SK-FM-002") == ()
    assert [item.rule_id for item in diagnostic_findings(skill, "SK-FM-001")] == ["SK-FM-001"]


def test_a_skill_with_no_diagnostic_gives_no_finding() -> None:
    assert diagnostic_findings(parsed(), "SK-FM-001") == ()


def test_a_diagnostic_finding_names_the_file_the_folder_lists(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"skill.md": GOOD_SKILL})
    (made,) = diagnostic_findings(parse_skill(root), "SK-LAY-001")
    assert made.file == "skill.md"


# --- required_text ----------------------------------------------------------------------------


def test_a_field_that_is_text_is_returned_as_it_is() -> None:
    skill = parsed(skill_text("name: demo\ndescription: '  padded  '"))
    assert required_text(skill, "name") == "demo"
    assert required_text(skill, "description") == "  padded  "


def test_an_empty_text_is_still_text() -> None:
    assert required_text(parsed(skill_text('name: ""\ndescription: d')), "name") == ""


@pytest.mark.parametrize(
    "block",
    [
        "description: d",
        "name:\ndescription: d",
        "name: 5\ndescription: d",
        "name: [a]\ndescription: d",
    ],
)
def test_a_field_that_is_missing_or_not_text_skips_the_rule(block: str) -> None:
    with pytest.raises(RuleSkipped):
        required_text(parsed(skill_text(block)), "name")


def test_a_skill_whose_frontmatter_could_not_be_loaded_skips_the_rule() -> None:
    with pytest.raises(RuleSkipped):
        required_text(parsed("no frontmatter\n"), "name")


# --- escalated --------------------------------------------------------------------------------


def test_a_target_that_makes_a_finding_an_error_escalates_it() -> None:
    assert escalated("SK-NAME-004", "warn", ("claude-ai",)) == "error"
    assert escalated("SK-DESC-007", "warn", ("claude-code", "claude-ai")) == "error"


def test_without_such_a_target_the_base_severity_stands() -> None:
    assert escalated("SK-NAME-004", "warn", ("claude-code", "agent-skills")) == "warn"
    assert escalated("SK-DESC-007", "warn", ()) == "warn"
    assert escalated("SK-DESC-007", "info", ("codex",)) == "info"


def test_a_rule_with_no_target_dependent_severity_never_escalates() -> None:
    assert escalated("SK-FM-005", "warn", ("claude-ai",)) == "warn"
