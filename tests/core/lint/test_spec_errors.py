"""`spec_errors`: the rules of the Agent Skills spec, run on a folder, as a list of error strings.

It is the entry the spec-parity test and any caller that only wants "is this folder valid by the
spec" use. One string per error finding of a rule tagged `@spec`, written `<rule id>: <message>`,
in the order of the report (file, line, column, rule id); an empty list is a valid skill. The
warnings of those rules, the errors of every other rule, the files other than SKILL.md and the
suppression comments do not count. An operating-system refusal to list the folder or read the file
is `SkillIOError`, as for `parse_skill`.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.helpers import copy_skill, edit_frontmatter, write_files
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import LintContext
from yakiire.core.skillfmt import spec_errors
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.parser import SKILL_MD, parse_skill
from yakiire.core.skillfmt.parser import spec_errors as spec_errors_of_parser

FRONT_DESCRIPTION = "Use when the user asks for a demo."
DELIMITER = "---"
UPPERCASE_NAME = 'SK-NAME-001: name "PDF-Processing" is not valid: it has an uppercase letter'
NO_OPENING = "SK-FM-001: the file does not start with a --- line, so it has no frontmatter"
LEADING_BLANK = "SK-FM-001: the first line is blank, so the file has no frontmatter"


def _skill(parent: Path, text: str, name: str = "x") -> Path:
    return write_files(parent / name, {SKILL_MD: text})


def _front(name: str = "x", description: str = FRONT_DESCRIPTION, extra: str = "") -> str:
    return f"{DELIMITER}\nname: {name}\ndescription: {description}\n{extra}{DELIMITER}\nbody\n"


# --- the name is the one of the parser's module ----------------------------------------------


def test_the_package_exports_the_function_of_the_parser_module() -> None:
    assert spec_errors is spec_errors_of_parser
    assert spec_errors.__module__ == "yakiire.core.skillfmt.parser"


# --- a valid skill ---------------------------------------------------------------------------


def test_the_clean_fixture_has_no_spec_error(tmp_path: Path) -> None:
    assert spec_errors(copy_skill(tmp_path)) == []


def test_the_result_is_a_list_of_text_made_afresh_for_each_call(tmp_path: Path) -> None:
    root = _skill(tmp_path, _front(name="PDF-Processing"), "PDF-Processing")
    first = spec_errors(root)
    second = spec_errors(root)
    assert isinstance(first, list) and all(type(item) is str for item in first)
    assert first == second and first is not second
    first.clear()
    assert spec_errors(root) == second


# --- what an error string looks like ----------------------------------------------------------


def test_an_error_is_the_rule_id_a_colon_a_blank_and_the_message(tmp_path: Path) -> None:
    root = _skill(tmp_path, _front(name="PDF-Processing"), "PDF-Processing")
    assert spec_errors(root) == [UPPERCASE_NAME]


def test_a_missing_skill_file_is_one_layout_error(tmp_path: Path) -> None:
    root = tmp_path / "x"
    root.mkdir()
    assert spec_errors(root) == ["SK-LAY-001: the skill folder has no SKILL.md"]


def test_a_skill_file_in_lower_case_is_a_layout_error_though_the_spec_reader_accepts_it(
    tmp_path: Path,
) -> None:
    root = write_files(tmp_path / "x", {"skill.md": _front()})
    assert spec_errors(root) == ["SK-LAY-001: the skill file must be named SKILL.md, in capitals"]


# --- the order of the strings ---------------------------------------------------------------------


def test_the_strings_follow_the_lines_of_the_file_and_then_the_rule_id(tmp_path: Path) -> None:
    """Name and mismatch share line 2 (rule id breaks the tie); the compatibility key comes
    before the description key, so the line order is not the alphabetical order of the ids."""
    text = (
        f"{DELIMITER}\nname: PDF_X\ncompatibility: {'c' * 501}\n"
        f'description: "{"d" * 1025}"\n{DELIMITER}\nbody\n'
    )
    assert spec_errors(_skill(tmp_path, text)) == [
        'SK-NAME-001: name "PDF_X" is not valid: it has an uppercase letter',
        'SK-NAME-003: name "PDF_X" does not match the folder "x"',
        "SK-FM-007: compatibility is 501 characters long; the limit is 500",
        "SK-DESC-002: description is 1,025 characters long; the limit is 1,024",
    ]


# --- only error findings of @spec rules ---------------------------------------------------------


def test_a_warning_of_a_spec_rule_is_not_a_spec_error(tmp_path: Path) -> None:
    """SK-FM-006 has two warn findings (an enum and a metadata value); both are only warnings."""
    root = _skill(tmp_path, _front(extra="effort: extreme\nmetadata: {version: 1}\n"))
    outcome = lint_skill(
        parse_skill(root), LintContext(select=("@spec",), cwd=Path("/")), display="x"
    )
    assert [(item.rule_id, item.severity) for item in outcome.findings] == [
        ("SK-FM-006", "warn"),
        ("SK-FM-006", "warn"),
    ]
    assert spec_errors(root) == []


def test_an_error_of_a_spec_rule_beside_a_warning_of_the_same_rule_is_the_only_string(
    tmp_path: Path,
) -> None:
    root = _skill(tmp_path, _front(extra="effort: extreme\nmetadata: [a, b]\n"))
    assert spec_errors(root) == ["SK-FM-006: metadata must be a mapping, found a list"]


@pytest.mark.parametrize(
    ("text", "dir_name", "rule"),
    [
        (_front(name="synced"), "synced", "SK-NAME-004"),
        (
            f"{DELIMITER}\nname: x\ndescription: {FRONT_DESCRIPTION}\n{DELIMITER}\n"
            "see scripts/missing.py\n",
            "x",
            "SK-REF-001",
        ),
    ],
    ids=["reserved name", "missing reference"],
)
def test_an_error_of_a_rule_that_is_not_in_the_spec_is_not_a_spec_error(
    tmp_path: Path, text: str, dir_name: str, rule: str
) -> None:
    root = _skill(tmp_path, text, dir_name)
    everything = lint_skill(parse_skill(root), LintContext(cwd=Path("/")), display="x").findings
    assert (rule, "error") in [(item.rule_id, item.severity) for item in everything]
    assert spec_errors(root) == []


def test_the_extra_checks_of_the_spec_rules_are_errors_the_reference_validator_does_not_make(
    tmp_path: Path,
) -> None:
    root = _skill(tmp_path, _front(extra="allowed-tools: 42\n"))
    assert spec_errors(root) == [
        "SK-FM-006: allowed-tools must be text or a list of text, found a number"
    ]


def test_a_key_the_spec_does_not_know_is_not_a_spec_error(tmp_path: Path) -> None:
    assert spec_errors(_skill(tmp_path, _front(extra="x-custom: 1\n"))) == []


# --- a file with no usable frontmatter -----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", LEADING_BLANK),
        ("\n", LEADING_BLANK),
        ("\n\n", LEADING_BLANK),
        ("\t", NO_OPENING),
        (" ", NO_OPENING),
        ("\t\n", NO_OPENING),
        ("name: x\n", NO_OPENING),
    ],
    ids=[
        "empty",
        "one newline",
        "two newlines",
        "one tab",
        "one blank",
        "tab line",
        "no delimiter",
    ],
)
def test_a_file_of_nothing_but_blanks_has_no_frontmatter(
    tmp_path: Path, text: str, expected: str
) -> None:
    assert spec_errors(_skill(tmp_path, text)) == [expected]


def test_an_unclosed_block_is_one_error_and_the_other_spec_rules_stay_silent(
    tmp_path: Path,
) -> None:
    text = f"{DELIMITER}\nname: PDF-Processing\ndescription: {FRONT_DESCRIPTION}\n"
    assert spec_errors(_skill(tmp_path, text, "PDF-Processing")) == [
        "SK-FM-002: the frontmatter is never closed: no --- line follows it"
    ]


def test_a_byte_order_mark_hides_the_frontmatter(tmp_path: Path) -> None:
    root = _skill(tmp_path, "﻿" + _front())
    assert spec_errors(root) == [
        "SK-FM-001: the file starts with a byte order mark, so it has no frontmatter"
    ]


# --- long text is kept whole ----------------------------------------------------------------------


def test_a_very_long_name_is_reported_with_the_whole_message_of_the_rule(tmp_path: Path) -> None:
    root = _skill(tmp_path, _front(name="n" * 5000))
    shown = "n" * 80 + "..."  # the rule cuts a name it quotes; spec_errors adds no second cut
    assert spec_errors(root) == [
        "SK-NAME-002: name is 5,000 characters long; the limit is 64",
        f'SK-NAME-003: name "{shown}" does not match the folder "x"',
    ]


def test_every_string_is_the_whole_text_of_a_finding_of_the_engine(tmp_path: Path) -> None:
    root = _skill(tmp_path, _front(name="n" * 5000), "d" * 200)
    messages = [
        f"{item.rule_id}: {item.message}"
        for item in lint_skill(
            parse_skill(root), LintContext(select=("@spec",), cwd=Path("/")), display="x"
        ).findings
        if item.severity == "error"
    ]
    assert len(messages) == 2 and max(map(len, messages)) > 110
    assert spec_errors(root) == messages


# --- what is read and what is refused ----------------------------------------------------------


def test_a_folder_that_does_not_exist_is_an_operating_system_error_naming_it(
    tmp_path: Path,
) -> None:
    with pytest.raises(SkillIOError, match="cannot read .*missing"):
        spec_errors(tmp_path / "missing")


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file whose mode is 000")
def test_a_skill_file_that_cannot_be_read_is_an_operating_system_error(tmp_path: Path) -> None:
    root = _skill(tmp_path, _front())
    locked = root / SKILL_MD
    locked.chmod(0)
    try:
        with pytest.raises(SkillIOError, match="SKILL.md"):
            spec_errors(root)
    finally:
        locked.chmod(0o644)


def test_only_the_skill_file_is_judged_not_the_other_files(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    (root / "scripts" / "check_url.py").write_bytes(b"\xff\xfe not utf-8 \x00")
    assert spec_errors(root) == []


def test_a_copy_of_the_clean_fixture_with_one_edited_key_gives_exactly_the_errors_of_it(
    tmp_path: Path,
) -> None:
    root = copy_skill(tmp_path)
    edit_frontmatter(root, {"name": "Checking-API-Health"})
    assert spec_errors(root) == [
        'SK-NAME-001: name "Checking-API-Health" is not valid: it has an uppercase letter',
        'SK-NAME-003: name "Checking-API-Health" does not match the folder "checking-api-health"',
    ]
