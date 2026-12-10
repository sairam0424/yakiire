"""SK-FM-001 to SK-FM-005 and SK-FM-007: the frontmatter block and its keys (S01 5.4, oracles 7, 10,
11, 16 and 17; SK-FM-006, the value types, is in test_rules_fm_types.py).

FM-001, FM-002 and FM-003 turn the diagnostics of the parser into findings, word for word and at the
line and column the parser found. FM-004 to FM-007 read the loaded mapping; they are skipped when it
could not be loaded, and a finding is anchored at the line of the key it is about (a missing key at
the first frontmatter line).
"""

from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    GOOD_SKILL,
    check_of,
    copy_skill,
    edit_frontmatter,
    lint_folder,
    lint_text,
    shape,
    skill_text,
    verdicts,
    write_files,
)
from tests.support.trees import write_tree
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.frontmatter import (
    RULES,
    fm_001,
    fm_002,
    fm_003,
    fm_004,
    fm_005,
    fm_007,
)
from yakiire.core.skillfmt.constants import CLAUDE_CODE_FIELDS, MAX_COMPAT_CHARS

FM = "name: demo\ndescription: Use when the user asks for a demo."


def _fm_text(extra: str = "") -> str:
    return skill_text(f"{FM}\n{extra}" if extra else FM)


# --- the rules as registered ------------------------------------------------------------------


def test_the_frontmatter_rules_are_the_six_that_read_the_block_and_its_keys() -> None:
    assert [(item.spec.id, item.needs) for item in RULES] == [
        ("SK-FM-001", "none"),
        ("SK-FM-002", "text"),
        ("SK-FM-003", "text"),
        ("SK-FM-004", "fm"),
        ("SK-FM-005", "fm"),
        ("SK-FM-007", "fm"),
    ]
    assert [item.check for item in RULES] == [fm_001, fm_002, fm_003, fm_004, fm_005, fm_007]


def _statuses(result: SkillResult) -> dict[str, str]:
    """Rule id -> status of the rules the run selected (the others show as n/a)."""
    return {item.spec.id: item.status for item in result.outcomes if item.status != "n/a"}


def test_a_clean_skill_passes_every_frontmatter_rule(tmp_path: Path) -> None:
    result = lint_folder(copy_skill(tmp_path), "SK-FM")
    assert result.findings == ()
    assert _statuses(result) == {
        "SK-FM-001": "pass",
        "SK-FM-002": "pass",
        "SK-FM-003": "pass",
        "SK-FM-004": "pass",
        "SK-FM-005": "pass",
        "SK-FM-006": "pass",
        "SK-FM-007": "pass",
    }


# --- SK-FM-001: the opening delimiter ---------------------------------------------------------


@pytest.mark.parametrize(
    "text, reason, message, hint",
    [
        (
            "\ufeff" + GOOD_SKILL,
            "bom",
            "the file starts with a byte order mark, so it has no frontmatter",
            "save the file as UTF-8 without a byte order mark",
        ),
        (
            "\n" + GOOD_SKILL,
            "leading_blank_line",
            "the first line is blank, so the file has no frontmatter",
            "make line 1 exactly ---",
        ),
        (
            "  " + GOOD_SKILL,
            "leading_whitespace",
            "the opening --- line is indented, so the file has no frontmatter",
            "remove the spaces before ---",
        ),
        (
            "\t" + GOOD_SKILL,
            "leading_whitespace",
            "the opening --- line is indented, so the file has no frontmatter",
            "remove the spaces before ---",
        ),
        (
            "# Demo\n\nNo frontmatter here.\n",
            "no_opening_delimiter",
            "the file does not start with a --- line, so it has no frontmatter",
            "start the file with a --- line",
        ),
        (
            "----\nname: demo\n---\n",
            "no_opening_delimiter",
            "the file does not start with a --- line, so it has no frontmatter",
            "start the file with a --- line",
        ),
    ],
    ids=["bom", "blank-line", "spaces", "tab", "no-delimiter", "four-dashes"],
)
def test_a_file_that_does_not_open_with_the_delimiter_fails_with_the_reason(
    text: str, reason: str, message: str, hint: str
) -> None:
    (item,) = lint_text(text, "SK-FM-001").findings
    assert shape(item) == ("SK-FM-001", "error", message, 1, 1, hint, {"reason": reason})
    assert item.blocking is True


def test_the_bom_and_the_blank_first_line_are_the_two_cases_of_oracle_16() -> None:
    assert verdicts(lint_text("\ufeff" + GOOD_SKILL, "SK-FM-001")) == [
        ("SK-FM-001", "error", "bom")
    ]
    assert verdicts(lint_text("\n" + GOOD_SKILL, "SK-FM-001")) == [
        ("SK-FM-001", "error", "leading_blank_line")
    ]


def test_an_empty_skill_file_has_no_frontmatter_and_fails() -> None:
    result = lint_text("", "SK-FM-001")
    assert verdicts(result) == [("SK-FM-001", "error", "leading_blank_line")]
    assert check_of(result, "SK-FM-001").status == "fail"


def test_a_file_that_could_not_be_read_is_skipped_by_the_frontmatter_rules(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "demo", {"SKILL.md": b"---\nname: caf\xe9\n---\n"})
    result = lint_folder(root, "SK-FM-001", "SK-FM-002", "SK-FM-003", "SK-FM-004")
    assert result.findings == ()
    assert _statuses(result) == {
        "SK-FM-001": "skipped",
        "SK-FM-002": "skipped",
        "SK-FM-003": "skipped",
        "SK-FM-004": "skipped",
    }
    assert result.internal_errors == ()


def test_a_file_that_opens_properly_passes_the_opening_rule() -> None:
    result = lint_text(GOOD_SKILL, "SK-FM-001")
    assert result.findings == ()
    assert check_of(result, "SK-FM-001").status == "pass"


# --- SK-FM-002: the closing delimiter ---------------------------------------------------------


def test_a_block_that_is_never_closed_fails() -> None:
    result = lint_text("---\nname: demo\ndescription: d\n", "SK-FM-002")
    (item,) = result.findings
    assert shape(item) == (
        "SK-FM-002",
        "error",
        "the frontmatter is never closed: no --- line follows it",
        1,
        1,
        "close the frontmatter with a --- line",
        {"reason": "unclosed"},
    )


def test_a_closing_line_with_trailing_spaces_still_closes_the_block() -> None:
    assert lint_text("---\nname: demo\n---   \nbody\n", "SK-FM-002").findings == ()


def test_a_closed_block_passes_the_closing_rule() -> None:
    assert check_of(lint_text(GOOD_SKILL, "SK-FM-002"), "SK-FM-002").status == "pass"


# --- SK-FM-003: the YAML ----------------------------------------------------------------------

BAD_COLON = skill_text(
    "name: pdf\ndescription: Use this skill when: the user asks about PDFs", "\n# Bad colon\n"
)


def test_an_unquoted_colon_is_a_parse_error_at_line_3_column_33_with_the_quoted_form() -> None:
    result = lint_text(BAD_COLON, "SK-FM-003", dir_name="bad-colon")
    (item,) = result.findings
    assert shape(item) == (
        "SK-FM-003",
        "error",
        "YAML 1.2 parse error: mapping values are not allowed here",
        3,
        33,
        'quote the value, e.g. description: "Use this skill when: the user asks about PDFs"',
        {"reason": "yaml_syntax"},
    )
    assert item.blocking is True


def test_a_parse_error_skips_the_rules_that_need_the_frontmatter_and_is_alone_under_spec() -> None:
    result = lint_text(BAD_COLON, "@spec", dir_name="bad-colon")
    assert [(item.rule_id, item.line, item.col) for item in result.findings] == [
        ("SK-FM-003", 3, 33)
    ]
    assert _statuses(result) == {
        "SK-DESC-001": "skipped",
        "SK-DESC-002": "skipped",
        "SK-FM-001": "pass",
        "SK-FM-002": "pass",
        "SK-FM-003": "fail",
        "SK-FM-004": "skipped",
        "SK-FM-006": "skipped",
        "SK-FM-007": "skipped",
        "SK-LAY-001": "pass",
        "SK-LAY-002": "pass",
        "SK-NAME-001": "skipped",
        "SK-NAME-002": "skipped",
        "SK-NAME-003": "skipped",
    }


@pytest.mark.parametrize(
    "block, reason",
    [
        ("name: demo\nname: other", "duplicate_key"),
        ("name: !!python/object/apply:os.system [x]", "custom_tag"),
        ("- a\n- b", "not_mapping"),
        ("just text", "not_mapping"),
        ("a: &x 1\nb: *x", "alias"),
        ("k: " + "[" * 33, "nesting_too_deep"),
        ("a:\n" + " " * 65 + "b: 1", "indent_too_deep"),
        ("name: [a", "yaml_syntax"),
    ],
    ids=["duplicate", "tag", "list", "scalar", "alias", "nesting", "indent", "unclosed-flow"],
)
def test_every_way_the_block_cannot_be_loaded_is_a_finding_with_its_reason(
    block: str, reason: str
) -> None:
    result = lint_text(skill_text(block), "SK-FM-003")
    assert verdicts(result) == [("SK-FM-003", "error", reason)]


def test_an_anchor_that_nothing_refers_to_is_harmless_and_passes() -> None:
    result = lint_text(skill_text(f"{FM}\nextra: &x 1"), "SK-FM-003")
    assert result.findings == ()
    assert check_of(result, "SK-FM-003").status == "pass"


def test_an_empty_block_loads_as_an_empty_mapping_and_passes_the_yaml_rule() -> None:
    assert check_of(lint_text("---\n---\nbody\n", "SK-FM-003"), "SK-FM-003").status == "pass"


def test_the_findings_of_the_parser_are_reported_once_each() -> None:
    result = lint_text(skill_text("name: [a"), "SK-FM")
    assert [item.rule_id for item in result.findings] == ["SK-FM-003"]


def test_a_missing_closing_line_is_not_also_a_yaml_error() -> None:
    result = lint_text("---\nname: [a\n", "SK-FM")
    assert [item.rule_id for item in result.findings] == ["SK-FM-002"]


# --- SK-FM-004: name and description ----------------------------------------------------------


def test_a_block_without_name_and_description_has_one_finding_for_each() -> None:
    result = lint_text(skill_text("license: MIT"), "SK-FM-004")
    assert [shape(item) for item in result.findings] == [
        (
            "SK-FM-004",
            "error",
            "the frontmatter has no name",
            2,
            1,
            "add a name: line to the frontmatter",
            {"reason": "missing_key", "key": "name"},
        ),
        (
            "SK-FM-004",
            "error",
            "the frontmatter has no description",
            2,
            1,
            "add a description: line to the frontmatter",
            {"reason": "missing_key", "key": "description"},
        ),
    ]


def test_an_empty_block_lacks_both_keys() -> None:
    result = lint_text("---\n---\nbody\n", "SK-FM-004")
    assert [(item.data["key"], item.data["reason"]) for item in result.findings] == [
        ("name", "missing_key"),
        ("description", "missing_key"),
    ]


@pytest.mark.parametrize("missing", ["name", "description"])
def test_only_the_key_that_is_missing_is_reported(missing: str) -> None:
    other = "description" if missing == "name" else "name"
    result = lint_text(skill_text(f"{other}: demo"), "SK-FM-004")
    assert [(item.data["key"], item.data["reason"]) for item in result.findings] == [
        (missing, "missing_key")
    ]


def test_a_key_without_a_value_is_null_and_is_reported_at_its_own_line() -> None:
    result = lint_text(skill_text("name: demo\ndescription:"), "SK-FM-004")
    (item,) = result.findings
    assert shape(item) == (
        "SK-FM-004",
        "error",
        "description has no value",
        3,
        1,
        "write the description after the colon",
        {"reason": "null_value", "key": "description"},
    )


def test_both_keys_null_gives_two_findings_in_line_order() -> None:
    result = lint_text(skill_text("name:\ndescription: ~"), "SK-FM-004")
    assert [(item.line, item.data["key"], item.data["reason"]) for item in result.findings] == [
        (2, "name", "null_value"),
        (3, "description", "null_value"),
    ]


def test_an_empty_string_is_a_value_and_is_left_to_the_name_and_description_rules() -> None:
    result = lint_text(skill_text('name: ""\ndescription: ""'), "SK-FM-004")
    assert result.findings == ()
    assert check_of(result, "SK-FM-004").status == "pass"


def test_a_skill_with_both_keys_passes() -> None:
    assert check_of(lint_text(GOOD_SKILL, "SK-FM-004"), "SK-FM-004").status == "pass"


# --- SK-FM-005: unknown keys ------------------------------------------------------------------


def test_a_key_that_is_a_typo_of_a_field_is_a_warning_with_the_field_as_the_hint() -> None:
    result = lint_text(_fm_text("disable-model-invokation: true"), "SK-FM-005")
    (item,) = result.findings
    assert shape(item) == (
        "SK-FM-005",
        "warn",
        'unknown frontmatter key "disable-model-invokation"',
        4,
        1,
        'did you mean "disable-model-invocation"?',
        {"reason": "unknown_key", "key": "disable-model-invokation"},
    )


def test_a_key_that_resembles_no_field_gets_the_advice_to_use_metadata() -> None:
    result = lint_text(_fm_text("author: Ada"), "SK-FM-005")
    (item,) = result.findings
    assert shape(item) == (
        "SK-FM-005",
        "warn",
        'unknown frontmatter key "author"',
        4,
        1,
        "Claude Code ignores a key it does not know; keep custom values under metadata",
        {"reason": "unknown_key", "key": "author"},
    )


def test_the_closest_field_is_suggested_only_from_a_ratio_of_eight_tenths() -> None:
    exactly = lint_text(_fm_text("shelf: bash"), "SK-FM-005").findings[0]
    below = lint_text(_fm_text("disallowed: Bash"), "SK-FM-005").findings[0]
    assert exactly.hint == 'did you mean "shell"?'
    assert below.hint is not None
    assert "did you mean" not in below.hint


def test_the_best_of_two_close_fields_is_the_suggestion() -> None:
    (item,) = lint_text(_fm_text("allowed-tool: Read"), "SK-FM-005").findings
    assert item.hint == 'did you mean "allowed-tools"?'


def test_every_unknown_key_is_a_finding_of_its_own_at_its_own_line() -> None:
    result = lint_text(_fm_text("tags: a\nversion: 2\nmodelx: opus"), "SK-FM-005")
    assert [(item.line, item.data["key"]) for item in result.findings] == [
        (4, "tags"),
        (5, "version"),
        (6, "modelx"),
    ]


def test_the_twenty_claude_code_fields_are_all_known() -> None:
    assert len(CLAUDE_CODE_FIELDS) == 20
    block = "\n".join(f"{key}: x" for key in sorted(CLAUDE_CODE_FIELDS))
    result = lint_text(skill_text(block), "SK-FM-005")
    assert result.findings == ()


def test_a_key_in_a_different_case_is_not_a_known_field() -> None:
    result = lint_text(_fm_text("Name: Demo"), "SK-FM-005")
    assert [item.data["key"] for item in result.findings] == ["Name"]


def test_a_long_key_is_cut_in_the_message_and_in_the_data() -> None:
    key = "k" * 200
    (item,) = lint_text(_fm_text(f"{key}: 1"), "SK-FM-005").findings
    assert item.message == f'unknown frontmatter key "{"k" * 80}..."'
    assert item.data["key"] == "k" * 80 + "..."


def test_an_unknown_key_blocks_from_core_and_not_at_domain() -> None:
    text = _fm_text("tags: a")
    domain = lint_text(text, "SK-FM-005", tier="domain").findings[0]
    core = lint_text(text, "SK-FM-005", tier="core").findings[0]
    assert (domain.blocking, core.blocking) == (False, True)


def test_the_unknown_key_of_a_skill_can_be_suppressed_from_the_body() -> None:
    body = '\n# Demo\n\n<!-- yakiire:ignore SK-FM-005 reason="a custom key we need" -->\n'
    result = lint_text(skill_text(f"{FM}\ntags: a", body), "SK-FM-005", tier="core")
    (item,) = result.findings
    assert (item.suppressed, item.blocking) == (True, False)
    assert check_of(result, "SK-FM-005").status == "pass"


def test_a_skill_with_only_known_keys_passes() -> None:
    assert check_of(lint_text(GOOD_SKILL, "SK-FM-005"), "SK-FM-005").status == "pass"


def test_the_unknown_key_rule_is_skipped_when_the_block_could_not_be_loaded() -> None:
    result = lint_text(skill_text("name: [a"), "SK-FM-005")
    assert check_of(result, "SK-FM-005").status == "skipped"


# --- SK-FM-007: compatibility -----------------------------------------------------------------


@pytest.mark.parametrize(
    "length, expected",
    [
        (1, []),
        (MAX_COMPAT_CHARS - 1, []),
        (MAX_COMPAT_CHARS, []),
        (MAX_COMPAT_CHARS + 1, ["too_long"]),
    ],
)
def test_compatibility_may_be_up_to_500_characters(length: int, expected: list[str]) -> None:
    result = lint_text(_fm_text(f"compatibility: {'c' * length}"), "SK-FM-007")
    assert [item.data["reason"] for item in result.findings] == expected
    assert result.internal_errors == ()
    assert check_of(result, "SK-FM-007").status == ("fail" if expected else "pass")


def test_a_compatibility_of_501_characters_reports_its_length_and_the_limit() -> None:
    (item,) = lint_text(_fm_text(f"compatibility: {'c' * 501}"), "SK-FM-007").findings
    assert shape(item) == (
        "SK-FM-007",
        "error",
        "compatibility is 501 characters long; the limit is 500",
        4,
        1,
        "shorten the text, or remove the key",
        {"reason": "too_long", "length": 501, "limit": MAX_COMPAT_CHARS},
    )


def test_an_empty_compatibility_fails() -> None:
    (item,) = lint_text(_fm_text('compatibility: ""'), "SK-FM-007").findings
    assert shape(item) == (
        "SK-FM-007",
        "error",
        "compatibility is empty",
        4,
        1,
        "describe the environment the skill needs, or remove the key",
        {"reason": "empty"},
    )


@pytest.mark.parametrize(
    "value, found",
    [
        ("42", "a number"),
        ("[a, b]", "a list"),
        ("{a: b}", "a mapping"),
        ("true", "a boolean"),
        ("~", "null"),
    ],
)
def test_a_compatibility_that_is_not_text_fails_with_what_was_found(value: str, found: str) -> None:
    (item,) = lint_text(_fm_text(f"compatibility: {value}"), "SK-FM-007").findings
    assert shape(item) == (
        "SK-FM-007",
        "error",
        f"compatibility must be text, found {found}",
        4,
        1,
        "write the environment the skill needs as a short text",
        {"reason": "wrong_type", "found": found},
    )


def test_compatibility_that_is_only_blanks_is_text_of_some_length_and_passes() -> None:
    assert lint_text(_fm_text('compatibility: "   "'), "SK-FM-007").findings == ()


def test_a_skill_without_compatibility_passes() -> None:
    assert check_of(lint_text(GOOD_SKILL, "SK-FM-007"), "SK-FM-007").status == "pass"


def test_compatibility_is_measured_in_characters_not_bytes() -> None:
    assert lint_text(_fm_text(f"compatibility: {'é' * 500}"), "SK-FM-007").findings == ()


# --- the fixture, on disk ---------------------------------------------------------------------


def test_the_oracle_edits_of_a_copy_of_the_fixture_reach_the_rules(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    edit_frontmatter(root, {"disable-model-invokation": "true", "compatibility": '"x"'})
    assert verdicts(lint_folder(root, "SK-FM")) == [("SK-FM-005", "warn", "unknown_key")]


def test_a_skill_file_with_crlf_line_ends_reports_the_same_lines(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL.replace("\n", "\r\n")})
    assert lint_folder(root, "SK-FM").findings == ()


def test_oracle_16_on_a_copy_of_the_fixture_that_starts_with_a_byte_order_mark(
    tmp_path: Path,
) -> None:
    root = copy_skill(tmp_path)
    path = root / "SKILL.md"
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    result = lint_folder(root, "SK-FM-001")
    assert verdicts(result) == [("SK-FM-001", "error", "bom")]


def test_oracle_16_on_a_copy_of_the_fixture_whose_first_line_is_blank(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    path = root / "SKILL.md"
    path.write_bytes(b"\n" + path.read_bytes())
    assert verdicts(lint_folder(root, "SK-FM-001")) == [
        ("SK-FM-001", "error", "leading_blank_line")
    ]
