"""SK-NAME-001 to SK-NAME-005 and SK-DESC-001 to SK-DESC-007: the two fields every client lists
(S01 5.4, oracles 1 to 6 and 8).

Every finding is anchored at the line of its key. A rule here needs a `name` or a `description`
that is text; one that is missing, empty of value or of another type is SK-FM-004's or SK-FM-006's
to report, so the rule is skipped instead of reporting the same fault again. A severity that depends
on the target (`claude-ai` makes a reserved word in a name and an angle bracket in a description
errors) comes from the targets of the run.
"""

import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.core.lint.helpers import (
    check_of,
    context,
    copy_skill,
    edit_frontmatter,
    facts_with_frontmatter,
    lint_folder,
    lint_text,
    shape,
    skill_text,
    verdicts,
)
from tests.core.lint.helpers import (
    lint_description as _desc,
)
from yakiire.core.lint.models import DEFAULT_TARGETS, SkillResult
from yakiire.core.lint.rules.description import RULES as DESC_RULES
from yakiire.core.lint.rules.description import (
    desc_001,
    desc_002,
    desc_003,
    desc_004,
    desc_005,
    desc_006,
    desc_007,
)
from yakiire.core.lint.rules.name import RULES as NAME_RULES
from yakiire.core.lint.rules.name import name_001, name_002, name_003, name_004, name_005
from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    MAX_DESC_CHARS,
    MAX_NAME_LEN,
    NAME_RE,
    TIERS,
    Target,
    Tier,
)

DESC = "Runs the demo checks. Use when the user asks for a demo."
NAME_HINT = "use lowercase letters, digits and single hyphens, like my-skill"
SPECIFIC_HINT = "name the input, the output and the situation"
THIRD_PERSON_HINT = "rewrite it in the third person, without I, we or you"


def _name(
    value: str,
    *select: str,
    dir_name: str | None = None,
    tier: Tier = "domain",
    targets: tuple[Target, ...] = DEFAULT_TARGETS,
) -> SkillResult:
    """The rules `select` (the NAME rules by default) on a skill named `value`; the folder has
    the same name unless `dir_name` says otherwise."""
    text = skill_text(f"name: {json.dumps(value)}\ndescription: {DESC}")
    folder = value if dir_name is None else dir_name
    return lint_text(text, *(select or ("SK-NAME",)), dir_name=folder, tier=tier, targets=targets)


def _reasons(result: SkillResult) -> list[object]:
    return [item.data["reason"] for item in result.findings]


# --- the rules as registered ------------------------------------------------------------------


def test_the_name_rules_are_the_five_of_the_catalog_and_need_the_frontmatter() -> None:
    assert [(item.spec.id, item.needs) for item in NAME_RULES] == [
        ("SK-NAME-001", "fm"),
        ("SK-NAME-002", "fm"),
        ("SK-NAME-003", "fm"),
        ("SK-NAME-004", "fm"),
        ("SK-NAME-005", "fm"),
    ]
    assert [item.check for item in NAME_RULES] == [
        name_001,
        name_002,
        name_003,
        name_004,
        name_005,
    ]


def test_the_description_rules_are_the_seven_of_the_catalog_and_need_the_frontmatter() -> None:
    assert [(item.spec.id, item.needs) for item in DESC_RULES] == [
        (f"SK-DESC-00{number}", "fm") for number in range(1, 8)
    ]
    assert [item.check for item in DESC_RULES] == [
        desc_001,
        desc_002,
        desc_003,
        desc_004,
        desc_005,
        desc_006,
        desc_007,
    ]


@pytest.mark.parametrize("tier", ["domain", "core", "always-on"])
def test_the_clean_fixture_passes_every_name_and_description_rule(
    tmp_path: Path, tier: Tier
) -> None:
    result = lint_folder(copy_skill(tmp_path), "SK-NAME", "SK-DESC", tier=tier)
    assert result.findings == ()
    ran = [item.status for item in result.outcomes if item.status != "n/a"]
    assert ran == ["pass"] * 12


# --- SK-NAME-001: the characters (oracles 1 and 4) --------------------------------------------


@pytest.mark.parametrize(
    "name, reason",
    [
        ("PDF-Processing", "uppercase"),
        ("-pdf", "leading_hyphen"),
        ("pdf--processing", "double_hyphen"),
        ("café", "non_ascii"),
    ],
)
def test_oracles_1_and_4_a_bad_name_fails_with_the_first_reason(name: str, reason: str) -> None:
    result = _name(name, "SK-NAME-001")
    assert verdicts(result) == [("SK-NAME-001", "error", reason)]


def test_the_finding_of_a_bad_name_says_why_and_how_to_fix_it() -> None:
    (item,) = _name("PDF-Processing", "SK-NAME-001").findings
    assert shape(item) == (
        "SK-NAME-001",
        "error",
        'name "PDF-Processing" is not valid: it has an uppercase letter',
        2,
        1,
        NAME_HINT,
        {"reason": "uppercase", "reasons": ("uppercase",)},
    )
    assert item.blocking is True


@pytest.mark.parametrize(
    "name, reasons, why",
    [
        ("", ("empty",), "it is empty"),
        ("café", ("non_ascii",), "it has a character outside ASCII"),
        ("Abc", ("uppercase",), "it has an uppercase letter"),
        ("-a", ("leading_hyphen",), "it starts with a hyphen"),
        ("a-", ("trailing_hyphen",), "it ends with a hyphen"),
        ("a--b", ("double_hyphen",), "it has two hyphens in a row"),
        ("my_skill", ("invalid_char",), "it has a character other than a-z, 0-9 and -"),
        ("my skill", ("invalid_char",), "it has a character other than a-z, 0-9 and -"),
        ("a.b", ("invalid_char",), "it has a character other than a-z, 0-9 and -"),
        ("a\nb", ("invalid_char",), "it has a character other than a-z, 0-9 and -"),
        ("É", ("non_ascii", "uppercase"), "it has a character outside ASCII"),
        ("-", ("leading_hyphen", "trailing_hyphen"), "it starts with a hyphen"),
        ("--", ("leading_hyphen", "trailing_hyphen", "double_hyphen"), "it starts with a hyphen"),
        (
            "-Café--x_",
            ("non_ascii", "uppercase", "leading_hyphen", "double_hyphen", "invalid_char"),
            "it has a character outside ASCII",
        ),
    ],
)
def test_every_reason_is_listed_in_a_fixed_order_and_the_first_is_the_reason(
    name: str, reasons: tuple[str, ...], why: str
) -> None:
    (item,) = _name(name, "SK-NAME-001").findings
    assert dict(item.data) == {"reason": reasons[0], "reasons": reasons}
    assert item.message == f'name "{name}" is not valid: {why}'


@pytest.mark.parametrize("name", ["a", "a1", "1a", "0", "a-b", "a-b-c", "my-skill-2", "a" * 64])
def test_a_name_of_lowercase_letters_digits_and_single_hyphens_passes(name: str) -> None:
    result = _name(name, "SK-NAME-001")
    assert result.findings == ()
    assert check_of(result, "SK-NAME-001").status == "pass"


@pytest.mark.parametrize(
    "name",
    [
        "",
        "A",
        "-",
        "a-",
        "-a",
        "a--b",
        "a b",
        "a_b",
        "é",
        "a\n",
        "a" * 70 + "B",
        "\uff41",
        "a\u200b",
    ],
)
def test_the_rule_fails_exactly_the_names_the_name_pattern_rejects(name: str) -> None:
    assert NAME_RE.fullmatch(name) is None
    assert verdicts(_name(name, "SK-NAME-001"))[0][:2] == ("SK-NAME-001", "error")


@pytest.mark.parametrize("name", ["a", "a-b", "0", "ab-cd-12"])
def test_the_pattern_and_the_rule_agree_on_a_good_name(name: str) -> None:
    assert NAME_RE.fullmatch(name) is not None
    assert _name(name, "SK-NAME-001").findings == ()


def test_a_long_bad_name_is_cut_in_the_message_only() -> None:
    name = "A" * 200
    (item,) = _name(name, "SK-NAME-001").findings
    assert item.message == f'name "{"A" * 80}..." is not valid: it has an uppercase letter'


def test_the_name_findings_sit_at_the_line_of_the_name_key() -> None:
    text = skill_text(f"description: {DESC}\nname: Demo")
    (item,) = lint_text(text, "SK-NAME-001").findings
    assert (item.line, item.col) == (3, 1)


# --- SK-NAME-002: the length (oracle 2) -------------------------------------------------------


def test_oracle_2_sixty_four_characters_pass_and_sixty_five_fail() -> None:
    assert _name("a" * MAX_NAME_LEN, "SK-NAME-002").findings == ()
    (item,) = _name("a" * (MAX_NAME_LEN + 1), "SK-NAME-002").findings
    assert shape(item) == (
        "SK-NAME-002",
        "error",
        "name is 65 characters long; the limit is 64",
        2,
        1,
        "shorten the name",
        {"reason": "too_long", "length": 65, "limit": 64},
    )


def test_an_empty_name_is_too_short() -> None:
    (item,) = _name("", "SK-NAME-002").findings
    assert shape(item) == (
        "SK-NAME-002",
        "error",
        "name is empty",
        2,
        1,
        "give the skill a name of 1 to 64 characters",
        {"reason": "too_short", "length": 0, "minimum": 1},
    )


def test_one_character_is_long_enough() -> None:
    assert _name("a", "SK-NAME-002").findings == ()


def test_a_name_is_measured_in_characters_not_bytes() -> None:
    assert _name("é" * MAX_NAME_LEN, "SK-NAME-002").findings == ()


# --- SK-NAME-003: the folder (oracle 3) -------------------------------------------------------


def test_oracle_3_a_name_that_is_not_the_folder_name_fails() -> None:
    text = skill_text(f"name: x\ndescription: {DESC}")
    (item,) = lint_text(text, "SK-NAME-003", dir_name="y").findings
    assert shape(item) == (
        "SK-NAME-003",
        "error",
        'name "x" does not match the folder "y"',
        2,
        1,
        "rename the folder or the name so that they are the same",
        {"reason": "mismatch", "name": "x", "dir": "y"},
    )
    assert item.blocking is True


def test_a_name_that_is_the_folder_name_passes() -> None:
    assert check_of(_name("demo", "SK-NAME-003"), "SK-NAME-003").status == "pass"


def test_the_comparison_is_exact_so_a_difference_of_case_fails() -> None:
    assert _reasons(_name("Demo", "SK-NAME-003", dir_name="demo")) == ["mismatch"]


def test_the_folder_of_a_copy_of_the_fixture_is_the_name(tmp_path: Path) -> None:
    root = copy_skill(tmp_path, "renamed-copy")
    assert lint_folder(root, "SK-NAME-003").findings == ()
    edit_frontmatter(root, {"name": "other-name"})
    assert _reasons(lint_folder(root, "SK-NAME-003")) == ["mismatch"]


def test_a_long_name_and_folder_are_cut_in_the_message_and_the_data() -> None:
    text = skill_text(f"name: {'n' * 200}\ndescription: {DESC}")
    (item,) = lint_text(text, "SK-NAME-003", dir_name="d" * 200).findings
    assert item.message == f'name "{"n" * 80}..." does not match the folder "{"d" * 80}..."'
    assert dict(item.data)["name"] == "n" * 80 + "..."
    assert dict(item.data)["dir"] == "d" * 80 + "..."


# --- SK-NAME-004: the reserved words ----------------------------------------------------------


@pytest.mark.parametrize("name", ["synced", "anthropic-skills"])
def test_a_reserved_name_is_an_error_whatever_the_target(name: str) -> None:
    variants: tuple[tuple[Target, ...], ...] = (DEFAULT_TARGETS, ("claude-ai",))
    for targets in variants:
        result = _name(name, "SK-NAME-004", targets=targets)
        first = result.findings[0]
        assert shape(first) == (
            "SK-NAME-004",
            "error",
            f'name "{name}" is reserved',
            2,
            1,
            "pick another name",
            {"reason": "reserved", "name": name},
        )
        assert first.blocking is True


def test_a_name_with_an_angle_bracket_is_an_xml_tag_error() -> None:
    for name in ("a<b", "a>b", "<tag>"):
        (item,) = _name(name, "SK-NAME-004").findings
        assert shape(item) == (
            "SK-NAME-004",
            "error",
            "name must not contain < or >",
            2,
            1,
            "remove the angle brackets",
            {"reason": "xml_tag"},
        )


def test_a_reserved_word_inside_a_name_is_a_warning_that_never_blocks() -> None:
    for tier in TIERS:
        (item,) = _name("claude-helper", "SK-NAME-004", tier=tier).findings
        assert shape(item) == (
            "SK-NAME-004",
            "warn",
            "name contains a reserved word: claude",
            2,
            1,
            "pick a name without anthropic or claude",
            {"reason": "reserved_substring", "words": ("claude",)},
        )
        assert item.blocking is False


def test_the_reserved_word_is_an_error_for_the_claude_ai_target() -> None:
    (item,) = _name("claude-helper", "SK-NAME-004", targets=("claude-ai",)).findings
    assert (item.severity, item.blocking) == ("error", True)


def test_one_target_that_makes_the_word_an_error_is_enough() -> None:
    both: tuple[Target, ...] = ("claude-code", "claude-ai", "agent-skills")
    assert _name("claude-x", "SK-NAME-004", targets=both).findings[0].severity == "error"
    assert (
        _name("claude-x", "SK-NAME-004", targets=("claude-code", "codex")).findings[0].severity
        == "warn"
    )


def test_both_reserved_words_are_listed_in_the_order_of_the_catalog() -> None:
    (item,) = _name("claude-anthropic", "SK-NAME-004").findings
    assert dict(item.data)["words"] == ("anthropic", "claude")
    assert item.message == "name contains a reserved word: anthropic, claude"


def test_the_reserved_word_is_found_in_any_case() -> None:
    assert _reasons(_name("Claude-x", "SK-NAME-004")) == ["reserved_substring"]
    assert _reasons(_name("xANTHROPICx", "SK-NAME-004")) == ["reserved_substring"]


@pytest.mark.parametrize("name", ["clause", "cla-ude", "anthrop", "release-notes", "a"])
def test_a_name_without_a_reserved_word_passes(name: str) -> None:
    result = _name(name, "SK-NAME-004")
    assert result.findings == ()
    assert check_of(result, "SK-NAME-004").status == "pass"


def test_a_name_can_break_more_than_one_reservation_and_each_is_reported() -> None:
    assert _reasons(_name("anthropic-skills", "SK-NAME-004")) == ["reserved", "reserved_substring"]
    assert _reasons(_name("claude<x>", "SK-NAME-004")) == ["xml_tag", "reserved_substring"]


# --- SK-NAME-005: generic words ---------------------------------------------------------------


@pytest.mark.parametrize("word", ["helper", "utils", "tools", "documents", "data", "files"])
def test_each_generic_word_is_flagged_as_a_segment_of_the_name(word: str) -> None:
    (item,) = _name(f"pdf-{word}", "SK-NAME-005").findings
    assert dict(item.data) == {"reason": "generic_segment", "segments": (word,)}
    assert item.severity == "warn"
    assert item.blocking is False


def test_the_finding_names_the_generic_words_in_the_order_of_the_name() -> None:
    (item,) = _name("data-helper-data", "SK-NAME-005").findings
    assert shape(item) == (
        "SK-NAME-005",
        "warn",
        "name uses generic words: data, helper",
        2,
        1,
        "name the task, not the kind of thing",
        {"reason": "generic_segment", "segments": ("data", "helper")},
    )


@pytest.mark.parametrize("name", ["database", "datafile", "tool", "invoice-parser", "utilsx", "a"])
def test_a_word_that_only_contains_a_generic_word_is_not_generic(name: str) -> None:
    assert _name(name, "SK-NAME-005").findings == ()


# --- name rules that are skipped --------------------------------------------------------------


@pytest.mark.parametrize("line", ["name:", "name: 42", "name: [a]", "name: true"])
def test_a_missing_empty_or_non_text_name_skips_every_name_rule(line: str) -> None:
    text = skill_text(f"{line}\ndescription: {DESC}")
    result = lint_text(text, "SK-NAME")
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["skipped"] * 5
    assert result.internal_errors == ()


def test_a_skill_with_no_name_key_skips_every_name_rule() -> None:
    result = lint_text(skill_text(f"description: {DESC}"), "SK-NAME")
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["skipped"] * 5


# --- SK-DESC-001 and SK-DESC-002 (oracle 6) ---------------------------------------------------


@pytest.mark.parametrize("value", ["", " ", "   ", "\t"])
def test_a_description_that_is_empty_after_stripping_fails(value: str) -> None:
    (item,) = _desc(value, "SK-DESC-001").findings
    assert shape(item) == (
        "SK-DESC-001",
        "error",
        "description is empty",
        3,
        1,
        "write one or two sentences that say what the skill does and when to use it",
        {"reason": "empty"},
    )
    assert item.blocking is True


def test_a_description_of_one_character_is_not_empty() -> None:
    assert _desc("a", "SK-DESC-001").findings == ()


def test_oracle_6_a_description_of_1024_characters_passes_and_1025_fail() -> None:
    assert _desc("d" * MAX_DESC_CHARS, "SK-DESC-002").findings == ()
    (item,) = _desc("d" * (MAX_DESC_CHARS + 1), "SK-DESC-002").findings
    assert shape(item) == (
        "SK-DESC-002",
        "error",
        "description is 1,025 characters long; the limit is 1,024",
        3,
        1,
        "cut the description down and move detail into the body",
        {"reason": "too_long", "length": 1025, "limit": 1024},
    )
    assert item.blocking is True


def test_the_length_of_a_description_is_that_of_the_parsed_string() -> None:
    folded = "description: >-\n  " + "d" * 600 + "\n  " + "d" * 424
    (item,) = lint_text(skill_text(f"name: demo\n{folded}"), "SK-DESC-002").findings
    assert dict(item.data)["length"] == 1025


# --- SK-DESC-003: the listing cut -------------------------------------------------------------


def _listing(description: int, when_to_use: int | None) -> SkillResult:
    extra = "" if when_to_use is None else f"when_to_use: {json.dumps('w' * when_to_use)}"
    return _desc("d" * description, "SK-DESC-003", extra=extra)


def test_description_and_when_to_use_may_fill_the_listing_up_to_1536_characters() -> None:
    assert _listing(1000, 535).findings == ()
    assert CC_LISTING_DESC_CAP == 1536


def test_one_more_character_than_the_listing_holds_fails_with_the_length() -> None:
    (item,) = _listing(1000, 536).findings
    assert shape(item) == (
        "SK-DESC-003",
        "warn",
        "description and when_to_use are 1,537 characters together; "
        "Claude Code cuts the listing at 1,536",
        3,
        1,
        "shorten them, or move detail into the body",
        {"reason": "listing_truncated", "length": 1537, "limit": 1536},
    )
    assert item.blocking is False


def test_without_when_to_use_the_description_alone_is_measured() -> None:
    assert _listing(1536, None).findings == ()
    assert _reasons(_listing(1537, None)) == ["listing_truncated"]


def test_an_empty_when_to_use_adds_nothing_and_a_filled_one_adds_a_separator() -> None:
    assert _desc("d" * 1536, "SK-DESC-003", extra='when_to_use: ""').findings == ()
    assert _reasons(_desc("d" * 1536, "SK-DESC-003", extra='when_to_use: "w"')) == [
        "listing_truncated"
    ]


def test_a_when_to_use_that_is_not_text_is_not_counted() -> None:
    assert _desc("d" * 1536, "SK-DESC-003", extra="when_to_use: [a, b]").findings == ()


# --- SK-DESC-004: a trigger phrase ------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Parses invoices. Use when the user shares one.",
        "Parses invoices. Use this skill when asked.",
        "Parses invoices. Use for invoice work.",
        "Parses invoices. Use if the user has one.",
        "Parses invoices. Triggers on invoice files.",
        "Parses invoices when the user attaches a PDF.",
        "Parses invoices. INVOKE WHEN a PDF arrives.",
        "Parses invoices; the trigger is a PDF.",
    ],
)
def test_a_description_with_a_trigger_phrase_passes(text: str) -> None:
    assert _desc(text, "SK-DESC-004").findings == ()


def test_a_description_with_no_trigger_phrase_is_a_warning_that_blocks_from_core() -> None:
    domain = _desc("Parses invoices into a table.", "SK-DESC-004", tier="domain")
    core = _desc("Parses invoices into a table.", "SK-DESC-004", tier="core")
    (item,) = core.findings
    assert shape(item) == (
        "SK-DESC-004",
        "warn",
        "description has no trigger phrase",
        3,
        1,
        'add a sentence such as "Use when the user asks for ..."',
        {"reason": "no_trigger"},
    )
    assert (domain.findings[0].blocking, core.findings[0].blocking) == (False, True)


def test_the_trigger_may_be_in_when_to_use() -> None:
    result = _desc("Parses invoices.", "SK-DESC-004", extra='when_to_use: "Use when asked."')
    assert result.findings == ()


def test_a_trigger_word_inside_another_word_is_not_a_trigger() -> None:
    assert _reasons(_desc("Parses invoices. Misuse for later.", "SK-DESC-004")) == ["no_trigger"]


# --- the rule and the name pattern agree (property) -------------------------------------------


@settings(max_examples=300, deadline=None)
@given(st.text(alphabet=st.characters(blacklist_categories=["Cs"]), max_size=40))
def test_the_rule_fails_a_name_exactly_when_the_name_pattern_rejects_it(name: str) -> None:
    facts = facts_with_frontmatter({"name": name, "description": DESC}, dir_name=name)
    findings = list(name_001(facts, context(select=("SK-NAME-001",))))
    assert (len(findings) == 1) == (NAME_RE.fullmatch(name) is None)
    for item in findings:
        reasons = item.data["reasons"]
        assert isinstance(reasons, tuple)
        assert reasons[0] == item.data["reason"]
        assert len(set(reasons)) == len(reasons)


@settings(max_examples=100, deadline=None)
@given(st.from_regex(NAME_RE, fullmatch=True).filter(lambda name: len(name) <= MAX_NAME_LEN))
def test_a_name_of_the_pattern_within_64_characters_has_no_finding_of_the_first_two_rules(
    name: str,
) -> None:
    facts = facts_with_frontmatter({"name": name, "description": DESC}, dir_name=name)
    assert list(name_001(facts, context(select=("SK-NAME",)))) == []
    assert list(name_002(facts, context(select=("SK-NAME",)))) == []


# --- the oracles on a copy of the fixture, with the folder named as the name ------------------


@pytest.mark.parametrize(
    "name, reason",
    [
        ("PDF-Processing", "uppercase"),
        ("-pdf", "leading_hyphen"),
        ("pdf--processing", "double_hyphen"),
        ("café", "non_ascii"),
    ],
)
def test_oracles_1_and_4_on_a_copy_of_the_fixture_with_a_folder_of_that_name(
    tmp_path: Path, name: str, reason: str
) -> None:
    root = copy_skill(tmp_path, name)
    assert verdicts(lint_folder(root, "SK-NAME")) == [("SK-NAME-001", "error", reason)]


def test_oracle_2_on_copies_of_the_fixture_named_with_64_and_65_characters(tmp_path: Path) -> None:
    fits = copy_skill(tmp_path, "a" * 64)
    too_long = copy_skill(tmp_path, "b" * 65)
    assert lint_folder(fits, "SK-NAME").findings == ()
    assert verdicts(lint_folder(too_long, "SK-NAME")) == [("SK-NAME-002", "error", "too_long")]


def test_a_trigger_phrase_may_run_from_the_description_into_when_to_use() -> None:
    result = _desc("Parses invoices. Use", "SK-DESC-004", extra='when_to_use: "when asked."')
    assert result.findings == ()
    split = _desc("Parses invoices. Use", "SK-DESC-004", extra='when_to_use: "asked."')
    assert [item.data["reason"] for item in split.findings] == ["no_trigger"]
