"""SK-BODY-001 to SK-BODY-004: the size of the file, the body and the always-loaded listing
(S01 5.4, D-S01-6, D-S01-8, oracle 12). The reference rules SK-REF-001 to SK-REF-004 belong in this
file too and are added by the step that builds them.

BODY-001 counts the lines of the whole file and 500 fails (D-S01-6); BODY-002 counts the estimated
tokens of the body (one per four bytes, rounded up); BODY-003 wants one line that is not blank;
BODY-004 looks at the stage-1 listing (`name: description` and `when_to_use`), which Claude Code
loads in every session: over 100 tokens is an info, over 150 a warning that blocks at tier
always-on. Findings about the whole file or the body sit at line 1, column 1, so that one comment
anywhere in the body can suppress them; BODY-004 sits at the description key.
"""

import json
from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    check_of,
    context,
    copy_skill,
    facts_of,
    lint_folder,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import RuleSkipped, SkillCheck, SkillResult
from yakiire.core.lint.rules.body import RULES, body_001, body_002, body_003, body_004
from yakiire.core.skillfmt.constants import (
    MAX_BODY_TOKENS,
    MAX_SKILL_LINES_EXCLUSIVE,
    STAGE1_TARGET_TOKENS,
    STAGE1_WARN_TOKENS,
    TIERS,
    Tier,
)
from yakiire.core.skillfmt.tokens import estimate_tokens

FRONT = "---\nname: demo\ndescription: Use when the user asks for a demo.\n---\n"
LISTING_PREFIX = len("demo: ")


def _file_of(lines: int) -> str:
    """A skill file of exactly `lines` lines, each ending in a newline."""
    return FRONT + "x\n" * (lines - 4)


def _body(body: str, *select: str, tier: Tier = "domain") -> SkillResult:
    return lint_text(
        skill_text("name: demo\ndescription: Use when asked.", body), *select, tier=tier
    )


def _listing(description_chars: int, *, tier: Tier = "domain", extra: str = "") -> SkillResult:
    block = f"name: demo\ndescription: {json.dumps('d' * description_chars)}"
    return lint_text(skill_text(block + extra), "SK-BODY-004", tier=tier)


def test_the_body_rules_are_the_four_of_the_catalog_with_the_input_each_needs() -> None:
    assert [(item.spec.id, item.needs) for item in RULES] == [
        ("SK-BODY-001", "text"),
        ("SK-BODY-002", "body"),
        ("SK-BODY-003", "body"),
        ("SK-BODY-004", "fm"),
    ]
    assert [item.check for item in RULES] == [body_001, body_002, body_003, body_004]


# --- SK-BODY-001: the lines of the file (oracle 12) -------------------------------------------


def test_oracle_12_a_file_of_499_lines_passes_and_one_of_500_fails() -> None:
    assert lint_text(_file_of(499), "SK-BODY-001").findings == ()
    result = lint_text(_file_of(500), "SK-BODY-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-BODY-001",
        "warn",
        "SKILL.md has 500 lines; it must have fewer than 500",
        1,
        1,
        "move detail into files under references/ and link them from the body",
        {"reason": "too_many_lines", "lines": 500, "limit": 500},
    )
    assert MAX_SKILL_LINES_EXCLUSIVE == 500


def test_a_longer_file_reports_its_own_line_count() -> None:
    (item,) = lint_text(_file_of(1234), "SK-BODY-001").findings
    assert item.message == "SKILL.md has 1,234 lines; it must have fewer than 500"
    assert dict(item.data)["lines"] == 1234


def test_a_last_line_without_a_newline_is_a_line() -> None:
    assert lint_text(_file_of(499) + "last", "SK-BODY-001").findings[0].data["lines"] == 500
    assert lint_text(_file_of(498) + "last", "SK-BODY-001").findings == ()


def test_the_lines_of_a_file_with_crlf_are_the_same() -> None:
    assert lint_text(_file_of(499).replace("\n", "\r\n"), "SK-BODY-001").findings == ()
    assert len(lint_text(_file_of(500).replace("\n", "\r\n"), "SK-BODY-001").findings) == 1


def test_the_whole_file_counts_and_not_only_the_body() -> None:
    text = "---\nname: demo\ndescription: d\n" + "# comment\n" * 100 + "---\n" + "x\n" * 396
    assert text.count("\n") == 500
    assert len(lint_text(text, "SK-BODY-001").findings) == 1


def test_the_file_is_measured_even_when_the_frontmatter_is_never_closed() -> None:
    result = lint_text("---\n" + "x\n" * 600, "SK-BODY-001")
    assert [item.rule_id for item in result.findings] == ["SK-BODY-001"]


def test_too_many_lines_is_a_warning_that_blocks_from_core() -> None:
    domain = lint_text(_file_of(500), "SK-BODY-001", tier="domain").findings[0]
    core = lint_text(_file_of(500), "SK-BODY-001", tier="core").findings[0]
    assert (domain.blocking, core.blocking) == (False, True)


def test_one_comment_in_the_body_suppresses_the_line_count_at_core() -> None:
    note = '<!-- yakiire:ignore SK-BODY-001 reason="a long reference on purpose" -->\n'
    result = lint_text(FRONT + note + "x\n" * 496, "SK-BODY-001", tier="core")
    (item,) = result.findings
    assert (item.suppressed, item.blocking) == (True, False)
    assert check_of(result, "SK-BODY-001").status == "pass"


def test_a_file_with_no_text_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "demo"
    (root).mkdir()
    assert check_of(lint_folder(root, "SK-BODY-001"), "SK-BODY-001").status == "skipped"


def test_a_copy_of_the_fixture_stretched_to_the_limit(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    path = root / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    lines = text.count("\n")
    path.write_text(text + "filler\n" * (MAX_SKILL_LINES_EXCLUSIVE - 1 - lines), encoding="utf-8")
    assert lint_folder(root, "SK-BODY-001").findings == ()
    path.write_text(path.read_text(encoding="utf-8") + "filler\n", encoding="utf-8")
    assert [item.rule_id for item in lint_folder(root, "SK-BODY-001").findings] == ["SK-BODY-001"]


# --- SK-BODY-002: the tokens of the body ------------------------------------------------------


def test_a_body_of_5000_tokens_passes_and_one_more_fails() -> None:
    assert _body("x" * (4 * MAX_BODY_TOKENS), "SK-BODY-002").findings == ()
    result = _body("x" * (4 * MAX_BODY_TOKENS + 1), "SK-BODY-002")
    (item,) = result.findings
    assert shape(item) == (
        "SK-BODY-002",
        "warn",
        "the body is about 5,001 tokens; the limit is 5,000",
        1,
        1,
        "cut repeated text and move reference material into references/",
        {"reason": "too_many_tokens", "tokens": 5001, "limit": 5000},
    )


def test_the_tokens_of_the_body_are_the_estimate_of_the_whole_stage_two_text() -> None:
    body = "é" * 10_001
    assert estimate_tokens(body) == 5001
    assert _body("é" * 10_000, "SK-BODY-002").findings == ()
    assert [item.rule_id for item in _body(body, "SK-BODY-002").findings] == ["SK-BODY-002"]


def test_too_many_tokens_blocks_from_core_and_not_at_domain() -> None:
    body = "x" * (4 * MAX_BODY_TOKENS + 4)
    assert _body(body, "SK-BODY-002", tier="domain").findings[0].blocking is False
    assert _body(body, "SK-BODY-002", tier="core").findings[0].blocking is True


def test_the_body_rules_are_skipped_when_the_frontmatter_is_never_closed() -> None:
    result = lint_text("---\nname: demo\n" + "x" * 30_000, "SK-BODY-002", "SK-BODY-003")
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["skipped"] * 2


# --- SK-BODY-003: a body that is not empty ----------------------------------------------------


@pytest.mark.parametrize("body", ["", "\n", "   \n", "\n\n\t \n", " \n"])
def test_a_body_with_nothing_but_blanks_is_empty(body: str) -> None:
    result = _body(body, "SK-BODY-003")
    (item,) = result.findings
    assert shape(item) == (
        "SK-BODY-003",
        "warn",
        "the body is empty",
        1,
        1,
        "write the steps of the procedure under the frontmatter",
        {"reason": "empty_body"},
    )


@pytest.mark.parametrize("body", ["x", "\n\nx\n", "  x  ", "# Title\n", "<!-- note -->\n"])
def test_a_body_with_one_line_that_is_not_blank_passes(body: str) -> None:
    result = _body(body, "SK-BODY-003")
    assert result.findings == ()
    assert check_of(result, "SK-BODY-003").status == "pass"


def test_an_empty_body_blocks_from_core() -> None:
    assert _body("", "SK-BODY-003", tier="domain").findings[0].blocking is False
    assert _body("", "SK-BODY-003", tier="core").findings[0].blocking is True


# --- SK-BODY-004: the listing that every session carries --------------------------------------


@pytest.mark.parametrize(
    "chars, expected",
    [
        (STAGE1_TARGET_TOKENS * 4 - LISTING_PREFIX, []),
        (STAGE1_TARGET_TOKENS * 4 - LISTING_PREFIX + 1, ["stage1_over_target"]),
        (STAGE1_WARN_TOKENS * 4 - LISTING_PREFIX, ["stage1_over_target"]),
        (STAGE1_WARN_TOKENS * 4 - LISTING_PREFIX + 1, ["stage1_over_limit"]),
    ],
)
def test_over_100_tokens_is_an_info_and_over_150_a_warning(chars: int, expected: list[str]) -> None:
    assert [item.data["reason"] for item in _listing(chars).findings] == expected


def test_the_info_and_the_warning_say_how_far_over_the_listing_is() -> None:
    (info,) = _listing(395).findings
    assert shape(info) == (
        "SK-BODY-004",
        "info",
        "the name and description take about 101 tokens in every session; the target is 100",
        3,
        1,
        "shorten the description and when_to_use",
        {"reason": "stage1_over_target", "tokens": 101, "limit": 100},
    )
    (warn,) = _listing(595).findings
    assert shape(warn) == (
        "SK-BODY-004",
        "warn",
        "the name and description take about 151 tokens in every session; the limit is 150",
        3,
        1,
        "shorten the description and when_to_use",
        {"reason": "stage1_over_limit", "tokens": 151, "limit": 150},
    )


def test_the_listing_warning_blocks_at_always_on_only_and_the_info_never_does() -> None:
    blocking = {tier: _listing(595, tier=tier).findings[0].blocking for tier in TIERS}
    assert blocking == {"domain": False, "core": False, "always-on": True}
    assert [_listing(395, tier=tier).findings[0].blocking for tier in TIERS] == [False] * 3


def test_when_to_use_is_part_of_the_listing() -> None:
    extra = "\nwhen_to_use: " + json.dumps("w" * 400)
    assert [item.data["reason"] for item in _listing(100, extra=extra).findings] == [
        "stage1_over_target"
    ]


def test_a_skill_that_turns_model_invocation_off_has_no_listing() -> None:
    assert _listing(900, extra="\ndisable-model-invocation: true").findings == ()
    assert _listing(900, extra="\ndisable-model-invocation: yes").findings == ()
    assert len(_listing(900, extra="\ndisable-model-invocation: false").findings) == 1


@pytest.mark.parametrize(
    "block",
    ["name: 5\ndescription: Use when asked.", "name: demo\ndescription:", "description: Use when."],
)
def test_a_listing_that_cannot_be_formed_is_skipped(block: str) -> None:
    result = lint_text(skill_text(block), "SK-BODY-004")
    assert result.findings == ()
    assert check_of(result, "SK-BODY-004").status == "skipped"


def test_a_short_listing_passes() -> None:
    result = _listing(50)
    assert result.findings == ()
    assert check_of(result, "SK-BODY-004").status == "pass"


def test_the_fixtures_listing_is_well_under_the_target(tmp_path: Path) -> None:
    result = lint_folder(copy_skill(tmp_path), "SK-BODY", tier="always-on")
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 4


# --- a rule called on a skill that lacks its input skips itself -------------------------------


@pytest.mark.parametrize("check", [body_002, body_003])
def test_a_body_rule_called_on_a_skill_with_no_body_is_skipped(check: SkillCheck) -> None:
    with pytest.raises(RuleSkipped):
        list(check(facts_of("---\nname: demo\n"), context(select=("SK-BODY",))))


def test_the_listing_rule_called_on_a_skill_with_no_listing_is_skipped() -> None:
    with pytest.raises(RuleSkipped):
        list(body_004(facts_of("no frontmatter\n"), context(select=("SK-BODY",))))
