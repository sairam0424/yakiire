"""SK-CFG-001: every `yakiire:ignore` comment follows the grammar (S01 4.2, D-S01-12).

A suppression comment is `<!-- yakiire:ignore SK-XXX-000 reason="3 to 200 characters" -->`. A line
of the body that holds the marker `yakiire:ignore` outside fenced code and inline code without being
such a comment is malformed: it suppresses nothing, so the rule warns, once for each marker, at the
marker. A well-formed comment that names a rule that does not exist or cannot be suppressed is
inert, and the rule says nothing about it (documented in `lint explain SK-CFG-001`).
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import FM, lint_body
from tests.core.lint.helpers import check_of, lint_text, shape, skill_text
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.config_rule import RULES, cfg_001
from yakiire.core.skillfmt.constants import TIERS

BODY_START = 5
MESSAGE = "the yakiire:ignore comment is malformed, so it suppresses nothing"
HINT = 'write <!-- yakiire:ignore SK-WF-002 reason="3 to 200 characters" -->'
VALID = '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->'


def _lint(body: str, front: str = FM) -> SkillResult:
    return lint_text(skill_text(front, body), "SK-CFG-001")


def test_the_rule_is_the_one_of_the_catalog_and_needs_a_body() -> None:
    (rule,) = RULES
    assert (rule.spec.id, rule.needs, rule.check) == ("SK-CFG-001", "body", cfg_001)


def test_a_comment_with_no_reason_is_malformed_at_the_marker() -> None:
    result = _lint("text <!-- yakiire:ignore SK-WF-002 -->\n")
    (item,) = result.findings
    assert shape(item) == (
        "SK-CFG-001",
        "warn",
        MESSAGE,
        BODY_START,
        11,
        HINT,
        {"reason": "bad_ignore_comment"},
    )
    assert (item.blocking, result.summary.gate) == (False, "pass")


@pytest.mark.parametrize(
    "comment",
    [
        "<!-- yakiire:ignore SK-WF-002 -->",
        '<!-- yakiire:ignore SK-WF-002 reason="" -->',
        '<!-- yakiire:ignore SK-WF-002 reason="ab" -->',
        f'<!-- yakiire:ignore SK-WF-002 reason="{"x" * 201}" -->',
        '<!-- yakiire:ignore sk-wf-002 reason="a reason" -->',
        '<!-- yakiire:ignore SK-WF-2 reason="a reason" -->',
        '<!-- yakiire:ignore SK-WF-0022 reason="a reason" -->',
        "<!-- yakiire:ignore SK-WF-002 reason=none -->",
        "<!-- yakiire:ignore SK-WF-002 reason='single quotes' -->",
        '<!-- yakiire:ignore SK-WF-002 reason="a reason" extra -->',
        '<!-- yakiire:ignore reason="a reason" -->',
        '<!-- yakiire:ignore SK-WF-002 reason="a reason"',
        '<!-- yakiire:ignore SK-WF-002 reason="a "quoted" reason" -->',
        '<!-- yakiire:ignore SK-WF-002  reason = "a reason" -->',
        "<!-- yakiire:ignore -->",
        "yakiire:ignore",
        'yakiire:ignore SK-WF-002 reason="a reason"',
        '<!--yakiire:ignore SK-WF-002 reason="a reason"-- >',
    ],
)
def test_text_that_is_not_a_comment_of_the_grammar_is_malformed(comment: str) -> None:
    result = _lint(f"{comment}\n")
    assert [(item.line, dict(item.data)["reason"]) for item in result.findings] == [
        (BODY_START, "bad_ignore_comment")
    ]


@pytest.mark.parametrize(
    "comment",
    [
        VALID,
        '<!-- yakiire:ignore SK-WF-002 reason="abc" -->',
        f'<!-- yakiire:ignore SK-WF-002 reason="{"x" * 200}" -->',
        '<!--yakiire:ignore SK-WF-002 reason="no spaces around"-->',
        '<!--   yakiire:ignore   SK-WF-002   reason="many spaces"   -->',
        '<!-- yakiire:ignore SK-ZZZ-999 reason="a rule that does not exist" -->',
        '<!-- yakiire:ignore SK-FM-001 reason="an error rule, so it does nothing" -->',
        '<!-- yakiire:ignore SK-WF-002 reason="   " -->',
        '<!-- yakiire:ignore SK-WF-002 reason="yakiire:ignore inside the reason" -->',
    ],
)
def test_a_comment_of_the_grammar_is_not_malformed_even_when_it_does_nothing(
    comment: str,
) -> None:
    assert _lint(f"{comment}\n").findings == ()


def test_every_malformed_marker_of_a_line_is_a_finding_at_its_own_column() -> None:
    body = f"{VALID} yakiire:ignore and yakiire:ignore again\n"
    columns = [item.col for item in _lint(body).findings]
    assert columns == [len(VALID) + 2, len(VALID) + 2 + len("yakiire:ignore and ")]


def test_every_line_with_a_malformed_marker_is_its_own_finding() -> None:
    result = _lint("ok\nyakiire:ignore\n\n<!-- yakiire:ignore -->\n")
    assert [(item.line, item.col) for item in result.findings] == [
        (BODY_START + 1, 1),
        (BODY_START + 3, 6),
    ]


def test_a_marker_in_a_fenced_block_or_in_inline_code_is_not_a_comment() -> None:
    body = (
        "```\nyakiire:ignore\n```\nwrite `yakiire:ignore` like that\n``<!-- yakiire:ignore -->``\n"
    )
    assert _lint(body).findings == ()


def test_a_marker_in_the_frontmatter_is_not_the_body() -> None:
    assert _lint("ok\n", f"{FM}\nmetadata:\n  note: yakiire:ignore").findings == ()


def test_a_line_over_the_regex_limit_is_not_read_and_the_numbers_go_on() -> None:
    long_line = "yakiire:ignore " * 1_000
    result = _lint(f"yakiire:ignore\n{long_line}\nyakiire:ignore\n")
    assert [item.line for item in result.findings] == [BODY_START, BODY_START + 2]


def test_a_malformed_marker_is_reported_at_every_tier_and_a_clean_body_passes() -> None:
    for tier in TIERS:
        result = lint_text(skill_text(FM, "yakiire:ignore\n"), "SK-CFG-001", tier=tier)
        assert [item.severity for item in result.findings] == ["warn"]
        assert not any(item.blocking for item in result.findings)
        clean = lint_text(skill_text(FM, f"{VALID}\n"), "SK-CFG-001", tier=tier)
        assert check_of(clean, "SK-CFG-001").status == "pass"


def test_a_warning_about_a_marker_can_be_suppressed_on_its_own_line() -> None:
    comment = '<!-- yakiire:ignore SK-CFG-001 reason="a quoted example" -->'
    result = _lint(f"yakiire:ignore {comment}\nyakiire:ignore\n")
    assert [(item.line, item.suppressed) for item in result.findings] == [
        (BODY_START, True),
        (BODY_START + 1, False),
    ]


def test_blanks_before_a_marker_are_columns_and_a_body_of_blanks_has_none() -> None:
    assert [item.col for item in _lint("\t\tyakiire:ignore\n").findings] == [3]
    for blank in (" ", "\t", "\n"):
        assert _lint(blank * 5_000).findings == ()


def test_the_rule_gives_no_verdict_without_a_body() -> None:
    result = lint_text("---\nname: x\n", "SK-CFG-001")
    assert check_of(result, "SK-CFG-001").status == "skipped"


def test_more_findings_than_a_skill_may_have_make_the_result_partial(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "yakiire:ignore\n" * 10_050, "SK-CFG-001")
    assert len(result.findings) == 10_000
    assert result.partial is True
