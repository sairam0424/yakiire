"""Suppression comments (S01 4.2, 5.5 step 10, D-S01-12): finding them and applying them.

`<!-- yakiire:ignore SK-WF-002 reason="..." -->` silences one rule on one `warn` finding. It is read
line by line over the body, outside fenced code and inline code; a line that holds the marker
`yakiire:ignore` without being a comment of the grammar is malformed (SK-CFG-001 reports it). Where
the comment must sit depends on the finding: inside the step (a finding with a `span`), on the same
line, or anywhere in the body for a finding no body comment can sit next to (in the frontmatter,
anchored at 1:1, in another file, or any SK-WF-003 finding). An error is never suppressed, an info
needs none, and at tier always-on nothing is suppressed.
"""

import dataclasses

import pytest

from tests.core.lint.helpers import finding
from yakiire.core.lint.models import Finding
from yakiire.core.lint.suppress import (
    IgnoreComment,
    MalformedIgnore,
    apply_suppression,
    find_ignores,
)
from yakiire.core.skillfmt.constants import MAX_REGEX_LINE_CHARS, Severity, Tier


def _comment(rule: str = "SK-WF-002", reason: str = "user-facing summary") -> str:
    return f'<!-- yakiire:ignore {rule} reason="{reason}" -->'


def _ignores(body: str, first: int = 5) -> tuple[IgnoreComment, ...]:
    return find_ignores(body, first)[0]


def _malformed(body: str, first: int = 5) -> tuple[MalformedIgnore, ...]:
    return find_ignores(body, first)[1]


# --- finding the comments ---------------------------------------------------------------------


def test_a_comment_is_found_with_its_rule_reason_line_and_column() -> None:
    body = f"intro\n  text {_comment('SK-WF-001', 'a good reason')}\nend\n"
    (found,) = _ignores(body, first=5)
    assert found == IgnoreComment("SK-WF-001", "a good reason", line=6, col=8)


def test_a_body_without_a_marker_has_no_comment_and_nothing_malformed() -> None:
    assert find_ignores("", 3) == ((), ())
    assert find_ignores("just text\n<!-- a plain comment -->\n", 3) == ((), ())


def test_two_comments_on_one_line_are_both_found_in_order() -> None:
    body = f"{_comment('SK-WF-001', 'one one')} {_comment('SK-WF-002', 'two two')}\n"
    found = _ignores(body, first=1)
    assert [(item.rule_id, item.line, item.col) for item in found] == [
        ("SK-WF-001", 1, 1),
        ("SK-WF-002", 1, len(_comment("SK-WF-001", "one one")) + 2),
    ]


def test_the_line_number_starts_at_the_first_body_line() -> None:
    body = f"a\nb\n{_comment()}\n"
    assert _ignores(body, first=10)[0].line == 12
    assert _ignores(body, first=1)[0].line == 3


@pytest.mark.parametrize("fence", ["```", "~~~", "````", "~~~~~", "  ```", "    ~~~"])
def test_a_comment_inside_a_fenced_block_is_not_a_comment(fence: str) -> None:
    body = f"{fence}\n{_comment()}\n{fence.strip()}\n{_comment('SK-WF-001', 'real one')}\n"
    found = _ignores(body, first=1)
    assert [item.rule_id for item in found] == ["SK-WF-001"]
    assert _malformed(body, first=1) == ()


def test_a_fence_is_closed_only_by_the_same_character_and_at_least_the_same_length() -> None:
    body = f"````\n```\n~~~~\n{_comment()}\n````\n{_comment('SK-WF-001', 'real one')}\n"
    assert [item.rule_id for item in _ignores(body, first=1)] == ["SK-WF-001"]


def test_an_unclosed_fence_hides_the_rest_of_the_body() -> None:
    body = f"```\n{_comment()}\n{_comment('SK-WF-001', 'real one')}\n"
    assert _ignores(body, first=1) == ()
    assert _malformed(body, first=1) == ()


def test_a_backtick_fence_with_a_backtick_in_its_info_string_is_not_a_fence() -> None:
    body = f"```a`b\n{_comment()}\n"
    assert [item.rule_id for item in _ignores(body, first=1)] == ["SK-WF-002"]


@pytest.mark.parametrize("ticks", ["`", "``", "```"])
def test_a_comment_inside_inline_code_is_not_a_comment(ticks: str) -> None:
    body = f"text {ticks}{_comment()}{ticks} end\n"
    assert find_ignores(body, 1) == ((), ())


def test_inline_code_hides_only_its_own_span() -> None:
    body = f"`{_comment()}` then {_comment('SK-WF-001', 'real one')}\n"
    (found,) = _ignores(body, first=1)
    assert found.rule_id == "SK-WF-001"
    assert found.col == len(f"`{_comment()}` then ") + 1


def test_a_backtick_that_closes_nothing_hides_nothing() -> None:
    body = f"a ` b {_comment()}\n"
    assert [item.rule_id for item in _ignores(body, first=1)] == ["SK-WF-002"]
    mismatched = f"a `` b ` c {_comment()}\n"
    assert [item.rule_id for item in _ignores(mismatched, first=1)] == ["SK-WF-002"]


def test_a_run_closes_at_the_next_run_of_its_own_width_not_at_a_run_of_another_width() -> None:
    body = f"`` a ` {_comment()} `` end\n"
    assert find_ignores(body, 1) == ((), ())


def test_a_run_with_no_partner_does_not_hide_the_pair_that_follows() -> None:
    body = f"a ` b ``{_comment()}`` c\n"
    assert find_ignores(body, 1) == ((), ())


@pytest.mark.parametrize(
    "line",
    [
        '<!-- yakiire:ignore SK-wf-002 reason="lower case id" -->',
        '<!-- yakiire:ignore SK-WF-2 reason="short number" -->',
        '<!-- yakiire:ignore SK-WF-002 reason="ab" -->',
        f'<!-- yakiire:ignore SK-WF-002 reason="{"x" * 201}" -->',
        "<!-- yakiire:ignore SK-WF-002 -->",
        '<!-- yakiire:ignore SK-WF-002 reason="no end"',
        "<!-- yakiire:ignore SK-WF-002 reason=no quotes -->",
        "see yakiire:ignore in the docs",
        '<!-- yakiire:ignore\nSK-WF-002 reason="two lines" -->',
    ],
)
def test_a_marker_that_does_not_match_the_grammar_is_malformed(line: str) -> None:
    ignores, malformed = find_ignores(f"x\n{line}\n", 1)
    assert ignores == ()
    assert len(malformed) >= 1
    assert malformed[0].line == 2


def test_the_malformed_marker_is_reported_at_its_own_line_and_column() -> None:
    body = 'one\n  a <!-- yakiire:ignore SK-WF-002 reason="ab" -->\n'
    (bad,) = _malformed(body, first=7)
    assert bad == MalformedIgnore(line=8, col=10)


def test_a_valid_comment_next_to_a_malformed_one_is_still_a_comment() -> None:
    body = f'<!-- yakiire:ignore SK-WF-002 reason="ab" --> {_comment("SK-WF-001", "real one")}\n'
    ignores, malformed = find_ignores(body, 1)
    assert [item.rule_id for item in ignores] == ["SK-WF-001"]
    assert len(malformed) == 1


def test_a_marker_in_a_fence_or_in_inline_code_is_not_malformed() -> None:
    body = "```\nyakiire:ignore anything\n```\n`yakiire:ignore`\n"
    assert find_ignores(body, 1) == ((), ())


def test_a_near_miss_of_the_marker_is_not_a_marker() -> None:
    assert find_ignores("<!-- yakiire:ignor SK-WF-002 -->\n<!-- yakiire ignore -->\n", 1) == (
        (),
        (),
    )


def test_a_marker_right_after_an_inline_code_span_is_not_inside_it() -> None:
    assert _malformed("`a`yakiire:ignore SK-WF-002\n", 1) == (MalformedIgnore(1, 4),)


def test_the_text_between_two_inline_code_spans_is_not_code() -> None:
    body = "`a` yakiire:ignore SK-WF-002 `c`\n"
    assert _malformed(body, 1) == (MalformedIgnore(1, 5),)


def test_a_backtick_run_with_no_partner_is_plain_text() -> None:
    assert _malformed("`` a ` yakiire:ignore SK-WF-002\n", 1) == (MalformedIgnore(1, 8),)


def test_the_reason_may_be_three_to_two_hundred_characters() -> None:
    assert len(_ignores(f"{_comment(reason='abc')}\n", 1)) == 1
    assert len(_ignores(f"{_comment(reason='x' * 200)}\n", 1)) == 1
    assert _ignores(f"{_comment(reason='ab')}\n", 1) == ()
    assert _ignores(f"{_comment(reason='x' * 201)}\n", 1) == ()


def test_a_line_over_the_regex_limit_is_not_read() -> None:
    long_line = _comment() + "y" * MAX_REGEX_LINE_CHARS
    assert find_ignores(f"{long_line}\n{_comment('SK-WF-001', 'real one')}\n", 1)[0] == (
        IgnoreComment("SK-WF-001", "real one", line=2, col=1),
    )
    exact = _comment() + "y" * (MAX_REGEX_LINE_CHARS - len(_comment()))
    assert len(exact) == MAX_REGEX_LINE_CHARS
    assert len(_ignores(f"{exact}\n", 1)) == 1


def test_the_found_values_are_frozen() -> None:
    (found,) = _ignores(f"{_comment()}\n", 1)
    bad = MalformedIgnore(line=1, col=1)
    for target, names in ((found, ("rule_id", "reason", "line", "col")), (bad, ("line", "col"))):
        for name in names:
            with pytest.raises(dataclasses.FrozenInstanceError):
                setattr(target, name, 9)


# --- applying them ----------------------------------------------------------------------------


def _warn(
    rule: str = "SK-WF-002",
    *,
    line: int = 12,
    col: int = 3,
    file: str = "SKILL.md",
    span: tuple[int, int] | None = None,
    severity: Severity = "warn",
) -> Finding:
    return finding(rule, severity, file=file, line=line, col=col, span=span)


def _at(line: int, rule: str = "SK-WF-002") -> IgnoreComment:
    return IgnoreComment(rule, "a reason", line=line, col=1)


def _apply(
    findings: tuple[Finding, ...],
    ignores: tuple[IgnoreComment, ...],
    *,
    tier: Tier = "domain",
    fm_last_line: int | None = 4,
    skill_file: str = "SKILL.md",
) -> tuple[bool, ...]:
    out = apply_suppression(
        findings, ignores, tier=tier, fm_last_line=fm_last_line, skill_file=skill_file
    )
    return tuple(item.suppressed for item in out)


@pytest.mark.parametrize(
    "stray",
    [
        _warn(file="references/a.md"),
        _warn(line=1, col=1),
        _warn(line=3),
        _warn("SK-WF-003"),
    ],
)
def test_a_file_scoped_finding_needs_a_comment_of_its_own_rule(stray: Finding) -> None:
    other = (_at(12, "SK-WF-001"),)
    assert _apply((stray,), other) == (False,)
    mine = (_at(40, stray.rule_id),)
    assert _apply((stray,), mine) == (True,)


def test_a_comment_on_the_same_line_suppresses_a_warn_finding_of_its_rule() -> None:
    assert _apply((_warn(line=12),), (_at(12),)) == (True,)


def test_a_comment_on_another_line_or_for_another_rule_does_nothing() -> None:
    assert _apply((_warn(line=12),), (_at(11),)) == (False,)
    assert _apply((_warn(line=12),), (_at(13),)) == (False,)
    assert _apply((_warn(line=12),), (_at(12, "SK-WF-001"),)) == (False,)


def test_an_error_is_never_suppressed_and_an_info_needs_no_suppression() -> None:
    assert _apply((_warn(severity="error"),), (_at(12),)) == (False,)
    assert _apply((_warn(severity="info"),), (_at(12),)) == (False,)


@pytest.mark.parametrize(
    "comment_line, expected", [(9, False), (10, True), (13, True), (14, False)]
)
def test_a_step_finding_is_suppressed_by_a_comment_inside_its_lines(
    comment_line: int, expected: bool
) -> None:
    step = _warn(line=10, col=1, span=(10, 13))
    assert _apply((step,), (_at(comment_line),)) == (expected,)


def test_a_step_finding_is_not_suppressed_by_a_same_line_comment_outside_its_span() -> None:
    step = _warn(line=10, col=1, span=(10, 11))
    assert _apply((step,), (_at(30),)) == (False,)


@pytest.mark.parametrize(
    "target",
    [
        _warn("SK-DESC-006", line=3, col=1),
        _warn("SK-DESC-006", line=4, col=9),
        _warn("SK-WF-001", line=1, col=1),
        _warn("SK-REF-003", line=40, col=2, file="references/big.md"),
        _warn("SK-WF-003", line=22, col=5),
    ],
    ids=["frontmatter", "closing-delimiter", "anchored-1-1", "other-file", "wf-003"],
)
def test_a_finding_no_body_comment_can_sit_next_to_is_suppressed_by_any_comment(
    target: Finding,
) -> None:
    far_away = _at(99, target.rule_id)
    assert _apply((target,), (far_away,)) == (True,)


def test_a_body_finding_just_after_the_frontmatter_needs_a_comment_on_its_line() -> None:
    target = _warn("SK-DESC-006", line=5, col=1)
    assert _apply((target,), (_at(99, "SK-DESC-006"),)) == (False,)
    assert _apply((target,), (_at(5, "SK-DESC-006"),)) == (True,)


def test_without_a_frontmatter_a_low_line_is_not_file_scoped() -> None:
    target = _warn("SK-DESC-006", line=3, col=2)
    assert _apply((target,), (_at(99, "SK-DESC-006"),), fm_last_line=None) == (False,)


def test_a_finding_at_line_one_with_another_column_is_not_file_scoped() -> None:
    target = _warn("SK-WF-001", line=1, col=2)
    assert _apply((target,), (_at(99, "SK-WF-001"),), fm_last_line=None) == (False,)


def test_the_name_of_the_skill_file_is_the_one_given() -> None:
    target = _warn("SK-WF-001", line=12, col=3, file="skill.md")
    assert _apply((target,), (_at(99, "SK-WF-001"),)) == (True,)
    assert _apply((target,), (_at(99, "SK-WF-001"),), skill_file="skill.md") == (False,)
    assert _apply((target,), (_at(12, "SK-WF-001"),), skill_file="skill.md") == (True,)


@pytest.mark.parametrize("tier, expected", [("domain", True), ("core", True), ("always-on", False)])
def test_nothing_is_suppressed_at_always_on(tier: Tier, expected: bool) -> None:
    assert _apply((_warn(line=12),), (_at(12),), tier=tier) == (expected,)


def test_suppression_returns_new_findings_and_leaves_the_old_ones_alone() -> None:
    original = _warn(line=12)
    (changed,) = apply_suppression(
        (original,), (_at(12),), tier="domain", fm_last_line=4, skill_file="SKILL.md"
    )
    assert original.suppressed is False
    assert changed is not original
    assert changed.suppressed is True
    for name in ("rule_id", "severity", "message", "file", "line", "col", "hint", "data", "span"):
        assert getattr(changed, name) == getattr(original, name)


def test_a_finding_that_stays_is_the_same_object() -> None:
    original = _warn(line=12)
    (kept,) = apply_suppression(
        (original,), (_at(5),), tier="domain", fm_last_line=4, skill_file="SKILL.md"
    )
    assert kept is original


def test_the_order_and_the_length_of_the_findings_are_kept() -> None:
    items = (_warn(line=12), _warn("SK-WF-001", line=14), _warn(line=15), _warn(line=12))
    out = apply_suppression(
        items, (_at(12), _at(14, "SK-WF-001")), tier="domain", fm_last_line=4, skill_file="SKILL.md"
    )
    assert [item.suppressed for item in out] == [True, True, False, True]
    assert [(item.rule_id, item.line) for item in out] == [
        (item.rule_id, item.line) for item in items
    ]
    assert isinstance(out, tuple)


def test_no_comment_and_no_finding_are_fine() -> None:
    assert apply_suppression((), (), tier="domain", fm_last_line=None, skill_file="SKILL.md") == ()
    one = (_warn(),)
    assert apply_suppression(one, (), tier="domain", fm_last_line=4, skill_file="SKILL.md") == one
