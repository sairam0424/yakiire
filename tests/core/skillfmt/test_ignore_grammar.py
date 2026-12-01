"""The suppression-comment grammar, written once so lint's suppression and the scanner's
allow-list cannot drift apart."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.skillfmt.ignore_grammar import (
    IGNORE_RE,
    IGNORE_TAIL_RE,
    is_ignore_comment,
    is_ignore_tail,
)

SPEC_COMMENT = '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->'


def comment(reason: str, rule: str = "SK-WF-002") -> str:
    return f'<!-- yakiire:ignore {rule} reason="{reason}" -->'


def test_the_two_patterns_are_the_spec_grammar_verbatim() -> None:
    assert IGNORE_RE.pattern == (
        r'<!--\s*yakiire:ignore\s+(SK-[A-Z]+-\d{3})\s+reason="([^"]{3,200})"\s*-->'
    )
    assert IGNORE_TAIL_RE.pattern == (
        r'\s*yakiire:ignore\s+SK-[A-Z]+-\d{3}\s+reason="[^"]{3,200}"\s*-->'
    )


def test_the_spec_example_is_accepted_and_yields_the_rule_and_the_reason() -> None:
    assert is_ignore_comment(SPEC_COMMENT)
    match = IGNORE_RE.search(f"text {SPEC_COMMENT} more")
    assert match is not None
    assert match.groups() == ("SK-WF-002", "user-facing summary, no command")


@pytest.mark.parametrize(
    "text",
    [
        '<!--yakiire:ignore SK-WF-002 reason="abc"-->',
        '<!--   yakiire:ignore    SK-WF-002    reason="abc"   -->',
        '<!--\nyakiire:ignore\tSK-WF-002\nreason="abc"\n-->',
        comment("abc"),
        comment("a" * 200),
        comment("with, punctuation: (and) 'quotes'"),
        comment("café ✓"),
        comment("abc", rule="SK-FM-005"),
        comment("abc", rule="SK-WF-999"),
    ],
)
def test_a_well_formed_comment_is_accepted(text: str) -> None:
    assert is_ignore_comment(text)


@pytest.mark.parametrize(
    "text",
    [
        comment("ab"),  # a reason of 2 characters
        comment("a" * 201),  # a reason of 201 characters
        comment(""),
        comment('has "quotes" inside'),
        comment("abc", rule="sk-wf-002"),  # lower case
        comment("abc", rule="SK-wf-002"),
        comment("abc", rule="SK-WF-02"),  # two digits
        comment("abc", rule="SK-WF-0022"),  # four digits
        comment("abc", rule="SK-WF"),
        comment("abc", rule="SKWF-002"),
        '<!-- yakiire:IGNORE SK-WF-002 reason="abc" -->',  # case-sensitive keyword
        '<!-- Yakiire:ignore SK-WF-002 reason="abc" -->',
        '<!-- yakiire:ignore SK-WF-002 reason="abc"',  # no close
        '<!-- yakiire:ignore SK-WF-002 reason="abc" --',
        "<!-- yakiire:ignore SK-WF-002 reason=abc -->",  # no quotes
        "<!-- yakiire:ignore SK-WF-002 reason='abc' -->",  # single quotes
        "<!-- yakiire:ignore SK-WF-002 -->",  # no reason
        '<!-- yakiire:ignore SK-WF-002 reason="abc" extra -->',
        '<!-- yakiire:ignore SK-WF-002 reason="abc" --> trailing',
        'leading <!-- yakiire:ignore SK-WF-002 reason="abc" -->',
        '<!-- yakiire:ignoreSK-WF-002 reason="abc" -->',
        '<!-- yakiire:ignore SK-WF-002reason="abc" -->',
        '<!-- yakiire:ignore SK-WF-002 reason = "abc" -->',
        "",
    ],
)
def test_anything_else_is_not_the_grammar(text: str) -> None:
    assert not is_ignore_comment(text)


def test_a_newline_inside_the_reason_is_accepted_because_the_spec_regex_allows_it() -> None:
    """The plan says "no newline inside", but the spec's `[^"]{3,200}` matches a newline, and the
    regex is the grammar (it is pinned verbatim above). If the owner wants newlines refused, the
    regex changes in one place and this test flips with it."""
    assert is_ignore_comment(comment("two\nlines"))


def test_the_tail_is_the_same_grammar_right_after_the_opening() -> None:
    text = f"before {SPEC_COMMENT} after"
    opening = text.index("<!--")
    assert is_ignore_tail(text, opening + len("<!--"))
    assert not is_ignore_tail(text, opening)  # `<!--` itself is not the tail
    assert not is_ignore_tail(text, 0)


def test_the_tail_ignores_what_follows_the_closing_marker() -> None:
    text = f"{SPEC_COMMENT} and then some other text -->"
    assert is_ignore_tail(text, 4)


def test_a_bad_tail_is_refused() -> None:
    assert not is_ignore_tail(comment("ab"), 4)
    assert not is_ignore_tail('<!-- yakiire:ignore SK-WF-002 reason="abc"', 4)
    assert not is_ignore_tail("<!-- just a comment of some length -->", 4)


def test_a_position_past_the_end_is_not_a_tail() -> None:
    assert not is_ignore_tail("<!--", 4)
    assert not is_ignore_tail("<!--", 400)


def test_a_negative_position_is_a_bug_in_the_caller() -> None:
    with pytest.raises(ValueError):
        is_ignore_tail(SPEC_COMMENT, -1)


FRAGMENTS = st.sampled_from(
    [
        "<!--",
        "-->",
        "<!-- ",
        " ",
        "\n",
        "yakiire:ignore",
        "yakiire:ignor",
        "SK-WF-002",
        "SK-wf-002",
        "SK-FM-5",
        'reason="abc"',
        'reason="ab"',
        'reason="',
        '"',
        "reason=abc",
        "x",
        "é",
        "--",
    ]
)


@settings(max_examples=400, deadline=None)
@given(st.lists(FRAGMENTS, max_size=12))
def test_the_whole_comment_and_the_tail_never_disagree(parts: list[str]) -> None:
    """For any text that starts with `<!--`: it is an ignore comment as a whole exactly when the
    tail after `<!--` is one that ends the text there (the drift this module exists to prevent)."""
    text = "<!--" + "".join(parts)
    whole = IGNORE_RE.fullmatch(text) is not None
    tail = IGNORE_TAIL_RE.fullmatch(text, 4) is not None
    assert whole == tail
    assert is_ignore_comment(text) == whole
