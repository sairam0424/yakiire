"""The readers and the checkers of the two ledgers, tried on small documents of their own.

A ledger test that finds nothing passes by finding nothing, so what reads the documents (the numbers
and the inline code tokens) and what checks a token against the code is tested here on text built
for it: a number inside a code span is not a number, a number inside a word is one, a number word
needs its whole word, and each kind of group refuses what it must refuse (an option the command does
not have, a value outside its choices, a rule that does not exist, a literal that hides an option).
"""

from fractions import Fraction
from typing import Final

import pytest

from tests.contracts.test_docs_ledger_checks import (
    cmd,
    code,
    escape,
    exists,
    external,
    group_problems,
    literal,
    of,
    opt,
    printed,
    rule,
    val,
    words,
)
from tests.contracts.test_docs_ledger_support import (
    MIN_REASON_CHARS,
    Entry,
    Group,
    NumberEntry,
    block_problems,
    blocks,
    matches,
    meanings,
    number_occurrences,
    number_problems,
    prose,
    scrub,
    tie,
)
from tests.contracts.test_docs_support import FENCE

DOCUMENT: Final = (
    "# Title\n\n"
    "The cap is 10,000 files and one line; `--tier core` keeps 99 of base64 and `lint check`.\n\n"
    f"{FENCE}\n$ yakiire scan hash x\n82ea  (1 files, 264 bytes)\n# exit status 0\n{FENCE}\n\n"
    f"{FENCE}\nyakiire telemetry init   # create 3 folders\n{FENCE}\n\n"
    "Half of someone's time, twice a day.\n"
)


def _windows() -> list[str]:
    return [found.window for found in number_occurrences(scrub(DOCUMENT))]


# --- the readers --------------------------------------------------------------------------------


def test_an_example_block_is_dropped_and_the_other_lines_keep_their_numbers() -> None:
    lines = scrub(DOCUMENT)
    assert not any("264" in line.text or "yakiire scan hash" in line.text for line in lines)
    assert [line.number for line in lines if line.text.startswith("yakiire telemetry")] == [12]
    assert [line.fenced for line in lines if "telemetry" in line.text] == [True]


def test_the_numbers_and_number_words_are_found_with_two_words_on_each_side() -> None:
    assert _windows() == [
        "cap is [10,000] files and",
        "files and [one] line; `--tier",
        "core` keeps [99] of base64",
        "99 of base[64] and `lint",
        "# create [3] folders",
        "[Half] of someone's",
        "someone's time, [twice] a day.",
    ]


def test_a_number_inside_a_code_span_is_left_to_the_token_ledger() -> None:
    lines = scrub("Use `SK-WF-002` and `--days 7` but 5 files.\n")
    assert [found.token for found in number_occurrences(lines)] == ["5"]


def test_a_word_that_only_holds_a_number_word_is_not_one() -> None:
    lines = scrub("Someone, none, phone, stone and bone. Done.\n")
    assert number_occurrences(lines) == ()


def test_the_line_of_an_occurrence_is_the_line_of_the_document() -> None:
    assert [found.line for found in number_occurrences(scrub(DOCUMENT))][-1] == 15


def test_a_fence_that_is_never_closed_fails() -> None:
    with pytest.raises(pytest.fail.Exception, match="never closed"):
        scrub(f"text\n{FENCE}\nopen\n")


@pytest.mark.parametrize(
    ("token", "truth", "expected"),
    [
        ("10,000", 10_000, True),
        ("10,000", 10_001, False),
        ("1.3", 1.3, True),
        ("2.5", 2, False),
        ("3.12", "3.12", True),
        ("3.12", "3.13", False),
        ("0.0.0", "0.0.0", True),
        ("three", 3, True),
        ("Three", 4, False),
        ("half", Fraction(1, 2), True),
        ("third", Fraction(1, 3), True),
        ("third", 3, True),
        ("twice", 2, True),
    ],
)
def test_a_token_is_tied_when_a_meaning_of_it_is_the_value_of_the_code(
    token: str, truth: int | float | str | Fraction, expected: bool
) -> None:
    assert matches(token, truth) is expected


def test_a_digit_run_has_one_meaning_and_a_word_may_have_two() -> None:
    assert meanings("10,000") == {Fraction(10_000)}
    assert meanings("third") == {Fraction(1, 3), Fraction(3)}


# --- the number ledger --------------------------------------------------------------------------


def _entries() -> list[NumberEntry]:
    return [
        tie("cap is [10,000] files and", 10_000),
        prose("files and [one] line; `--tier", "a line is the unit of the report, not a limit"),
        prose("core` keeps [99] of base64", "an example count of the sentence"),
        prose("99 of base[64] and `lint", "part of the name base64"),
        prose("# create [3] folders", "a count of the sentence itself"),
        prose("[Half] of someone's", "an example in the sentence itself"),
        prose("someone's time, [twice] a day.", "an example in the sentence itself"),
    ]


def _problems(entries: list[NumberEntry]) -> list[str]:
    return number_problems(entries, number_occurrences(scrub(DOCUMENT)))


def test_a_ledger_that_lists_every_occurrence_in_order_has_no_problem() -> None:
    assert _problems(_entries()) == []


def test_a_number_that_is_not_in_the_ledger_is_named_with_its_line() -> None:
    problems = _problems(_entries()[:-1])
    assert len(problems) == 1 and "line 15" in problems[0] and "[twice]" in problems[0]


def test_an_entry_that_is_no_longer_in_the_document_is_named() -> None:
    problems = _problems([*_entries(), prose("a [7] that is gone", "gone for good")])
    assert len(problems) == 1 and "no longer" in problems[0] and "[7]" in problems[0]


def test_a_tie_to_another_value_is_named_with_both_values() -> None:
    entries = _entries()
    entries[0] = tie("cap is [10,000] files and", 9_999)
    problems = _problems(entries)
    assert len(problems) == 1 and "10,000" in problems[0] and "9999" in problems[0]


def test_a_prose_entry_needs_a_reason_of_some_length() -> None:
    entries = _entries()
    entries[1] = prose("files and [one] line; `--tier", "short")
    assert any("reason" in problem for problem in _problems(entries))


# --- the token ledger ---------------------------------------------------------------------------

FIRST: Final = "The cap is 10,000 files and"


def test_each_line_with_a_token_is_a_block_with_an_anchor_and_distinct_tokens() -> None:
    found = {block.anchor: block.tokens for block in blocks(scrub(DOCUMENT))}
    assert found == {
        FIRST: ("--tier core", "lint check"),
        "yakiire telemetry init": ("yakiire telemetry init",),
    }


def test_a_line_that_starts_as_an_earlier_one_gets_a_number_in_its_anchor() -> None:
    twice = scrub("the same line `a` for a long start\n\nthe same line `a` for a long start\n")
    anchors = [block.anchor for block in blocks(twice)]
    assert anchors == ["the same line `a` for a long", "the same line `a` for a long #2"]


def _ledger() -> list[Entry]:
    return [
        Entry(FIRST, (val("lint check", "--tier core"), cmd("", "lint check"))),
        Entry("yakiire telemetry init", (cmd("", "yakiire telemetry init"),)),
    ]


def _block_problems(ledger: list[Entry]) -> list[str]:
    return block_problems(ledger, blocks(scrub(DOCUMENT)))


def test_a_ledger_that_covers_every_token_of_every_block_has_no_structural_problem() -> None:
    assert _block_problems(_ledger()) == []


def test_a_token_the_ledger_does_not_cover_is_named() -> None:
    entries = _ledger()
    entries[0] = Entry(FIRST, (val("lint check", "--tier core"),))
    problems = _block_problems(entries)
    assert any("lint check" in problem and "not in the ledger" in problem for problem in problems)


def test_a_block_with_no_entry_and_an_entry_with_no_block_are_both_named() -> None:
    problems = _block_problems([Entry("a line that is gone `x`", (literal("an example", "x"),))])
    assert any("no entry" in problem for problem in problems)
    assert any("no longer" in problem for problem in problems)


def test_a_token_listed_but_no_longer_in_the_block_is_named() -> None:
    entries = _ledger()
    extra = (*entries[0].groups, opt("lint check", "--home"))
    entries[0] = Entry(FIRST, extra)
    problems = _block_problems(entries)
    assert any("--home" in problem and "no longer" in problem for problem in problems)


# --- the checkers -------------------------------------------------------------------------------


def _bad(*groups: Group) -> str:
    return " | ".join(problem for each in groups for problem in group_problems(each))


def test_an_option_must_be_one_of_the_command_it_is_written_for() -> None:
    assert group_problems(opt("lint check", "--tier", "--record", "--no-record")) == []
    assert "--limit" in _bad(opt("lint check", "--limit"))
    assert "--tier" in _bad(opt("scan skill", "--tier"))


def test_an_option_with_a_value_takes_the_choices_of_the_command() -> None:
    assert group_problems(val("lint check", "--tier core", "--tier domain|core|always-on")) == []
    assert "always-on" in _bad(val("lint check", "--tier domain|core"))
    assert "extreme" in _bad(val("lint check", "--tier extreme"))
    assert group_problems(val("lint check", "--config FILE", "--output FILE")) == []


def test_an_option_that_has_no_declared_choices_needs_the_allowed_values_from_the_code() -> None:
    assert group_problems(val("top", "--by agent", allowed=("usage", "agent", "user"))) == []
    assert "cheese" in _bad(val("top", "--by cheese", allowed=("usage", "agent", "user")))
    assert "no declared choices" in _bad(val("top", "--by agent"))


def test_a_command_line_is_run_with_help_and_its_words_are_checked() -> None:
    assert group_problems(cmd("", "yakiire lint check PATH...", "yakiire scan text [FILE]")) == []
    hooks = cmd("telemetry", "hooks print --home", "hooks verify", args=("print", "verify"))
    assert group_problems(hooks) == []
    assert "frobnicate" in _bad(cmd("", "yakiire frobnicate"))
    assert "--limit" in _bad(cmd("", "yakiire lint check --limit"))
    assert group_problems(cmd("", "yakiire lint check linkedskill", args=("linkedskill",))) == []
    assert "linkedskill" in _bad(cmd("", "yakiire lint check linkedskill"))


def test_a_value_must_be_in_the_collection_the_code_gives() -> None:
    assert group_problems(of(("SAFE", "CAUTION"), "SAFE")) == []
    assert "DANGER" in _bad(of(("SAFE", "CAUTION"), "DANGER"))


def test_a_string_must_be_used_by_the_code_and_a_file_must_exist() -> None:
    assert group_problems(code("yakiire-lint.toml", "skillOverrides")) == []
    assert "no-such-string-anywhere" in _bad(code("no-such-string-anywhere"))
    assert group_problems(exists("LICENSE", "tests/fixtures/")) == []
    assert "NOPE.md" in _bad(exists("NOPE.md"))


def test_an_escape_must_be_what_the_printing_helper_shows_for_the_character() -> None:
    assert group_problems(escape("\\x1b", "\\u202e", "\\n", "\\\\")) == []
    assert "x41" in _bad(escape("\\x41"))


def test_a_word_must_be_in_the_help_of_the_command() -> None:
    assert group_problems(words("top", "usage", "agent", "attempts")) == []
    assert "cheese" in _bad(words("top", "cheese"))


def test_a_literal_needs_a_reason_and_cannot_hide_an_option_a_rule_or_a_command() -> None:
    assert group_problems(literal("example text of a README table", "alpha-report")) == []
    assert "reason" in _bad(literal("no", "alpha-report"))
    assert "option" in _bad(literal("an example of something", "--tier"))
    assert "rule id" in _bad(external("a name that belongs to Claude Code", "SK-WF-002"))
    assert "command" in _bad(literal("an example of something", "yakiire lint check PATH"))


def test_a_reason_of_exactly_the_minimum_length_is_enough_and_one_less_is_not() -> None:
    enough, short = "x" * MIN_REASON_CHARS, "x" * (MIN_REASON_CHARS - 1)
    assert group_problems(literal(enough, "alpha-report")) == []
    assert "reason" in _bad(literal(short, "alpha-report"))
    entries = _entries()
    entries[1] = prose("files and [one] line; `--tier", enough)
    assert _problems(entries) == []
    entries[1] = prose("files and [one] line; `--tier", short)
    assert any("reason" in problem for problem in _problems(entries))


def test_a_token_that_is_written_twice_in_one_line_is_listed_once() -> None:
    found = blocks(scrub("`alpha` and `beta` and `alpha` again\n"))
    assert [block.tokens for block in found] == [("alpha", "beta")]


def test_a_rule_is_an_id_a_prefix_that_stops_at_a_hyphen_or_a_tag() -> None:
    assert group_problems(rule("SK-WF-002", "SK-FM", "SCAN-SECRET-001", "@spec")) == []
    assert "SK-F" in _bad(rule("SK-F"))
    assert "SK-ZZ-999" in _bad(rule("SK-ZZ-999"))
    assert "@nothing" in _bad(rule("@nothing"))


def test_printed_text_is_looked_up_word_by_word_and_a_placeholder_is_left_out() -> None:
    assert group_problems(printed("error: internal error (TypeName)", "gate PASS")) == []
    assert "zorblax" in _bad(printed("gate zorblax"))
    assert "no word" in _bad(printed("N M"))
