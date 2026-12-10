"""Edges of the shared helpers that the other tests leave open (`rules/common.py`).

A line that holds a single fence character is no fence and no error: the helper that reads the run
of fence characters must not look at a second character that is not there. A fence marker with text
after it closes nothing, the line right after an opening line may close it, and a fence that ends
leaves the next line free to open another. The Markdown cache keeps the last 32 bodies: a body that
was parsed is the same tuple on the next call until 32 others have been parsed after it, and the
parser is built once. A rule id that the catalog lacks is refused with the id in the message.
"""

import pytest

from yakiire.core.lint.rules import common
from yakiire.core.lint.rules.common import (
    fence_line_ranges,
    markdown_tokens,
    plugin_rule,
    skill_rule,
)

CACHE_SIZE = 32


@pytest.mark.parametrize("char", ["`", "~"])
def test_a_line_of_one_fence_character_opens_nothing(char: str) -> None:
    assert fence_line_ranges(char, 1) == ()
    assert fence_line_ranges(f"{char}\n", 1) == ()
    assert fence_line_ranges(f"text\n{char}\nmore\n", 7) == ()
    assert fence_line_ranges(f"  {char}", 1) == ()


@pytest.mark.parametrize("char", ["`", "~"])
def test_a_line_of_one_fence_character_does_not_close_a_fence(char: str) -> None:
    assert fence_line_ranges(f"{char * 3}\n{char}\n{char * 3}\n", 1) == ((1, 3),)
    assert fence_line_ranges(f"{char * 3}\n{char}\n", 1) == ((1, 2),)


@pytest.mark.parametrize("char", ["`", "~"])
def test_two_fence_characters_are_no_fence_either(char: str) -> None:
    assert fence_line_ranges(f"{char * 2}\ntext\n", 1) == ()


def _body(number: int) -> str:
    return f"# Body {number}\n\ntext\n"


def test_a_body_is_parsed_once_while_fewer_than_32_others_follow_it() -> None:
    first = markdown_tokens(_body(1000))
    for number in range(1001, 1001 + CACHE_SIZE - 1):
        markdown_tokens(_body(number))
    assert markdown_tokens(_body(1000)) is first


def test_a_body_is_parsed_again_once_32_others_have_followed_it() -> None:
    first = markdown_tokens(_body(2000))
    for number in range(2001, 2001 + CACHE_SIZE):
        markdown_tokens(_body(number))
    again = markdown_tokens(_body(2000))
    assert again is not first
    assert [token.type for token in again] == [token.type for token in first]


@pytest.mark.parametrize("char", ["`", "~"])
def test_a_fence_marker_with_text_after_it_does_not_close_a_fence(char: str) -> None:
    fence = char * 3
    assert fence_line_ranges(f"{fence}\ntext\n{fence}x\n{fence}\n", 1) == ((1, 4),)
    assert fence_line_ranges(f"{fence}\ntext\n{fence} x\n{fence} \n", 1) == ((1, 4),)


@pytest.mark.parametrize("char", ["`", "~"])
def test_a_fence_that_ends_leaves_the_next_line_to_open_another(char: str) -> None:
    fence = char * 3
    text = f"{fence}\na\n{fence}\n{fence}\nb\n{fence}\n"
    assert fence_line_ranges(text, 1) == ((1, 3), (4, 6))
    assert fence_line_ranges(text, 10) == ((10, 12), (13, 15))


def test_the_markdown_parser_is_built_once() -> None:
    assert common._parser() is common._parser()


@pytest.mark.parametrize("char", ["`", "~"])
def test_the_line_right_after_an_opening_line_may_close_the_fence(char: str) -> None:
    fence = char * 3
    assert fence_line_ranges(f"{fence}\n{fence}\ntext\n", 1) == ((1, 2),)


def _check(facts: object, ctx: object) -> tuple[()]:
    return ()


def test_a_rule_id_the_catalog_lacks_is_refused_with_the_id_and_nothing_else() -> None:
    with pytest.raises(ValueError, match=r"^SK-NOPE-001 is not a rule of the catalog$"):
        skill_rule("SK-NOPE-001", _check)
    with pytest.raises(ValueError, match=r"^SK-NOPE-002 is not a rule of the catalog$"):
        plugin_rule("SK-NOPE-002", _check)
