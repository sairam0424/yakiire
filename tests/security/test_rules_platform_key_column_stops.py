"""The column of a PERM-001 or PERM-002 finding stops at the first character that is not a space.

The reader splits the file at a carriage return that no line feed follows, so a key can stand after
other text on one line of the file (`X<CR>hooks: {}`). The column counts the spaces that open the
line of the file, and only spaces: any other first character ends the count at once, so the column
is 1. A set of characters that is stripped along with the spaces would put the column past that
character, so every printable ASCII character that is not a blank is tried as the first one.
"""

import string

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.rules.platform import perm_001, perm_002
from yakiire.security.rules.view import RuleFn

KEY_LINE = 2  # the line of the file that holds the text, the carriage return and the key
PRINTABLE_NOT_BLANK = tuple(char for char in string.printable if not char.isspace())
PRINTABLE_COUNT = 94  # 26 + 26 letters, 10 digits and 32 punctuation marks

# Each of those characters as the whole text before the carriage return, and two longer openings.
FIRST_CHARACTERS = [
    *(pytest.param(char, id=f"U+{ord(char):04X}") for char in PRINTABLE_NOT_BLANK),
    pytest.param("X ", id="letter-then-space"),
    pytest.param("a b", id="two-words"),
]
RULES = [
    pytest.param(perm_001, "SCAN-PERM-001", "allowed-tools: Bash", id="PERM-001"),
    pytest.param(perm_002, "SCAN-PERM-002", "hooks: {}", id="PERM-002"),
]


def test_the_characters_tried_are_every_printable_one_that_is_not_a_blank() -> None:
    assert len(PRINTABLE_NOT_BLANK) == PRINTABLE_COUNT
    assert {"a", "Z", "0", "-", "#", "&", "!", "'", '"', "{", "|", ">"} <= set(PRINTABLE_NOT_BLANK)


@pytest.mark.parametrize("opening", FIRST_CHARACTERS)
@pytest.mark.parametrize(("rule", "rule_id", "key_line"), RULES)
def test_a_line_that_does_not_open_with_a_space_has_the_column_one(
    rule: RuleFn, rule_id: str, key_line: str, opening: str
) -> None:
    view = make_view(f"---\n{opening}\r{key_line}\n---\n# Demo\n", "SKILL.md")
    (found,) = rule(view, make_ctx())
    assert (found.rule_id, found.line, found.col) == (rule_id, KEY_LINE, 1)
